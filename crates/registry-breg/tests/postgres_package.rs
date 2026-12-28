// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "postgres-test")]

#[path = "support/postgres_harness.rs"]
mod postgres_harness;

#[path = "postgres_package/fingerprint.rs"]
mod fingerprint_tests;

#[path = "postgres_package/pre_1_0_schema.rs"]
mod pre_1_0_schema_tests;

#[path = "postgres_package/migration_capacity.rs"]
mod migration_capacity_tests;

#[cfg(feature = "tooling")]
#[path = "postgres_package/policy_upgrade.rs"]
mod policy_upgrade_tests;

#[cfg(feature = "tooling")]
#[path = "postgres_package/derived_upgrade.rs"]
mod derived_upgrade_tests;

#[cfg(feature = "tooling")]
#[path = "postgres_package/compiler_upgrade.rs"]
mod compiler_upgrade_tests;

#[cfg(feature = "tooling")]
#[path = "postgres_package/open_hook_answers.rs"]
mod open_hook_answer_tests;

#[cfg(feature = "tooling")]
#[path = "postgres_package/reconcile_predecessor.rs"]
mod reconcile_predecessor_tests;

#[cfg(feature = "tooling")]
#[path = "postgres_package/reference_upgrade.rs"]
mod reference_upgrade_tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use postgres_harness::TestDatabase;
use registry_breg::api::{
    router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture, VerifiedRequestClaims,
};
use registry_breg::compiler::{
    compile_project, module_digest, module_digest_with_assets, CompileProfile,
};
use registry_breg::contract::{parse_module_yaml, parse_project_yaml, ModuleAssetSource};
use registry_breg::cursor::CursorCodec;
use registry_breg::event_destination::EventDestinationCompatibilityInventory;
use registry_breg::history_schema::{serialize_descriptor, HistorySchemaDescriptor};
use registry_breg::migration::{
    apply_verified_package, plan_verified_package, read_activation_status,
    read_recorded_registry_state, ActivationDeployment, ActivationStatus, ApplyPrecondition,
    ApplyRoles, ApplyTimeouts, ApplyVerifiedPackageRequest, MigrationError, PlannedActivation,
};
#[cfg(feature = "tooling")]
use registry_breg::migration_plan::{
    MigrationRehearsalReceipt, ReviewedChangeCover, ReviewedMigrationDescriptor,
    ReviewedMigrationFile, ReviewedMigrationRecovery, ReviewedMigrationSource,
};
#[cfg(feature = "tooling")]
use registry_breg::migration_reconcile::v051_predecessor_catalog_for_test;
use registry_breg::migration_reconcile::{
    reconcile_failed_migration, ReconcileActiveCatalog, ReconcileAudit, ReconcileOutcome,
    ReconcileReport, ReconcileRequest, ReconcileTimeouts,
};
use registry_breg::package::{
    change_set_to_applicable_migration_plan, compiled_registry_change_set, load_package,
    load_package_with_verified_envelope, load_predecessor_package, prepare_package,
    CompiledRegistryChangeClass, CompiledRegistryChangeCode, CompiledRegistryMigrationBaseline,
    PackageBuildRequest, PackageEngineFeature, PackageEnvelope, PackageError, PackageFile,
    PackageFileRole, PackageLoadContext, PackageManifest, PackageMigrationPlanInput,
    PackageModuleSource, PackageSourceFile, MAX_PACKAGE_SOURCE_FILE_BYTES,
};
use registry_breg::postgres::{
    begin_record_transaction, install_compiled_schema, managed_schema_fingerprint, ClaimContext,
    ExpectedManagedCatalog, ExpectedRegistryIdentity, PostgresFailure,
    PostgresRecordMutationService, PostgresRecordReadService, PostgresRevisionReadService,
    RegistryLockKey, RetainedHookDestinations,
};
use registry_breg::runtime_config::parse_runtime_config;
use registry_breg::startup::{prepare_startup, StartupError};
use registry_platform_audit::AuditProfile;
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::package::{
    verify_package as verify_shared_package, write_sum_file, PackageLimits as SharedPackageLimits,
    REVISION_FILE, SUM_FILE,
};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio_postgres::GenericClient;
use tower::ServiceExt as _;
use uuid::Uuid;
use zeroize::Zeroizing;

const INSTANCE: &str = "instance-under-test";
const DATABASE: &str = "database-under-test";
const SOURCE_REVISION: &str = "compiler-source-revision";
const FIXTURE_JOURNEYS: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: package-read
    steps:
      - id: list-neutral-records
        entity: neutral-record
        accessProfile: reader
        claims: {principal: package-reader}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[test]
fn package_builder_is_deterministic_and_local_publication_loads() {
    let module_bytes = module_bytes(PlanChoice::Schema);
    let module = parse_module_yaml(&module_bytes).expect("fixture module parses");
    let project_bytes = project_bytes(&module_digest(&module));
    let request = build_request(BuildRequestParts {
        prior_revision: None,
        schema_fingerprint: fingerprint(1),
        project_bytes,
        module_bytes,
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    });
    let first = prepare_package(request.clone()).expect("first package prepares");
    let second = prepare_package(request).expect("second package prepares");
    assert_eq!(first.manifest(), second.manifest());
    assert_eq!(
        first.package_digest().unwrap(),
        second.package_digest().unwrap()
    );
    assert_eq!(first.file_bytes(), second.file_bytes());
    assert_eq!(first.registry(), second.registry());

    let root = TempRoot::create();
    let first_shared = first
        .publish_to_directory_with_revision(root.path(), Some("source-1"))
        .expect("local package publishes");
    let repeated_root = TempRoot::create();
    let repeated_shared = second
        .publish_to_directory_with_revision(repeated_root.path(), Some("source-1"))
        .expect("the same local package publishes again");
    assert_eq!(first_shared.digest(), repeated_shared.digest());
    assert_eq!(first_shared.revision(), Some("source-1"));
    assert_eq!(
        verify_shared_package(
            root.path(),
            &SharedPackageLimits::default(),
            "bregctl package"
        )
        .expect("shared package verifies")
        .digest(),
        first_shared.digest()
    );
    let replacement_root = TempRoot::create();
    second
        .publish_to_directory_with_revision(replacement_root.path(), Some("source-2"))
        .expect("same signed package publishes with different operator revision");
    assert!(matches!(
        load_package_with_verified_envelope(
            replacement_root.path(),
            &local_context(),
            &first_shared,
        ),
        Err(PackageError::Envelope)
    ));
    load_package(root.path(), &local_context()).expect("published local package loads");
    assert_eq!(
        first
            .publish_to_directory(root.path())
            .expect_err("package publication refuses replacement"),
        PackageError::Closure
    );
}

#[test]
fn a_local_placeholder_package_cannot_load_for_a_production_database() {
    let module_bytes = module_bytes(PlanChoice::Schema);
    let module = parse_module_yaml(&module_bytes).expect("fixture module parses");
    let deployable_project = project_bytes(&module_digest(&module));
    let local_project = String::from_utf8(deployable_project.clone())
        .expect("fixture project is UTF-8")
        .replace(
            "https://package.example.test",
            "https://package.example.invalid",
        )
        .into_bytes();

    let publish = |project_bytes| {
        let root = TempRoot::create();
        prepare_package(build_request(BuildRequestParts {
            prior_revision: None,
            schema_fingerprint: fingerprint(1),
            project_bytes,
            module_bytes: module_bytes.clone(),
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        }))
        .expect("package prepares")
        .publish_to_directory(root.path())
        .expect("package publishes");
        root
    };

    let local = publish(local_project);
    load_package(local.path(), &local_context()).expect("local development loads its package");
    assert!(matches!(
        load_package(
            local.path(),
            &PackageLoadContext {
                posture: registry_platform_config::Posture::Production,
            },
        ),
        Err(PackageError::DeploymentIdentity)
    ));
    load_predecessor_package(
        local.path(),
        &PackageLoadContext {
            posture: registry_platform_config::Posture::Production,
        },
    )
    .expect("a formerly admitted local identity remains readable for successor recovery");

    let deployable = publish(deployable_project);
    load_package(
        deployable.path(),
        &PackageLoadContext {
            posture: registry_platform_config::Posture::Production,
        },
    )
    .expect("a deployment-ready package loads for production");
}

#[test]
fn package_builder_refuses_successor_without_prior_compiled_registry() {
    let module_bytes = module_bytes(PlanChoice::SecondTable);
    let module = parse_module_yaml(&module_bytes).expect("fixture module parses");
    let project_bytes = project_bytes(&module_digest(&module));
    let refused = prepare_package(build_request(BuildRequestParts {
        prior_revision: Some(
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        ),
        schema_fingerprint: fingerprint(1),
        project_bytes,
        module_bytes,
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    }));
    assert_eq!(refused.err(), Some(PackageError::MigrationPlan));
}

#[test]
fn package_layout_contract_conditional_manifest_projection_is_in_projected_closure() {
    let layout = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/breg/contracts/package-layout.yaml"
    ))
    .expect("package layout contract reads");
    assert!(
        layout.contains("path: manifest/registry-manifest.json, role: lossy-manifest-projection, required: false"),
        "package-layout.yaml makes the lossy manifest projection conditional"
    );
    assert!(
        layout
            .contains("path: manifest/dcat.jsonld, role: dcat-catalog-projection, required: false"),
        "package-layout.yaml makes the DCAT catalog projection conditional"
    );

    let module_bytes = module_bytes(PlanChoice::Schema);
    let module = parse_module_yaml(&module_bytes).expect("fixture module parses");
    let project_bytes = project_bytes(&module_digest(&module));
    let package = prepare_package(build_request(BuildRequestParts {
        prior_revision: None,
        schema_fingerprint: fingerprint(1),
        project_bytes,
        module_bytes,
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    }))
    .expect("maximal coherent package prepares");
    assert!(package
        .manifest()
        .files
        .iter()
        .any(|entry| entry.path == "manifest/registry-manifest.json"
            && entry.role == PackageFileRole::LossyManifestProjection));
    assert!(package
        .file_bytes()
        .contains_key("manifest/registry-manifest.json"));
    assert!(package.manifest().files.iter().any(|entry| {
        entry.path == "manifest/dcat.jsonld" && entry.role == PackageFileRole::DcatCatalogProjection
    }));
    assert!(package.file_bytes().contains_key("manifest/dcat.jsonld"));
    assert!(package
        .manifest()
        .files
        .iter()
        .any(|entry| entry.path == "inventories/events.json"
            && entry.role == PackageFileRole::EventInventory));
    assert!(package.file_bytes().contains_key("inventories/events.json"));
    assert!(layout.contains("metadata/registry.json") && layout.contains("caller-safe-metadata"));
    assert!(layout.contains("tests/journeys.yaml") && layout.contains("fixture-journeys"));
    assert!(package
        .manifest()
        .files
        .iter()
        .any(|entry| entry.path == "metadata/registry.json"
            && entry.role == PackageFileRole::CallerSafeMetadata));
    assert!(package
        .manifest()
        .files
        .iter()
        .any(|entry| entry.path == "tests/journeys.yaml"
            && entry.role == PackageFileRole::FixtureJourneys));
    assert_eq!(
        package
            .file_bytes()
            .get("tests/journeys.yaml")
            .map(Vec::as_slice),
        Some(FIXTURE_JOURNEYS)
    );
    let exact_paths = package
        .file_bytes()
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        exact_paths,
        BTreeSet::from([
            "database/ddl.sql",
            "database/migration-plan.json",
            "effective-model.json",
            "inventories/access.json",
            "inventories/events.json",
            "inventories/physical-names.json",
            "inventories/queries.json",
            "inventories/routes.json",
            "manifest/dcat.jsonld",
            "manifest/registry-manifest.json",
            "metadata/registry.json",
            "openapi/openapi.json",
            "schemas/neutral-record.schema.json",
            "source/modules/core/module.yaml",
            "source/registry.yaml",
            "tests/journeys.yaml",
        ])
    );
}

#[test]
fn projection_free_package_omits_manifest_projection_from_signed_closure_and_loads() {
    let module_bytes = module_bytes(PlanChoice::Schema);
    let module = parse_module_yaml(&module_bytes).expect("fixture module parses");
    let project_bytes = project_bytes_without_manifest(&module_digest(&module));
    let request = build_request(BuildRequestParts {
        prior_revision: None,
        schema_fingerprint: fingerprint(1),
        project_bytes,
        module_bytes,
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    });

    let first = prepare_package(request.clone()).expect("projection-free package prepares");
    let second = prepare_package(request).expect("projection-free package prepares again");
    assert_eq!(first.manifest(), second.manifest());
    assert_eq!(
        first.package_digest().unwrap(),
        second.package_digest().unwrap()
    );
    assert_eq!(first.file_bytes(), second.file_bytes());
    assert!(first.registry().manifest_projection().is_none());
    assert!(first.manifest().files.iter().all(|entry| !matches!(
        entry.role,
        PackageFileRole::LossyManifestProjection | PackageFileRole::DcatCatalogProjection
    )));
    assert!(!first
        .file_bytes()
        .contains_key("manifest/registry-manifest.json"));
    assert!(!first.file_bytes().contains_key("manifest/dcat.jsonld"));

    let exact_paths = first
        .file_bytes()
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        exact_paths,
        BTreeSet::from([
            "database/ddl.sql",
            "database/migration-plan.json",
            "effective-model.json",
            "inventories/access.json",
            "inventories/events.json",
            "inventories/physical-names.json",
            "inventories/queries.json",
            "inventories/routes.json",
            "metadata/registry.json",
            "openapi/openapi.json",
            "schemas/neutral-record.schema.json",
            "source/modules/core/module.yaml",
            "source/registry.yaml",
            "tests/journeys.yaml",
        ])
    );

    let root = TempRoot::create();
    first
        .publish_to_directory(root.path())
        .expect("projection-free package publishes");
    let loaded = load_package(root.path(), &local_context())
        .expect("projection-free package loads through full closure rederivation");
    assert!(loaded.registry().manifest_projection().is_none());
}

#[test]
fn projection_free_package_refuses_claimed_manifest_artifacts() {
    let module_bytes = module_bytes(PlanChoice::Schema);
    let module = parse_module_yaml(&module_bytes).expect("fixture module parses");
    let package = prepare_package(build_request(BuildRequestParts {
        prior_revision: None,
        schema_fingerprint: fingerprint(1),
        project_bytes: project_bytes_without_manifest(&module_digest(&module)),
        module_bytes,
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    }))
    .expect("projection-free package prepares");
    let root = TempRoot::create();
    package
        .publish_to_directory(root.path())
        .expect("projection-free package publishes");

    let registry_manifest = br#"{"schema_version":"registry-manifest/v1"}"#;
    let dcat = br#"{"@context":"https://www.w3.org/ns/dcat.jsonld"}"#;
    let manifest_dir = root.path().join("manifest");
    fs::create_dir(&manifest_dir).expect("manifest directory creates");
    fs::write(
        manifest_dir.join("registry-manifest.json"),
        registry_manifest,
    )
    .expect("claimed manifest writes");
    fs::write(manifest_dir.join("dcat.jsonld"), dcat).expect("claimed DCAT writes");
    rewrite_unsigned(root.path(), |manifest| {
        manifest.files.extend([
            PackageFile {
                path: "manifest/registry-manifest.json".to_owned(),
                role: PackageFileRole::LossyManifestProjection,
                size: registry_manifest.len() as u64,
                sha256: format!("sha256:{}", hex(&Sha256::digest(registry_manifest))),
            },
            PackageFile {
                path: "manifest/dcat.jsonld".to_owned(),
                role: PackageFileRole::DcatCatalogProjection,
                size: dcat.len() as u64,
                sha256: format!("sha256:{}", hex(&Sha256::digest(dcat))),
            },
        ]);
        manifest
            .files
            .sort_by(|left, right| left.path.cmp(&right.path));
    });

    assert_eq!(
        load_error(root.path(), &local_context(),),
        PackageError::GeneratedArtifactsMismatch
    );
}

#[test]
fn fixture_journeys_are_required_at_the_fixed_path_and_change_the_package_revision() {
    let module_bytes = module_bytes(PlanChoice::Schema);
    let module = parse_module_yaml(&module_bytes).expect("fixture module parses");
    let project_bytes = project_bytes(&module_digest(&module));
    let request = build_request(BuildRequestParts {
        prior_revision: None,
        schema_fingerprint: fingerprint(1),
        project_bytes,
        module_bytes,
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    });

    let mut wrong_path = request.clone();
    wrong_path.fixture_journeys.path = "source/journeys.yaml".to_owned();
    assert_eq!(
        prepare_package(wrong_path).err(),
        Some(PackageError::Closure)
    );
    let mut missing = request.clone();
    missing.fixture_journeys.bytes.clear();
    assert_eq!(prepare_package(missing).err(), Some(PackageError::Closure));
    let mut oversized = request.clone();
    oversized.fixture_journeys.bytes =
        vec![b'x'; usize::try_from(MAX_PACKAGE_SOURCE_FILE_BYTES).unwrap() + 1];
    assert_eq!(
        prepare_package(oversized).err(),
        Some(PackageError::Closure)
    );

    let first = prepare_package(request.clone()).expect("first journey closure prepares");
    let mut changed = request;
    changed.fixture_journeys.bytes.extend_from_slice(b"\n");
    let second = prepare_package(changed).expect("changed journey closure prepares");
    assert_ne!(
        first.package_digest().unwrap(),
        second.package_digest().unwrap()
    );
    assert_eq!(first.registry(), second.registry());
}

#[test]
fn derived_sql_assets_are_captured_and_bound_to_revisions() {
    let first = derived_asset_request(
        b"SELECT r.id AS id, r.code AS summary FROM registry_source.neutral_record r",
    );
    let second = derived_asset_request(
        b"SELECT r.id AS id, (r.code) AS summary FROM registry_source.neutral_record r",
    );
    let first = prepare_package(first).expect("first derived package prepares");
    let second = prepare_package(second).expect("second derived package prepares");

    assert!(first
        .file_bytes()
        .contains_key("source/modules/core/sql/summary.sql"));
    assert!(first.manifest().files.iter().any(|entry| {
        entry.path == "source/modules/core/sql/summary.sql"
            && entry.role == PackageFileRole::SourceModuleAsset
    }));
    assert_eq!(
        first.manifest().sources.modules[0].assets,
        vec!["sql/summary.sql".to_owned()]
    );
    assert_ne!(
        first.registry().module_closure(),
        second.registry().module_closure()
    );
    assert_ne!(first.registry().revision(), second.registry().revision());
    assert_ne!(
        first.package_digest().unwrap(),
        second.package_digest().unwrap()
    );
}

#[test]
fn verified_package_loads_the_previous_derived_authoring_format() {
    let request = derived_asset_request(
        b"SELECT r.id AS id, r.code AS summary FROM registry_source.neutral_record r",
    );
    let prepared = prepare_package(request.clone()).expect("current package prepares");
    let root = TempRoot::create();
    prepared.publish_to_directory(root.path()).unwrap();

    let mut previous_project: Value = serde_json::from_slice(&request.project.bytes).unwrap();
    previous_project["apiVersion"] = json!("id.registrystack.org/formats/breg/project/v1alpha1");
    let mut previous_module: Value = serde_json::from_slice(&request.modules[0].bytes).unwrap();
    previous_module["apiVersion"] = json!("id.registrystack.org/formats/breg/module/v1alpha1");
    previous_module["recordTypes"]["neutral-record"]["derived"][0]["execution"] = json!("live");
    let project_path = request.project.path.as_str();
    let module_path = request.modules[0].path.as_str();
    write_signed_files(
        root.path(),
        [
            (project_path, serde_json::to_vec(&previous_project).unwrap()),
            (module_path, serde_json::to_vec(&previous_module).unwrap()),
        ],
    );

    let digest = package_digest_of(root.path());
    let verified = load_package(root.path(), &local_context()).unwrap();
    assert_eq!(verified.package_digest(), digest);
    assert_eq!(verified.registry(), prepared.registry());
    assert_eq!(
        predecessor_load_error(root.path(), &local_context()),
        PackageError::PredecessorAlphaFormat
    );
    #[cfg(feature = "tooling")]
    {
        assert_eq!(
            registry_breg::package::load_predecessor_rehearsal_baseline(
                root.path(),
                &local_context(),
            )
            .err(),
            Some(PackageError::PredecessorAlphaFormat)
        );
    }

    // The verified reader accepts only the actual previous tag, and only in
    // the previous authoring envelope.
    previous_module["recordTypes"]["neutral-record"]["derived"][0]["execution"] = json!("cached");
    write_signed_files(
        root.path(),
        [(module_path, serde_json::to_vec(&previous_module).unwrap())],
    );
    assert!(load_package(root.path(), &local_context()).is_err());
    previous_module["apiVersion"] = json!("id.registrystack.org/formats/breg/module/v1");
    previous_module["recordTypes"]["neutral-record"]["derived"][0]["execution"] = json!("live");
    write_signed_files(
        root.path(),
        [(module_path, serde_json::to_vec(&previous_module).unwrap())],
    );
    assert!(load_package(root.path(), &local_context()).is_err());
}

#[test]
fn derived_sql_asset_tampering_is_refused_before_activation() {
    let prepared = prepare_package(derived_asset_request(
        b"SELECT r.id AS id, r.code AS summary FROM registry_source.neutral_record r",
    ))
    .expect("derived package prepares");
    let root = TempRoot::create();
    prepared
        .publish_to_directory(root.path())
        .expect("package publishes");
    let context = local_context();
    load_package(root.path(), &context).expect("untampered asset package loads");

    let asset_path = root.path().join("source/modules/core/sql/summary.sql");
    let original = fs::read(&asset_path).expect("asset reads");
    fs::write(
        &asset_path,
        b"SELECT r.id AS id, (r.code) AS summary FROM registry_source.neutral_record r",
    )
    .expect("asset tamper writes");
    refresh_shared_package_envelope(root.path());
    assert_eq!(load_error(root.path(), &context), PackageError::Integrity);
    fs::write(&asset_path, original).expect("asset restores");
    refresh_shared_package_envelope(root.path());

    fs::remove_file(&asset_path).expect("asset removes");
    assert_eq!(load_error(root.path(), &context), PackageError::Envelope);
}

#[test]
fn derived_sql_asset_extra_path_swap_and_size_are_refused() {
    let prepared = prepare_package(derived_asset_request(
        b"SELECT r.id AS id, r.code AS summary FROM registry_source.neutral_record r",
    ))
    .expect("derived package prepares");
    let root = TempRoot::create();
    prepared
        .publish_to_directory(root.path())
        .expect("package publishes");
    let context = local_context();

    fs::write(
        root.path().join("source/modules/core/sql/unlisted.sql"),
        b"SELECT r.id AS id, r.code AS summary FROM registry_source.neutral_record r",
    )
    .expect("extra asset writes");
    refresh_shared_package_envelope(root.path());
    assert_eq!(load_error(root.path(), &context), PackageError::Envelope);
    fs::remove_file(root.path().join("source/modules/core/sql/unlisted.sql"))
        .expect("extra asset removes");
    refresh_shared_package_envelope(root.path());

    let original_path = root.path().join("source/modules/core/sql/summary.sql");
    let swapped_path = root.path().join("source/modules/core/sql/swapped.sql");
    fs::rename(&original_path, &swapped_path).expect("asset path swaps");
    rewrite_unsigned(root.path(), |manifest| {
        manifest.sources.modules[0].assets = vec!["sql/swapped.sql".to_owned()];
        let entry = manifest
            .files
            .iter_mut()
            .find(|entry| entry.path == "source/modules/core/sql/summary.sql")
            .expect("asset entry exists");
        entry.path = "source/modules/core/sql/swapped.sql".to_owned();
    });
    assert_eq!(load_error(root.path(), &context), PackageError::Derivation);

    let mut oversized = derived_asset_request(
        b"SELECT r.id AS id, r.code AS summary FROM registry_source.neutral_record r",
    );
    let bytes = vec![b'x'; 256 * 1024 + 1];
    let module = parse_module_yaml(&oversized.modules[0].bytes).expect("module parses");
    oversized.modules[0].assets[0].bytes = bytes.clone();
    oversized.project.bytes = project_bytes(&module_digest_with_assets(
        &module,
        &[ModuleAssetSource {
            module: Some("core".to_owned()),
            path: "sql/summary.sql".to_owned(),
            bytes,
        }],
    ));
    assert_eq!(
        prepare_package(oversized).err(),
        Some(PackageError::Derivation)
    );
}

#[test]
fn package_refuses_missing_fixture_journeys_and_a_rehashed_substitution_is_another_package() {
    let missing = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    fs::remove_file(missing.root.path().join("tests/journeys.yaml"))
        .expect("fixture journeys remove");
    assert_eq!(
        load_error(missing.root.path(), &missing.context()),
        PackageError::Envelope
    );

    // A package carries no signature, so a consistently rehashed substitution
    // loads, but as a different package: its digest is not the one the
    // database ledger records for the original.
    let substituted = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let original_digest = substituted.digest();
    let replacement = [FIXTURE_JOURNEYS, b"\n"].concat();
    fs::write(
        substituted.root.path().join("tests/journeys.yaml"),
        &replacement,
    )
    .expect("fixture journeys substitution writes");
    rewrite_envelope(substituted.root.path(), |envelope| {
        let entry = envelope
            .manifest
            .files
            .iter_mut()
            .find(|entry| entry.role == PackageFileRole::FixtureJourneys)
            .expect("fixture journey entry exists");
        entry.size = replacement.len() as u64;
        entry.sha256 = format!("sha256:{}", hex(&Sha256::digest(&replacement)));
    });
    let loaded = load_package(substituted.root.path(), &substituted.context())
        .expect("a consistently rehashed package loads as itself");
    assert_ne!(loaded.package_digest(), original_digest);
}

#[test]
fn package_rederivation_refuses_a_rehashed_fixture_journey_role_substitution() {
    let fixture = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    rewrite_unsigned(fixture.root.path(), |manifest| {
        manifest
            .files
            .iter_mut()
            .find(|entry| entry.path == "tests/journeys.yaml")
            .expect("fixture journey entry exists")
            .role = PackageFileRole::SourceModule;
    });

    assert_eq!(
        load_error(fixture.root.path(), &local_context(),),
        PackageError::Derivation
    );
}

#[test]
fn package_rederivation_refuses_rehashed_empty_fixture_journeys() {
    let fixture = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    fs::write(fixture.root.path().join("tests/journeys.yaml"), b"")
        .expect("empty fixture journeys write");
    rewrite_unsigned(fixture.root.path(), |manifest| {
        let entry = manifest
            .files
            .iter_mut()
            .find(|entry| entry.role == PackageFileRole::FixtureJourneys)
            .expect("fixture journey entry exists");
        entry.size = 0;
        entry.sha256 = format!("sha256:{}", hex(&Sha256::digest(b"")));
    });

    assert_eq!(
        load_error(fixture.root.path(), &local_context(),),
        PackageError::Derivation
    );
}

#[test]
fn package_rederivation_refuses_rehashed_substituted_caller_safe_metadata() {
    let fixture = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let path = fixture.root.path().join("metadata/registry.json");
    let substituted = br#"{"entities":[],"registryId":"neutral-registry","version":"1"}"#;
    fs::write(&path, substituted).expect("caller-safe metadata substitution writes");
    rewrite_unsigned(fixture.root.path(), |manifest| {
        let entry = manifest
            .files
            .iter_mut()
            .find(|entry| entry.role == PackageFileRole::CallerSafeMetadata)
            .expect("caller-safe metadata entry exists");
        entry.size = substituted.len() as u64;
        entry.sha256 = format!("sha256:{}", hex(&Sha256::digest(substituted)));
    });

    assert_eq!(
        load_error(fixture.root.path(), &local_context(),),
        PackageError::GeneratedArtifactsMismatch
    );
}

#[test]
fn package_rederivation_refuses_a_rehashed_substituted_event_inventory() {
    let fixture = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let path = fixture.root.path().join("inventories/events.json");
    let substituted = br#"{"deliveries":[{"canary":"not-compiled"}]}"#;
    fs::write(&path, substituted).expect("event inventory substitution writes");
    rewrite_unsigned(fixture.root.path(), |manifest| {
        let entry = manifest
            .files
            .iter_mut()
            .find(|entry| entry.role == PackageFileRole::EventInventory)
            .expect("event inventory entry exists");
        entry.size = substituted.len() as u64;
        entry.sha256 = format!("sha256:{}", hex(&Sha256::digest(substituted)));
    });

    assert_eq!(
        load_error(fixture.root.path(), &local_context(),),
        PackageError::GeneratedArtifactsMismatch
    );
}

#[test]
fn local_unsigned_package_rederives_every_artifact_and_refuses_filesystem_tampering() {
    let fixture = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let context = local_context();
    let verified =
        load_package(fixture.root.path(), &context).expect("local unsigned package verifies");
    assert_eq!(verified.manifest().package_id, "neutral-registry");
    assert_eq!(verified.registry().registry_id(), "neutral-registry");

    let artifact_path = first_generated_path(fixture.root.path());
    let original = fs::read(&artifact_path).expect("artifact reads");
    fs::write(&artifact_path, b"tampered artifact").expect("artifact tamper writes");
    refresh_shared_package_envelope(fixture.root.path());
    assert_eq!(
        load_error(fixture.root.path(), &context),
        PackageError::Integrity
    );
    fs::write(&artifact_path, original).expect("artifact restores");
    refresh_shared_package_envelope(fixture.root.path());

    let manifest_projection_path = manifest_projection_path(fixture.root.path());
    let original_manifest_projection_bytes =
        fs::read(&manifest_projection_path).expect("Manifest projection reads");
    let original_manifest_projection_entry = read_envelope(fixture.root.path())
        .manifest
        .files
        .iter()
        .find(|entry| entry.role == PackageFileRole::LossyManifestProjection)
        .expect("original Manifest projection entry exists")
        .clone();
    let tampered_manifest = br#"{"schema_version":"registry-manifest/v1","catalog":{"id":"neutral-registry","base_url":"https://package.example.test","title":"Tampered","publisher":{"name":"Publisher"}},"datasets":[],"codelists":[]}"#;
    fs::write(&manifest_projection_path, tampered_manifest)
        .expect("Manifest projection tamper writes");
    rewrite_unsigned(fixture.root.path(), |manifest| {
        let entry = manifest
            .files
            .iter_mut()
            .find(|entry| entry.role == PackageFileRole::LossyManifestProjection)
            .expect("manifest projection entry exists");
        entry.size = tampered_manifest.len() as u64;
        entry.sha256 = format!("sha256:{}", hex(&Sha256::digest(tampered_manifest)));
    });
    assert_eq!(
        load_error(fixture.root.path(), &context),
        PackageError::GeneratedArtifactsMismatch
    );
    fs::write(
        &manifest_projection_path,
        original_manifest_projection_bytes,
    )
    .expect("Manifest projection restores");
    rewrite_unsigned(fixture.root.path(), |manifest| {
        let entry = manifest
            .files
            .iter_mut()
            .find(|entry| entry.role == PackageFileRole::LossyManifestProjection)
            .expect("manifest projection entry exists");
        entry.size = original_manifest_projection_entry.size;
        entry
            .sha256
            .clone_from(&original_manifest_projection_entry.sha256);
    });

    let source = fixture.root.path().join("source/registry.yaml");
    let original = fs::read(&source).expect("source reads");
    fs::write(&source, b"tampered source").expect("source tamper writes");
    refresh_shared_package_envelope(fixture.root.path());
    assert_eq!(
        load_error(fixture.root.path(), &context),
        PackageError::Integrity
    );
    fs::write(&source, original).expect("source restores");
    refresh_shared_package_envelope(fixture.root.path());

    let module = fixture.root.path().join("source/modules/core/module.yaml");
    let original = fs::read(&module).expect("module reads");
    fs::write(&module, b"tampered module").expect("module tamper writes");
    refresh_shared_package_envelope(fixture.root.path());
    assert_eq!(
        load_error(fixture.root.path(), &context),
        PackageError::Integrity
    );
    fs::write(&module, original).expect("module restores");
    refresh_shared_package_envelope(fixture.root.path());

    fs::write(fixture.root.path().join("unlisted"), b"unlisted").expect("unlisted file writes");
    refresh_shared_package_envelope(fixture.root.path());
    assert_eq!(
        load_error(fixture.root.path(), &context),
        PackageError::Envelope
    );
    fs::remove_file(fixture.root.path().join("unlisted")).expect("unlisted file removes");
    refresh_shared_package_envelope(fixture.root.path());

    fs::remove_file(&artifact_path).expect("listed artifact removes");
    assert_eq!(
        load_error(fixture.root.path(), &context),
        PackageError::Envelope
    );
}

#[test]
fn package_manifest_refuses_ddl_checksum_path_and_canonical_json_tampering() {
    let context = local_context();

    let ddl = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    rewrite_unsigned(ddl.root.path(), |manifest| {
        manifest.migration_plan.statements[0]
            .sql
            .push_str(" SELECT 1");
    });
    assert_eq!(
        load_error(ddl.root.path(), &context),
        PackageError::MigrationPlan
    );

    let checksum = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    rewrite_unsigned(checksum.root.path(), |manifest| {
        manifest.files[0].sha256 = fingerprint(9);
    });
    assert_eq!(
        load_error(checksum.root.path(), &context),
        PackageError::Integrity
    );

    let duplicate = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    rewrite_unsigned(duplicate.root.path(), |manifest| {
        manifest.files.insert(0, manifest.files[0].clone());
    });
    assert_eq!(
        load_error(duplicate.root.path(), &context),
        PackageError::Closure
    );

    let traversal = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    rewrite_unsigned(traversal.root.path(), |manifest| {
        manifest.files[0].path = "../outside".to_owned();
    });
    assert_eq!(
        load_error(traversal.root.path(), &context),
        PackageError::UnsafePath
    );

    let absolute = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    rewrite_unsigned(absolute.root.path(), |manifest| {
        manifest.files[0].path = "/absolute".to_owned();
    });
    assert_eq!(
        load_error(absolute.root.path(), &context),
        PackageError::UnsafePath
    );

    let noncanonical_path = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    rewrite_unsigned(noncanonical_path.root.path(), |manifest| {
        manifest.files[0].path = "source//registry.yaml".to_owned();
    });
    assert_eq!(
        load_error(noncanonical_path.root.path(), &context),
        PackageError::UnsafePath
    );

    let nonregular = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let path = first_generated_path(nonregular.root.path());
    fs::remove_file(&path).expect("listed file removes");
    fs::create_dir(&path).expect("non-regular replacement creates");
    assert_eq!(
        load_error(nonregular.root.path(), &context),
        PackageError::Envelope
    );

    let noncanonical = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let path = noncanonical.root.path().join("package.json");
    let mut bytes = fs::read(&path).expect("manifest reads");
    bytes.push(b'\n');
    fs::write(&path, bytes).expect("noncanonical manifest writes");
    refresh_shared_package_envelope(noncanonical.root.path());
    assert_eq!(
        load_error(noncanonical.root.path(), &context),
        PackageError::CanonicalJson
    );
}

#[test]
fn successor_migration_plan_rederivation_rejects_tampered_closure() {
    let first = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let prior_revision = first.digest();
    let context = local_context();
    let build_successor = || {
        PackageFixture::build(
            Some(&prior_revision),
            fingerprint(1),
            PlanChoice::SecondTable,
        )
    };

    let valid = build_successor();
    let valid_package =
        load_package(valid.root.path(), &context).expect("untampered successor package loads");
    assert!(valid_package.manifest().migration_plan.statements.len() > 1);
    assert_eq!(
        valid_package
            .manifest()
            .migration_plan
            .prior_baseline
            .as_ref()
            .map(|baseline| baseline.package_digest.as_str()),
        Some(prior_revision.as_str())
    );

    let omitted = build_successor();
    rewrite_unsigned(omitted.root.path(), |manifest| {
        manifest.migration_plan.statements.pop();
    });
    assert_eq!(
        load_error(omitted.root.path(), &context),
        PackageError::MigrationPlan
    );

    let forged_baseline = build_successor();
    rewrite_unsigned(forged_baseline.root.path(), |manifest| {
        manifest
            .migration_plan
            .prior_baseline
            .as_mut()
            .expect("successor carries prior baseline")
            .package_digest = fingerprint(9);
    });
    assert_eq!(
        load_error(forged_baseline.root.path(), &context),
        PackageError::MigrationPlan
    );

    let forged_changes = build_successor();
    rewrite_unsigned(forged_changes.root.path(), |manifest| {
        manifest.migration_plan.changes.clear();
    });
    assert_eq!(
        load_error(forged_changes.root.path(), &context),
        PackageError::MigrationPlan
    );

    let reordered = build_successor();
    rewrite_unsigned(reordered.root.path(), |manifest| {
        manifest.migration_plan.statements.swap(0, 1);
    });
    assert_eq!(
        load_error(reordered.root.path(), &context),
        PackageError::MigrationPlan
    );

    let extra = build_successor();
    rewrite_unsigned(extra.root.path(), |manifest| {
        let extra = manifest.migration_plan.statements[0].clone();
        manifest.migration_plan.statements.push(extra);
    });
    assert_eq!(
        load_error(extra.root.path(), &context),
        PackageError::MigrationPlan
    );
}

#[cfg(unix)]
#[test]
fn package_refuses_symlinks_and_production_writable_permissions() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let local = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let artifact = first_generated_path(local.root.path());
    let target = local.root.path().join("ordinary-target");
    fs::write(&target, fs::read(&artifact).expect("artifact reads")).expect("target writes");
    fs::remove_file(&artifact).expect("artifact removes");
    symlink(&target, &artifact).expect("test symlink creates");
    let context = local_context();
    assert_eq!(
        load_error(local.root.path(), &context),
        PackageError::UnsafePath
    );

    let production = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    fs::set_permissions(production.root.path(), fs::Permissions::from_mode(0o777))
        .expect("test permissions change");
    let context = production.context();
    assert_eq!(
        load_error(production.root.path(), &context),
        PackageError::Permissions
    );
}

#[test]
fn predecessor_package_reports_the_digest_the_database_ledger_is_compared_with() {
    let fixture = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let revision = fixture.digest();
    let predecessor = load_predecessor_package(fixture.root.path(), &local_context())
        .expect("active predecessor package verifies");

    assert_eq!(predecessor.package_id(), "neutral-registry");
    assert_eq!(predecessor.package_digest(), revision);
    assert_eq!(predecessor.schema_fingerprint(), fingerprint(1));
    assert_eq!(predecessor.migration_baseline().package_digest, revision);
    assert_eq!(
        predecessor.migration_baseline().registry_id,
        "neutral-registry"
    );
}

#[test]
fn predecessor_package_refuses_altered_or_forged_closure_bytes() {
    let altered = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let context = local_context();
    let model_path = governed_model_path(altered.root.path());
    let original = fs::read(&model_path).expect("governed model reads");

    fs::write(&model_path, b"tampered governed model").expect("governed model tamper writes");
    refresh_shared_package_envelope(altered.root.path());
    assert_eq!(
        predecessor_load_error(altered.root.path(), &context),
        PackageError::Integrity
    );
    fs::write(&model_path, original).expect("governed model restores");
    refresh_shared_package_envelope(altered.root.path());

    let forged = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let active_revision = forged.digest();
    let model_path = governed_model_path(forged.root.path());
    let forged_bytes = fs::read(&model_path)
        .expect("governed model reads")
        .into_iter()
        .map(|byte| if byte == b'1' { b'2' } else { byte })
        .collect::<Vec<_>>();
    fs::write(&model_path, &forged_bytes).expect("forged governed model writes");
    rewrite_unsigned(forged.root.path(), |manifest| {
        let entry = manifest
            .files
            .iter_mut()
            .find(|entry| entry.role == PackageFileRole::GovernedModel)
            .expect("governed model entry exists");
        entry.size = forged_bytes.len() as u64;
        entry.sha256 = format!("sha256:{}", hex(&Sha256::digest(&forged_bytes)));
    });
    // A consistently rehashed forgery of the governed model is refused: the
    // running compiler does not derive it from the packaged sources, so it is
    // never mistaken for the active package the caller compares it with.
    assert_ne!(forged.digest(), active_revision);
    assert_eq!(
        predecessor_load_error(forged.root.path(), &context),
        PackageError::PredecessorUnreadable
    );
}

#[test]
fn package_without_the_shared_envelope_is_refused_by_every_reader() {
    let fixture = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    strip_shared_package_envelope(fixture.root.path());

    assert_eq!(
        load_error(fixture.root.path(), &local_context()),
        PackageError::Envelope
    );
    assert_eq!(
        predecessor_load_error(fixture.root.path(), &local_context()),
        PackageError::Envelope
    );
    assert_eq!(
        registry_breg::package::inspect_package_integrity(fixture.root.path())
            .err()
            .expect("integrity inspection refuses a package without SHA256SUMS"),
        PackageError::Envelope
    );
}

#[test]
fn predecessor_verification_does_not_weaken_successor_plan_checks() {
    let legacy_revision = "legacy-compiler-source-revision";
    let legacy = legacy_compiler_fixture(legacy_revision);
    let active_revision = legacy.digest();
    load_predecessor_package(legacy.root.path(), &legacy.context())
        .expect("legacy active predecessor verifies for planning");

    let successor = PackageFixture::build(
        Some(&active_revision),
        fingerprint(2),
        PlanChoice::SecondTable,
    );
    rewrite_unsigned(successor.root.path(), |manifest| {
        manifest.migration_plan.changes.clear();
    });
    let activation_context = local_context();
    assert_eq!(
        load_error(successor.root.path(), &activation_context),
        PackageError::MigrationPlan
    );
}

#[test]
fn policy_only_snapshot_grant_addition_prepares_and_loads_successor_without_reviewed_migration() {
    assert_policy_only_snapshot_grant_delta_prepares_and_loads(false, true);
}

#[test]
fn policy_only_snapshot_grant_removal_prepares_and_loads_successor_without_reviewed_migration() {
    assert_policy_only_snapshot_grant_delta_prepares_and_loads(true, false);
}

#[test]
fn query_shape_rewrite_with_additive_field_requires_reviewed_migration() {
    let baseline_module_bytes = temporal_policy_module_bytes(true);
    let baseline_module =
        parse_module_yaml(&baseline_module_bytes).expect("baseline module parses");
    let baseline = prepare_package(build_request(BuildRequestParts {
        prior_revision: None,
        schema_fingerprint: fingerprint(1),
        project_bytes: project_bytes(&module_digest(&baseline_module)),
        module_bytes: baseline_module_bytes,
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    }))
    .expect("baseline package prepares");
    let active_revision = baseline.package_digest().unwrap().to_owned();

    let successor_module_bytes = temporal_policy_module_bytes_with(
        true,
        r#",{"id":"review-note","type":"string","maximumLength":120,"classification":"internal"}"#,
        r#", "allowCount": true"#,
    );
    let successor_module =
        parse_module_yaml(&successor_module_bytes).expect("successor module parses");
    let successor_project_bytes = project_bytes(&module_digest(&successor_module));
    let successor_registry = compile_project(
        &parse_project_yaml(&successor_project_bytes).expect("successor project parses"),
        std::slice::from_ref(&successor_module),
        CompileProfile::Production,
    )
    .expect("successor compiles");
    let change_set =
        compiled_registry_change_set(baseline.registry(), &successor_registry, &active_revision);
    assert!(change_set.changes.iter().any(|change| {
        change.code == CompiledRegistryChangeCode::QueryInventoryChanged
            && change.class == CompiledRegistryChangeClass::AccessOrDisclosureChange
    }));
    assert!(change_set_to_applicable_migration_plan(&change_set).is_err());
    let refused = prepare_package(build_request(BuildRequestParts {
        prior_revision: Some(&active_revision),
        schema_fingerprint: fingerprint(2),
        project_bytes: successor_project_bytes,
        module_bytes: successor_module_bytes,
        migration_plan: PackageMigrationPlanInput::Successor {
            prior_registry: Box::new(baseline.registry().clone()),
        },
    }));

    assert_eq!(refused.err(), Some(PackageError::MigrationPlan));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_only_snapshot_grant_add_and_remove_apply_without_ddl() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs prerequisite");
    let (mut migration, migration_task) = database.connect_migration().await;

    let first = publish_temporal_policy_package(
        None,
        fingerprint(1),
        temporal_policy_module_bytes(false),
        PackageMigrationPlanInput::InitialCompiledDdl,
    );
    let provisional_first = load_package(first.path(), &local_context())
        .expect("initial temporal policy package verifies before fingerprinting");
    database
        .provision_policy_roles(provisional_first.registry())
        .await;
    let transaction = migration
        .transaction()
        .await
        .expect("initial temporal policy fingerprint transaction starts");
    install_compiled_schema(
        &transaction,
        provisional_first.registry(),
        &database.runtime_role,
    )
    .await
    .expect("initial temporal policy schema installs for fingerprinting");
    let first_catalog = ExpectedManagedCatalog::compiled(provisional_first.registry());
    let first_fingerprint =
        managed_schema_fingerprint(&transaction, &database.runtime_role, &first_catalog)
            .await
            .expect("initial temporal policy fingerprint derives");
    transaction
        .rollback()
        .await
        .expect("initial temporal policy fingerprint transaction rolls back");
    rewrite_unsigned(first.path(), |manifest| {
        manifest.schema_fingerprint.clone_from(&first_fingerprint);
    });
    let verified_first = load_package(first.path(), &local_context())
        .expect("initial temporal policy package reloads with exact fingerprint");
    let active_first = apply_package(
        &database,
        &verified_first,
        ApplyPrecondition::InitialActivation,
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await
    .expect("initial temporal policy package applies");

    let add_snapshot = publish_temporal_policy_package(
        Some(&active_first.package_digest),
        active_first.schema_fingerprint.clone(),
        temporal_policy_module_bytes(true),
        PackageMigrationPlanInput::Successor {
            prior_registry: Box::new(verified_first.registry().clone()),
        },
    );
    let add_context = local_context();
    let verified_add =
        load_package(add_snapshot.path(), &add_context).expect("snapshot grant successor verifies");
    assert!(verified_add.manifest().migration_plan.statements.is_empty());
    let active_add = apply_package(
        &database,
        &verified_add,
        ApplyPrecondition::Successor {
            current: &active_first,
        },
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await
    .expect("metadata-only snapshot grant applies");

    let remove_snapshot = publish_temporal_policy_package(
        Some(&active_add.package_digest),
        active_add.schema_fingerprint.clone(),
        temporal_policy_module_bytes(false),
        PackageMigrationPlanInput::Successor {
            prior_registry: Box::new(verified_add.registry().clone()),
        },
    );
    let remove_context = local_context();
    let verified_remove = load_package(remove_snapshot.path(), &remove_context)
        .expect("snapshot revocation successor verifies");
    assert!(verified_remove
        .manifest()
        .migration_plan
        .statements
        .is_empty());
    let active_remove = apply_package(
        &database,
        &verified_remove,
        ApplyPrecondition::Successor {
            current: &active_add,
        },
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await
    .expect("metadata-only snapshot revocation applies");
    assert_eq!(
        ledger_apply_order(&database, &active_remove.activation_id).await,
        3
    );
    assert_eq!(
        active_remove.schema_fingerprint,
        active_first.schema_fingerprint
    );

    migration_task.abort();
    database.cleanup().await;
}

fn assert_reconcile_report_identity(
    report: &ReconcileReport,
    status: &ActivationStatus,
    target_digest: &str,
) {
    assert_eq!(
        report.maintenance_status.as_ref(),
        Some(&status.maintenance_status)
    );
    assert_eq!(
        report.maintenance_target_package_digest,
        status.maintenance_target_package_digest
    );
    assert_eq!(
        report.active_package_digest.as_ref(),
        Some(&status.identity.package_digest)
    );
    assert_eq!(report.target_package_digest, target_digest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconciliation_retains_history_for_an_interrupted_metadata_only_successor() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs prerequisite");
    let lock_timeout = Duration::from_secs(5);
    let statement_timeout = Duration::from_secs(10);
    let initial_root = publish_temporal_policy_package(
        None,
        fingerprint(1),
        package_history_module_bytes(false),
        PackageMigrationPlanInput::InitialCompiledDdl,
    );
    let provisional = load_package(initial_root.path(), &local_context()).unwrap();
    let fingerprint = measure_fresh_compiled_schema(&database, provisional.registry()).await;
    rewrite_unsigned(initial_root.path(), |manifest| {
        manifest.schema_fingerprint.clone_from(&fingerprint);
    });
    let initial = load_package(initial_root.path(), &local_context()).unwrap();
    let current = apply_package(
        &database,
        &initial,
        ApplyPrecondition::InitialActivation,
        lock_timeout,
        statement_timeout,
    )
    .await
    .expect("initial package applies");
    let app = package_history_router(&database, initial_root.path(), &current).await;
    let earlier_record = create_history_record(&app, "earlier").await;
    let earlier_path = format!("/v1/records/neutral-records/{earlier_record}/revisions");
    let (status, earlier_history) =
        package_history_request(&app, Method::GET, &earlier_path, None).await;
    assert_eq!(status, StatusCode::OK, "{earlier_history}");
    assert_eq!(
        earlier_history["items"][0]["domainData"],
        json!({"code": "earlier"})
    );
    drop(app);
    let current_descriptor = retained_history_descriptor(&database, &current.activation_id)
        .await
        .expect("initial activation retained its descriptor");

    let target_root = publish_temporal_policy_package(
        Some(&current.package_digest),
        fingerprint,
        package_history_module_bytes(true),
        PackageMigrationPlanInput::Successor {
            prior_registry: Box::new(initial.registry().clone()),
        },
    );
    let target = load_package(target_root.path(), &local_context()).unwrap();
    assert_ne!(target.package_digest(), current.package_digest);
    assert!(target.manifest().migration_plan.statements.is_empty());

    let (mut blocker, blocker_task) = database.connect_migration().await;
    let blocker_pid: i32 = blocker
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let held = blocker.transaction().await.unwrap();
    // Let apply read the current descriptor and durably pin the target, then
    // pause its insert of the target descriptor until we interrupt that apply.
    held.batch_execute("LOCK TABLE registry_internal.registry_history_schemas IN SHARE MODE")
        .await
        .expect("test blocks descriptor writes while permitting reads");
    let read_status = || async {
        read_activation_status(
            &database.migration_config,
            &database.migration_role,
            ApplyTimeouts::new(lock_timeout, statement_timeout).unwrap(),
        )
        .await
        .unwrap()
        .expect("database has a recorded activation")
    };
    let pinned = {
        let apply = apply_package(
            &database,
            &target,
            ApplyPrecondition::Successor { current: &current },
            lock_timeout,
            statement_timeout,
        );
        tokio::pin!(apply);
        let pid = tokio::select! {
            result = &mut apply => panic!("apply exited before the descriptor write: {result:?}"),
            pid = wait_for_blocked_apply_backend(
                &database.admin,
                database.migration_role.as_str(),
                blocker_pid,
            ) => pid,
        };
        let pinned = read_status().await;
        assert_eq!(pinned.identity, current);
        assert_eq!(pinned.maintenance_status, "applying");
        assert_eq!(
            pinned.maintenance_target_package_digest.as_deref(),
            Some(target.package_digest())
        );
        let [_, pending] = pinned.ledger.as_slice() else {
            panic!("ledger holds the initial activation and one pinned successor");
        };
        assert_eq!(pending.package_digest, target.package_digest());
        assert_eq!(pending.migration_kind, "metadata-only");
        assert!(database
            .admin
            .query_one("SELECT pg_terminate_backend($1)", &[&pid])
            .await
            .expect("test interrupts its own blocked apply backend")
            .get::<_, bool>(0));
        assert_eq!(apply.await.err(), Some(MigrationError::ApplyFailed));
        pinned
    };
    held.rollback()
        .await
        .expect("test releases descriptor write lock");
    drop(blocker);
    blocker_task.abort();
    assert_eq!(read_status().await, pinned);
    let pending = &pinned.ledger[1];
    assert!(
        retained_history_descriptor(&database, &pending.activation_id)
            .await
            .is_none()
    );

    let current_catalog = ExpectedManagedCatalog::compiled(initial.registry());
    let audit = database.activation_audit();
    let reconcile = |audit| {
        reconcile_failed_migration(ReconcileRequest {
            config: &database.migration_config,
            target_package: &target,
            current: &current,
            current_catalog: ReconcileActiveCatalog::Compiled(&current_catalog),
            migration_role: &database.migration_role,
            runtime_role: &database.runtime_role,
            timeouts: ReconcileTimeouts::new(lock_timeout, statement_timeout).unwrap(),
            audit,
            operator_reference: "recover-metadata-history",
            events: registry_breg::proposal_events::ActivationEventCapture::new("reconcile-test"),
        })
    };
    let assessed = reconcile(ReconcileAudit::Assess(audit.profile()))
        .await
        .expect("assessment can bind the pinned metadata-only successor");
    assert_eq!(assessed.outcome, ReconcileOutcome::Completable);
    assert!(!assessed.executed);
    assert_reconcile_report_identity(&assessed, &pinned, target.package_digest());
    assert_eq!(read_status().await, pinned);
    assert!(
        retained_history_descriptor(&database, &pending.activation_id)
            .await
            .is_none()
    );

    let completed = reconcile(ReconcileAudit::Execute(&audit))
        .await
        .expect("reconciliation can complete the pinned metadata-only successor");
    assert_eq!(completed.outcome, ReconcileOutcome::Completable);
    assert!(completed.executed);
    let ready = read_status().await;
    assert_reconcile_report_identity(&completed, &ready, target.package_digest());
    assert_eq!(ready.maintenance_status, "ready");
    assert!(ready.maintenance_target_package_digest.is_none());
    assert_eq!(ready.identity.activation_id, pending.activation_id);
    assert_eq!(ready.identity.package_digest, target.package_digest());
    assert_eq!(
        ready.identity.schema_fingerprint,
        current.schema_fingerprint
    );
    assert_eq!(ready.ledger.len(), 2);
    assert_eq!(ready.ledger[0], pinned.ledger[0]);
    assert_eq!(ready.active_entry().unwrap().outcome, "applied");
    assert_eq!(
        retained_history_descriptor(&database, &current.activation_id).await,
        Some(current_descriptor),
    );
    let target_descriptor = retained_history_descriptor(&database, &pending.activation_id).await;

    let app = package_history_router(&database, target_root.path(), &ready.identity).await;
    let (status, retained_history) =
        package_history_request(&app, Method::GET, &earlier_path, None).await;
    assert_eq!(status, StatusCode::OK, "{retained_history}");
    assert_eq!(retained_history["items"], earlier_history["items"]);
    let later_record = create_history_record(&app, "later").await;
    let later_path = format!("/v1/records/neutral-records/{later_record}/revisions");
    let (status, later_history) =
        package_history_request(&app, Method::GET, &later_path, None).await;
    drop(app);
    database.cleanup().await;

    assert_eq!(
        status,
        StatusCode::OK,
        "ready activation {} retained a descriptor: {}. Revision read: {later_history}",
        pending.activation_id,
        target_descriptor.is_some(),
    );
    assert_eq!(later_history["items"][0]["revisionId"], "1");
    assert_eq!(
        later_history["items"][0]["domainData"],
        json!({"code": "later"})
    );
    let expected =
        HistorySchemaDescriptor::from_compiled_registry(target.registry(), &pending.activation_id);
    assert_eq!(
        target_descriptor,
        Some(serialize_descriptor(&expected).unwrap())
    );
}

fn package_history_module_bytes(snapshot: bool) -> Vec<u8> {
    let mut module = serde_json::from_slice::<Value>(&temporal_policy_module_bytes(snapshot))
        .expect("temporal policy fixture is JSON");
    let profiles = &mut module["recordTypes"]["neutral-record"]["accessProfiles"];
    profiles["reader"]["operations"] = json!(["get", "list", "revisions"]);
    profiles["reader"]["revisionAccess"] = json!(true);
    profiles["writer"] = json!({
        "principalClaim": "principal",
        "operations": ["create"],
        "readableFields": ["code"],
        "writableFields": ["code"],
        "requiredScopes": ["records:write"],
        "rowBoundaries": "unrestricted"
    });
    serde_json::to_vec(&module).expect("package history module serializes")
}

async fn retained_history_descriptor(
    database: &TestDatabase,
    activation_id: &str,
) -> Option<Vec<u8>> {
    database
        .admin
        .query_opt(
            "SELECT descriptor FROM registry_internal.registry_history_schemas
             WHERE package_revision = $1",
            &[&activation_id],
        )
        .await
        .expect("test can inspect the activation's history descriptor")
        .map(|row| row.get(0))
}

async fn package_history_router(
    database: &TestDatabase,
    package_dir: &Path,
    expected: &ExpectedRegistryIdentity,
) -> axum::Router {
    let pool = database
        .runtime_config
        .build_pool()
        .expect("runtime pool builds");
    let mut runtime = pool.get_for_test().await.expect("runtime connects");
    let startup = prepare_startup(
        package_dir,
        &local_context(),
        DATABASE,
        &mut runtime,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("active package is listener-ready");
    assert_eq!(startup.expected_identity(), expected);
    drop(runtime);

    let registry = Arc::new(startup.package().registry().clone());
    let lock = startup.lock_key();
    let timeout = Duration::from_secs(2);
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x6d; 32].into())
            .expect("test audit profile is keyed"),
    );
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x4d; 32]), Duration::from_secs(300))
            .expect("test cursor key is valid"),
    );
    let records = Arc::new(PostgresRecordReadService::new(
        pool.clone(),
        Arc::clone(&registry),
        expected.clone(),
        lock,
        timeout,
        audit.clone(),
        Arc::clone(&cursors),
    ));
    let mutations = Arc::new(PostgresRecordMutationService::new(
        pool.clone(),
        Arc::clone(&registry),
        expected.clone(),
        INSTANCE,
        lock,
        timeout,
        audit.clone(),
    ));
    let revisions = Arc::new(PostgresRevisionReadService::new(
        pool,
        Arc::clone(&registry),
        expected.clone(),
        lock,
        timeout,
        audit,
    ));
    router(Arc::new(
        HttpService::new(
            registry,
            ReadRuntimeIdentity {
                package_revision: expected.activation_id.clone(),
                schema_fingerprint: expected.schema_fingerprint.clone(),
            },
            records,
            Arc::new(PackageHistoryReady),
            cursors,
        )
        .with_postgres_mutations(mutations)
        .with_postgres_revisions(revisions),
    ))
}

struct PackageHistoryReady;

impl ReadinessProbe for PackageHistoryReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

async fn create_history_record(app: &axum::Router, code: &str) -> String {
    let (status, body) = package_history_request(
        app,
        Method::POST,
        "/v1/records/neutral-records?accessProfile=writer",
        Some(code),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["data"]["recordId"]
        .as_str()
        .expect("create response contains the record ID")
        .to_owned()
}

async fn package_history_request(
    app: &axum::Router,
    method: Method,
    path: &str,
    code: Option<&str>,
) -> (StatusCode, Value) {
    let builder = Request::builder().method(method).uri(path);
    let mut request = match code {
        Some(code) => builder
            .header("content-type", "application/json")
            .header("idempotency-key", format!("package-history-{code}"))
            .body(Body::from(json!({"data": {"code": code}}).to_string())),
        None => builder.body(Body::empty()),
    }
    .expect("history test request builds");
    request.extensions_mut().insert(
        VerifiedRequestClaims::authenticated(
            "principal",
            "package-reader",
            BTreeSet::from(["records:write".to_owned()]),
            None,
            BTreeMap::new(),
        )
        .expect("history test claims are valid"),
    );
    let response = app.clone().oneshot(request).await.expect("router responds");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("history test response is bounded");
    let body = serde_json::from_slice(&bytes).expect("history test response is JSON");
    (status, body)
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reviewed_metadata_only_query_access_change_applies_without_dummy_sql() {
    reviewed_metadata_only_query_access_change(true).await;
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_reviewed_metadata_only_activation_preserves_predecessor_catalog() {
    reviewed_metadata_only_query_access_change(false).await;
}

#[cfg(feature = "tooling")]
async fn reviewed_metadata_only_query_access_change(exact_target: bool) {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs prerequisite");
    let hidden_note_field =
        r#",{"id":"review-note","type":"string","maximumLength":120,"classification":"internal"}"#;
    let first = publish_temporal_policy_package(
        None,
        fingerprint(1),
        temporal_policy_module_bytes_with(true, hidden_note_field, ""),
        PackageMigrationPlanInput::InitialCompiledDdl,
    );
    let provisional_first = load_package(first.path(), &local_context())
        .expect("initial package verifies before fingerprinting");
    let first_fingerprint =
        measure_fresh_compiled_schema(&database, provisional_first.registry()).await;
    rewrite_unsigned(first.path(), |manifest| {
        manifest.schema_fingerprint.clone_from(&first_fingerprint);
    });
    let verified_first = load_package(first.path(), &local_context())
        .expect("initial package reloads with exact fingerprint");
    let mut active_first = apply_package(
        &database,
        &verified_first,
        ApplyPrecondition::InitialActivation,
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await
    .expect("initial package applies");

    let (migration, migration_task) = database.connect_migration().await;
    let prior_catalog = if exact_target {
        ExpectedManagedCatalog::compiled(verified_first.registry())
    } else {
        // Model the supported v0.51 inventory so ACL reconciliation has
        // engine-owned DDL to roll back on a fingerprint refusal.
        migration
            .batch_execute(
                "DROP TABLE registry_internal.registry_prepared_indexes;
                 DROP TABLE registry_internal.registry_proposal_review_ask_form_entries;
                 DROP TABLE registry_internal.registry_proposal_form_entries;
                 DROP TABLE registry_internal.registry_proposal_messages;
                 ALTER TABLE registry_internal.registry_proposal_state
                     DROP COLUMN subject_reference,
                     DROP COLUMN party_read_position,
                     DROP COLUMN official_read_position;",
            )
            .await
            .expect("test restores v0.51 Proposal storage");
        database.reinstall_earlier_delivery_tables().await;
        let catalog = v051_predecessor_catalog_for_test(verified_first.registry());
        active_first.schema_fingerprint =
            managed_schema_fingerprint(&migration, &database.runtime_role, &catalog)
                .await
                .expect("v0.51 predecessor fingerprint measures");
        assert_ne!(active_first.schema_fingerprint, first_fingerprint);
        assert_eq!(
            migration
                .execute(
                    "UPDATE registry_internal.registry_state SET schema_fingerprint = $1",
                    &[&active_first.schema_fingerprint],
                )
                .await
                .expect("test seals the predecessor fingerprint"),
            1
        );
        catalog
    };

    let successor_module_bytes =
        String::from_utf8(temporal_policy_module_bytes_with(true, hidden_note_field, ""))
            .expect("module fixture is UTF-8")
            .replace(
                r#""readableFields":["person","valid-from","valid-to"],"filterableFields":["person","valid-from"]"#,
                r#""readableFields":["person","valid-from","valid-to","review-note"],"filterableFields":["person","valid-from","review-note"]"#,
            )
            .into_bytes();
    let successor_module =
        parse_module_yaml(&successor_module_bytes).expect("successor module parses");
    let successor_project_bytes = project_bytes(&module_digest(&successor_module));
    let successor_registry = compile_project(
        &parse_project_yaml(&successor_project_bytes).expect("successor project parses"),
        std::slice::from_ref(&successor_module),
        CompileProfile::Production,
    )
    .expect("successor compiles");
    let change_set = compiled_registry_change_set(
        verified_first.registry(),
        &successor_registry,
        &active_first.package_digest,
    );
    assert!(change_set_to_applicable_migration_plan(&change_set).is_err());
    assert!(change_set.changes.iter().any(|change| {
        change.code == CompiledRegistryChangeCode::QueryInventoryChanged
            && change.class == CompiledRegistryChangeClass::AccessOrDisclosureChange
    }));
    let declared = if exact_target {
        first_fingerprint.clone()
    } else {
        fingerprint(7)
    };
    let review = metadata_only_review_source(
        &change_set.changes,
        &active_first.package_digest,
        &active_first.schema_fingerprint,
        &declared,
    );
    let successor = publish_temporal_policy_package(
        Some(&active_first.package_digest),
        declared.clone(),
        successor_module_bytes,
        PackageMigrationPlanInput::ReviewedSuccessor {
            prior_registry: Box::new(verified_first.registry().clone()),
            prior_schema_fingerprint: active_first.schema_fingerprint.clone(),
            migrations: vec![review],
        },
    );
    let successor_context = local_context();
    let verified_successor = load_package(successor.path(), &successor_context)
        .expect("reviewed metadata-only successor verifies");
    assert!(verified_successor
        .manifest()
        .migration_plan
        .statements
        .is_empty());
    let result = apply_package(
        &database,
        &verified_successor,
        ApplyPrecondition::Successor {
            current: &active_first,
        },
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await;
    let status = read_activation_status(
        &database.migration_config,
        &database.migration_role,
        ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(60))
            .expect("status timeouts are bounded"),
    )
    .await
    .expect("activation status reads")
    .expect("an activation is recorded");
    let [_, target] = status.ledger.as_slice() else {
        panic!("one predecessor and one activation attempt are recorded");
    };
    assert_eq!(target.package_digest, verified_successor.package_digest());
    assert_eq!(target.migration_kind, "reviewed");
    let durable_steps: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_migration_steps
             WHERE activation_id = $1::text::uuid",
            &[&target.activation_id],
        )
        .await
        .expect("target checkpoints are readable")
        .get(0);
    assert_eq!(durable_steps, 0);

    if exact_target {
        let active_successor =
            result.expect("reviewed metadata-only successor applies without dummy SQL");
        assert_eq!(target.apply_order, 2);
        assert_eq!(target.outcome, "applied");
        assert_eq!(active_successor.schema_fingerprint, first_fingerprint);
    } else {
        assert_eq!(
            result.err(),
            Some(MigrationError::SchemaFingerprintMismatchAfterMaintenance {
                declared,
                measured: first_fingerprint,
            })
        );
        assert_eq!(status.identity, active_first);
        assert_eq!(status.maintenance_status, "failed");
        assert_eq!(
            status.maintenance_target_package_digest.as_deref(),
            Some(verified_successor.package_digest())
        );
        assert_eq!(target.outcome, "failed");
        assert_eq!(
            managed_schema_fingerprint(&migration, &database.runtime_role, &prior_catalog)
                .await
                .expect("refused target leaves the full v0.51 inventory intact"),
            active_first.schema_fingerprint
        );
    }

    migration_task.abort();
    database.cleanup().await;
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reviewed_timer_successor_plan_reports_bounded_activation_preview() {
    let database = TestDatabase::create(1).await;
    let initial_root = publish_timer_preview_package(
        None,
        fingerprint(1),
        timer_preview_project_bytes("activates-at"),
        PackageMigrationPlanInput::InitialCompiledDdl,
    );
    let provisional = load_package(initial_root.path(), &local_context())
        .expect("initial timer package verifies before fingerprinting");
    let initial_fingerprint =
        measure_fresh_compiled_schema(&database, provisional.registry()).await;
    rewrite_unsigned(initial_root.path(), |manifest| {
        manifest.schema_fingerprint.clone_from(&initial_fingerprint);
    });
    let initial = load_package(initial_root.path(), &local_context())
        .expect("initial timer package reloads with its exact catalog");
    let active = apply_package(
        &database,
        &initial,
        ApplyPrecondition::InitialActivation,
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await
    .expect("initial timer package applies");

    let successor_project_bytes = timer_preview_project_bytes("alternate-activates-at");
    let successor_project =
        parse_project_yaml(&successor_project_bytes).expect("successor timer project parses");
    let successor_registry = compile_project(&successor_project, &[], CompileProfile::Production)
        .expect("successor timer project compiles");
    let change_set = compiled_registry_change_set(
        initial.registry(),
        &successor_registry,
        &active.package_digest,
    );
    assert!(change_set.changes.iter().any(|change| {
        change.code == CompiledRegistryChangeCode::TimerChanged
            && change.class == CompiledRegistryChangeClass::AccessOrDisclosureChange
    }));
    let review = metadata_only_review_source(
        &change_set.changes,
        &active.package_digest,
        &active.schema_fingerprint,
        &active.schema_fingerprint,
    );
    let successor_root = publish_timer_preview_package(
        Some(&active.package_digest),
        active.schema_fingerprint.clone(),
        successor_project_bytes,
        PackageMigrationPlanInput::ReviewedSuccessor {
            prior_registry: Box::new(initial.registry().clone()),
            prior_schema_fingerprint: active.schema_fingerprint.clone(),
            migrations: vec![review],
        },
    );
    let successor = load_package(successor_root.path(), &local_context())
        .expect("reviewed timer successor verifies");
    let audit_before = database.activation_audit_entries().len();
    database.provision_policy_roles(successor.registry()).await;
    let planned = plan_verified_package(ApplyVerifiedPackageRequest::plan(
        &database.migration_config,
        &successor,
        ActivationDeployment::new("local", INSTANCE, DATABASE),
        ApplyPrecondition::Successor { current: &active },
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(60))
            .expect("preview timeouts are bounded"),
    ))
    .await
    .expect("reviewed timer successor plans");
    assert_eq!(planned.activation, PlannedActivation::Successor);
    assert_eq!(planned.timer_previews.len(), 1);
    let preview = &planned.timer_previews[0];
    assert_eq!(preview.definition.record_type, "contact");
    assert_eq!(preview.definition.timer, "activate");
    assert_eq!(
        preview.definition.change,
        registry_breg::timer_activation_preview::TimerActivationChange::Changed
    );
    assert_eq!(
        preview.cached_predecessor.basis,
        registry_breg::timer_activation_preview::TimerCachedPredecessorBasis::CurrentMarkerActiveBindingCache
    );
    assert_eq!(preview.cached_predecessor.observed_unfinished_count, 0);
    assert_eq!(preview.cached_predecessor.earliest_due_at, None);
    assert!(!preview.cached_predecessor.has_stale_revisions);
    assert!(!preview.cached_predecessor.truncated);
    assert_eq!(database.activation_audit_entries().len(), audit_before);

    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timer_store_successor_resumes_exact_catalog_without_replaying_compiler_ddl() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs prerequisite");
    let base = compile_fixture_registry(PlanChoice::Schema);
    let candidate = compile_fixture_registry(PlanChoice::SecondTable);
    let initial_fingerprint = measure_fresh_compiled_schema(&database, &base).await;
    let target_fingerprint = measure_fresh_compiled_schema(&database, &candidate).await;
    let initial_root = PackageFixture::build(None, initial_fingerprint, PlanChoice::Schema);
    let initial =
        load_package(initial_root.root.path(), &local_context()).expect("initial package verifies");
    let lock_timeout = Duration::from_secs(1);
    let statement_timeout = Duration::from_secs(5);
    let active = apply_package(
        &database,
        &initial,
        ApplyPrecondition::InitialActivation,
        lock_timeout,
        statement_timeout,
    )
    .await
    .expect("initial package applies");

    // Reconstruct the predecessor's engine inventory on this disposable
    // database while retaining the activation and history set up by apply.
    let mut baseline = CompiledRegistryMigrationBaseline::from_compiled(
        initial.package_digest(),
        initial.registry(),
    );
    assert!(baseline
        .engine_features
        .remove(&PackageEngineFeature::RecordTimerStore));
    let (mut migration, migration_task) = database.connect_migration().await;
    migration
        .batch_execute(
            "DROP FUNCTION registry_internal.prune_record_timer_retention(integer);
             DROP TABLE registry_internal.registry_record_timer_attempts,
                        registry_internal.registry_record_timer_current,
                        registry_internal.registry_record_timer_generations,
                        registry_internal.registry_record_timer_bindings,
                        registry_internal.registry_record_timer_control;",
        )
        .await
        .expect("test restores the catalog without the timer store");
    let candidate_root = TempRoot::create();
    let module_bytes = module_bytes(PlanChoice::SecondTable);
    let module = parse_module_yaml(&module_bytes).expect("successor module parses");
    prepare_package(build_request(BuildRequestParts {
        prior_revision: Some(initial.package_digest()),
        schema_fingerprint: target_fingerprint.clone(),
        project_bytes: project_bytes(&module_digest(&module)),
        module_bytes,
        migration_plan: PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(baseline),
        },
    }))
    .expect("timer-store successor prepares")
    .publish_to_directory(candidate_root.path())
    .expect("timer-store successor publishes");
    let successor = load_package(candidate_root.path(), &local_context())
        .expect("timer-store successor verifies");
    let plan = &successor.manifest().migration_plan;
    assert!(plan.changes.iter().any(|change| {
        change.code == CompiledRegistryChangeCode::RecordTimerStoreAdded
            && change.class == CompiledRegistryChangeClass::CompatibleAdditive
    }));
    let create_table = plan
        .statements
        .iter()
        .find(|statement| statement.sql.starts_with("CREATE TABLE "))
        .expect("successor carries a compiler CREATE TABLE");
    let table = format!(
        "registry_data.{}",
        quote_identifier(&successor.registry().entities()["second-record"].physical_table)
    );

    // Hold the compiler CREATE TABLE until the new ledger row can be
    // locked independently. Apply then commits the exact target catalog
    // and blocks on that row before it can activate the target.
    let (mut ddl_blocker, ddl_blocker_task) = database.connect_migration().await;
    let held_ddl = ddl_blocker
        .transaction()
        .await
        .expect("DDL blocker transaction starts");
    held_ddl
        .batch_execute(&create_table.sql)
        .await
        .expect("uncommitted target table blocks compiler DDL");
    let activation_blocker_pid: i32 = migration
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("activation blocker PID reads")
        .get(0);
    let apply = |lock_timeout| {
        apply_package(
            &database,
            &successor,
            ApplyPrecondition::Successor { current: &active },
            lock_timeout,
            statement_timeout,
        )
    };
    {
        let interrupted = apply(statement_timeout);
        tokio::pin!(interrupted);
        tokio::select! {
            result = &mut interrupted => panic!("apply exited before maintenance: {result:?}"),
            () = wait_for_maintenance_status(&database.admin, "applying") => {}
        }
        let held_activation = migration
            .transaction()
            .await
            .expect("activation blocker transaction starts");
        held_activation
            .query_one(
                "SELECT 1 FROM registry_internal.registry_migrations
             WHERE package_digest = $1 FOR UPDATE",
                &[&successor.package_digest()],
            )
            .await
            .expect("test locks the applying target ledger row");
        held_ddl
            .rollback()
            .await
            .expect("compiler DDL is unblocked");
        ddl_blocker_task.abort();
        let apply_pid = tokio::select! {
            result = &mut interrupted => panic!("apply exited before the activation interlock: {result:?}"),
            pid = wait_for_blocked_apply_backend(
                &database.admin,
                database.migration_role.as_str(),
                activation_blocker_pid,
            ) => pid,
        };
        let terminated: bool = database
            .admin
            .query_one("SELECT pg_terminate_backend($1)", &[&apply_pid])
            .await
            .expect("test interrupts the apply waiting to activate the exact target")
            .get(0);
        assert!(terminated);
        assert_eq!(interrupted.await.err(), Some(MigrationError::ApplyFailed));
        held_activation
            .rollback()
            .await
            .expect("ledger row is unlocked");
    }
    let status = || {
        read_activation_status(
            &database.migration_config,
            &database.migration_role,
            ApplyTimeouts::new(lock_timeout, statement_timeout)
                .expect("status timeouts are bounded"),
        )
    };
    let stopped = status()
        .await
        .expect("stopped status reads")
        .expect("the stopped activation is recorded");
    let [_, target] = stopped.ledger.as_slice() else {
        panic!("one predecessor and one activation attempt are recorded");
    };
    assert_eq!(stopped.identity, active);
    assert_eq!(stopped.maintenance_status, "applying");
    assert_eq!(
        stopped.maintenance_target_package_digest.as_deref(),
        Some(successor.package_digest())
    );
    assert_eq!(target.outcome, "applying");
    let catalog = ExpectedManagedCatalog::compiled(successor.registry());
    assert_eq!(
        managed_schema_fingerprint(&migration, &database.runtime_role, &catalog)
            .await
            .expect("the stopped activation has the exact target catalog"),
        target_fingerprint
    );
    let table_oid = || async {
        database
            .admin
            .query_one("SELECT to_regclass($1)::oid", &[&table])
            .await
            .expect("candidate table OID reads")
            .get::<_, u32>(0)
    };
    let stopped_table_oid = table_oid().await;
    let resumed = apply(lock_timeout)
        .await
        .expect("the exact target resumes without replaying its CREATE TABLE");
    assert_eq!(resumed.activation_id, target.activation_id);
    assert_eq!(resumed.package_digest, successor.package_digest());
    assert_eq!(resumed.schema_fingerprint, target_fingerprint);
    assert_eq!(table_oid().await, stopped_table_oid);
    let ready = status()
        .await
        .expect("resumed status reads")
        .expect("the resumed activation is recorded");
    assert_eq!(ready.identity, resumed);
    assert_eq!(ready.maintenance_status, "ready");
    assert!(ready.maintenance_target_package_digest.is_none());
    assert_eq!(ready.ledger.len(), 2);
    assert_eq!(
        ready.active_entry().expect("active ledger row").outcome,
        "applied"
    );

    migration_task.abort();
    database.cleanup().await;
}

fn assert_policy_only_snapshot_grant_delta_prepares_and_loads(
    baseline_snapshot: bool,
    successor_snapshot: bool,
) {
    let baseline_module_bytes = temporal_policy_module_bytes(baseline_snapshot);
    let baseline_module =
        parse_module_yaml(&baseline_module_bytes).expect("baseline module parses");
    let baseline = prepare_package(build_request(BuildRequestParts {
        prior_revision: None,
        schema_fingerprint: fingerprint(1),
        project_bytes: project_bytes(&module_digest(&baseline_module)),
        module_bytes: baseline_module_bytes,
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    }))
    .expect("baseline package prepares");
    let active_revision = baseline.package_digest().unwrap().to_owned();

    let successor_module_bytes = temporal_policy_module_bytes(successor_snapshot);
    let successor_module =
        parse_module_yaml(&successor_module_bytes).expect("successor module parses");
    let successor = prepare_package(build_request(BuildRequestParts {
        prior_revision: Some(&active_revision),
        schema_fingerprint: fingerprint(2),
        project_bytes: project_bytes(&module_digest(&successor_module)),
        module_bytes: successor_module_bytes,
        migration_plan: PackageMigrationPlanInput::Successor {
            prior_registry: Box::new(baseline.registry().clone()),
        },
    }))
    .expect("snapshot policy delta prepares without reviewed migration");

    assert!(successor
        .manifest()
        .migration_plan
        .changes
        .iter()
        .any(|change| change.code == CompiledRegistryChangeCode::QueryInventoryChanged));
    assert!(successor
        .manifest()
        .migration_plan
        .changes
        .iter()
        .all(|change| {
            matches!(
                change.class,
                CompiledRegistryChangeClass::CompatibleAdditive
                    | CompiledRegistryChangeClass::AccessOrDisclosureChange
            )
        }));
    assert!(successor.manifest().migration_plan.statements.is_empty());

    let root = TempRoot::create();
    successor
        .publish_to_directory(root.path())
        .expect("successor package publishes");
    load_package(root.path(), &local_context()).expect("policy-only successor strict-loads");
}

/// The control for the refusals below: rewriting the temporal metadata with
/// no change leaves a package the predecessor loader still accepts, so each
/// refusal is caused by the change it names and not by the rewrite.
#[test]
fn predecessor_package_loads_after_an_unchanged_temporal_rewrite() {
    let older = PackageFixture::build(None, fingerprint(1), PlanChoice::TemporalSchema);
    rewrite_temporal_metadata(older.root.path(), false, |_| {});
    load_predecessor_package(older.root.path(), &local_context())
        .expect("an unchanged temporal package loads as a predecessor");
}

#[test]
fn predecessor_package_refuses_a_temporal_value_kind_its_fields_do_not_have() {
    let older = PackageFixture::build(None, fingerprint(1), PlanChoice::TemporalSchema);
    rewrite_temporal_metadata(older.root.path(), false, |temporal| {
        let temporal = temporal
            .as_object_mut()
            .expect("temporal binding is an object");
        let other = match temporal["valueKind"]
            .as_str()
            .expect("temporal binding names a value kind")
        {
            "date" => "timestamp",
            "timestamp" => "date",
            kind => panic!("unexpected temporal value kind {kind}"),
        };
        temporal.insert("valueKind".to_owned(), Value::String(other.to_owned()));
    });
    assert_eq!(
        predecessor_load_error(older.root.path(), &local_context()),
        PackageError::PredecessorUnreadable
    );
}

#[test]
fn predecessor_package_refuses_temporal_bindings_without_a_value_kind() {
    let older = PackageFixture::build(None, fingerprint(1), PlanChoice::TemporalSchema);
    rewrite_temporal_metadata(older.root.path(), false, |temporal| {
        temporal
            .as_object_mut()
            .expect("temporal binding is an object")
            .remove("valueKind");
    });
    assert_eq!(
        predecessor_load_error(older.root.path(), &local_context()),
        PackageError::PredecessorUnreadable
    );
}

#[test]
fn predecessor_package_refuses_temporal_scope_fields() {
    let older = PackageFixture::build(None, fingerprint(1), PlanChoice::TemporalSchema);
    rewrite_temporal_metadata(older.root.path(), true, |_| {});
    assert_eq!(
        predecessor_load_error(older.root.path(), &local_context()),
        PackageError::PredecessorUnreadable
    );
}

#[test]
fn production_package_loads_without_signatures_or_a_trust_anchor() {
    let fixture = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let loaded = load_package(fixture.root.path(), &fixture.context())
        .expect("an unsigned package verifies under production strictness");
    assert_eq!(loaded.package_digest(), fixture.digest());
}

#[test]
fn package_file_count_and_size_are_bounded_before_payload_reads() {
    let oversized = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    rewrite_unsigned(oversized.root.path(), |manifest| {
        manifest.files[0].size = 16 * 1024 * 1024 + 1;
    });
    assert_eq!(
        load_error(oversized.root.path(), &local_context()),
        PackageError::Closure
    );

    let excessive_count = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    rewrite_unsigned(excessive_count.root.path(), |manifest| {
        let template = manifest.files[0].clone();
        while manifest.files.len() <= 1_024 {
            let mut entry = template.clone();
            entry.path = format!("source/padding/{:04}", manifest.files.len());
            manifest.files.push(entry);
        }
        manifest
            .files
            .sort_by(|left, right| left.path.cmp(&right.path));
    });
    assert_eq!(
        load_error(excessive_count.root.path(), &local_context()),
        PackageError::Integrity
    );
}

#[test]
fn package_apply_and_startup_errors_are_closed_and_value_free() {
    let rendered = format!(
        "{:?} {:?} {:?}",
        PackageError::Binding,
        MigrationError::ApplyFailed,
        StartupError::DatabaseUnready
    );
    for forbidden in [
        "source/modules/core",
        "CREATE TABLE",
        "signatureHex",
        "public-key-canary",
        "postgresql://",
        "registry_data",
    ] {
        assert!(!rendered.contains(forbidden));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_migration_role_is_refused_before_initial_control_plane_or_ddl() {
    let database = TestDatabase::create(1).await;
    let fixture = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let package = load_package(fixture.root.path(), &local_context())
        .expect("initial package verifies before role enforcement");
    database.provision_policy_roles(package.registry()).await;
    let refused = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.runtime_config,
        &package,
        ActivationDeployment::new("local", INSTANCE, DATABASE),
        ApplyPrecondition::InitialActivation,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(60))
            .expect("test apply timeouts are bounded"),
        database.activation_audit(),
    ))
    .await;
    assert_eq!(
        refused.err(),
        Some(MigrationError::MigrationRoleRefused(
            "migration connection uses the wrong role"
        ))
    );
    let state_table: Option<String> = database
        .admin
        .query_one(
            "SELECT to_regclass('registry_internal.registry_state')::text",
            &[],
        )
        .await
        .expect("the administrator can inspect control-plane absence")
        .get(0);
    assert_eq!(state_table, None);
    database.cleanup().await;
}

/// A database without an administrator-installed prerequisite is refused by
/// plan and apply alike, naming the prerequisite, before maintenance: no
/// registry state is created and no activation is audited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_prerequisite_is_named_by_plan_and_apply_before_maintenance() {
    let database = TestDatabase::create(1).await;
    let root = publish_temporal_policy_package(
        None,
        fingerprint(1),
        temporal_policy_module_bytes(false),
        PackageMigrationPlanInput::InitialCompiledDdl,
    );
    let package = load_package(root.path(), &local_context())
        .expect("initial temporal package verifies before prerequisite enforcement");
    assert!(package.registry().ddl().requires_btree_gist);
    let missing =
        MigrationError::PrerequisiteMissing("administrator-installed btree_gist is required");
    let timeouts = ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(60))
        .expect("test apply timeouts are bounded");

    database.provision_policy_roles(package.registry()).await;
    let planned = plan_verified_package(ApplyVerifiedPackageRequest::plan(
        &database.migration_config,
        &package,
        ActivationDeployment::new("local", INSTANCE, DATABASE),
        ApplyPrecondition::InitialActivation,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        timeouts,
    ))
    .await;
    assert_eq!(planned.err(), Some(missing.clone()));
    let refused = apply_package(
        &database,
        &package,
        ApplyPrecondition::InitialActivation,
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await;
    assert_eq!(refused.err(), Some(missing));
    let state_table: Option<String> = database
        .admin
        .query_one(
            "SELECT to_regclass('registry_internal.registry_state')::text",
            &[],
        )
        .await
        .expect("the administrator can inspect control-plane absence")
        .get(0);
    assert_eq!(state_table, None);
    assert!(database.activation_audit_entries().is_empty());
    database.cleanup().await;
}

/// A signed package whose declared schema fingerprint differs from the
/// catalog its DDL installs is refused by plan and apply before maintenance
/// begins: no control plane, ledger, or audit is written, and startup still
/// finds an uninitialized database rather than a ready one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_schema_fingerprint_mismatch_is_refused_before_maintenance_and_never_ready() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs prerequisite");
    let fixture = PackageFixture::build(None, fingerprint(7), PlanChoice::Schema);
    let initial_context = fixture.context();
    let package = load_package(fixture.root.path(), &initial_context)
        .expect("production-shaped package verifies before catalog apply");
    database.provision_policy_roles(package.registry()).await;
    let planned = plan_verified_package(ApplyVerifiedPackageRequest::plan(
        &database.migration_config,
        &package,
        ActivationDeployment::new("local", INSTANCE, DATABASE),
        ApplyPrecondition::InitialActivation,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(60))
            .expect("test timeouts are bounded"),
    ))
    .await;
    let refused = apply_package(
        &database,
        &package,
        ApplyPrecondition::InitialActivation,
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await;
    for error in [planned.err(), refused.err()] {
        match error {
            Some(MigrationError::SchemaFingerprintMismatch { declared, measured }) => {
                assert_eq!(declared, fingerprint(7));
                assert_ne!(measured, fingerprint(7));
                assert!(measured.starts_with("sha256:"), "{measured}");
            }
            other => panic!("expected a schema fingerprint refusal, got {other:?}"),
        }
    }
    let state_table: Option<String> = database
        .admin
        .query_one(
            "SELECT to_regclass('registry_internal.registry_state')::text",
            &[],
        )
        .await
        .expect("the administrator can inspect control-plane absence")
        .get(0);
    assert_eq!(state_table, None);
    assert!(database.activation_audit_entries().is_empty());

    let pool = database
        .runtime_config
        .build_pool()
        .expect("runtime pool builds");
    let mut runtime = pool.get_for_test().await.expect("runtime connects");
    let startup_context = fixture.context();
    let startup = prepare_startup(
        fixture.root.path(),
        &startup_context,
        DATABASE,
        &mut runtime,
        &database.migration_role,
        &database.runtime_role,
    )
    .await;
    assert_eq!(startup.err(), Some(StartupError::DatabaseUninitialized));
    drop(runtime);
    database.cleanup().await;
}

/// A failed initial activation leaves a state row naming its own target,
/// yet the ledger records no applied activation, so the recorded state says
/// so and a plan of the same package reports the initial activation the
/// next apply resumes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_initial_activation_is_recorded_unapplied_and_plans_as_its_resume() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs prerequisite");
    let fixture = PackageFixture::build(None, fingerprint(7), PlanChoice::Schema);
    let provisional = load_package(fixture.root.path(), &local_context())
        .expect("initial package verifies before its fingerprint is measured");
    database
        .provision_policy_roles(provisional.registry())
        .await;
    let (mut migration, migration_task) = database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("fingerprint transaction starts");
    install_compiled_schema(&transaction, provisional.registry(), &database.runtime_role)
        .await
        .expect("the compiled schema installs for fingerprinting");
    let schema = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(provisional.registry()),
    )
    .await
    .expect("the compiled fingerprint computes");
    transaction
        .rollback()
        .await
        .expect("fingerprint transaction rolls back");
    drop(migration);
    migration_task.abort();
    rewrite_unsigned(fixture.root.path(), |manifest| {
        manifest.schema_fingerprint.clone_from(&schema);
    });
    let package = load_package(fixture.root.path(), &local_context())
        .expect("initial package verifies with its exact fingerprint");
    // The first transaction to create a registry_data object, the rehearsal
    // before maintenance, records its id in a sequence, which its rollback
    // keeps. Registry DDL in any later transaction is refused, so the
    // rehearsal passes and the DDL after maintenance began fails.
    database
        .admin
        .batch_execute(
            "CREATE SEQUENCE public.rehearsed_ddl_transaction MINVALUE 0 START 0;
             CREATE FUNCTION public.refuse_unrehearsed_registry_ddl() RETURNS event_trigger
                 LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
             DECLARE
                 rehearsed bigint;
             BEGIN
                 IF NOT EXISTS (
                     SELECT 1 FROM pg_catalog.pg_event_trigger_ddl_commands()
                     WHERE schema_name = 'registry_data'
                 ) THEN
                     RETURN;
                 END IF;
                 SELECT last_value INTO rehearsed FROM public.rehearsed_ddl_transaction;
                 IF rehearsed = 0 THEN
                     PERFORM pg_catalog.setval(
                         'public.rehearsed_ddl_transaction', pg_catalog.txid_current());
                 ELSIF rehearsed <> pg_catalog.txid_current() THEN
                     RAISE EXCEPTION 'unrehearsed' USING ERRCODE = 'P0001';
                 END IF;
             END
             $$;
             CREATE EVENT TRIGGER refuse_unrehearsed_registry_ddl ON ddl_command_end
                 EXECUTE FUNCTION public.refuse_unrehearsed_registry_ddl()",
        )
        .await
        .expect("administrator installs an event trigger that admits only the rehearsal");
    let refused = apply_package(
        &database,
        &package,
        ApplyPrecondition::InitialActivation,
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await;
    assert_eq!(
        refused.err(),
        Some(MigrationError::StatementFailed(PostgresFailure {
            sqlstate: Some("P0001".to_owned()),
            ..PostgresFailure::default()
        }))
    );
    let state = registry_state_snapshot(&database.admin).await;
    assert_eq!(state.5, "failed");
    assert_eq!(state.6.as_deref(), Some(package.package_digest()));
    let ledger = migration_ledger_snapshot(&database.admin).await;
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0].0, None);
    assert_eq!(ledger[0].1, package.package_digest());
    assert_eq!(ledger[0].4, "failed");
    // The state row of a failed initial activation names the target itself,
    // yet the durable state shows it failed, so the attempt's audit request
    // is answered failed rather than unfinished.
    let audited = database
        .activation_audit_entries()
        .into_iter()
        .filter(|entry| entry["schema"] == "breg-activation-audit/v1")
        .map(|entry| {
            (
                entry["phase"].as_str().unwrap_or_default().to_owned(),
                entry["record"]["outcome"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        audited,
        vec![
            ("request".to_owned(), "started".to_owned()),
            ("response".to_owned(), "failed".to_owned()),
        ]
    );
    let failed_activation: String = database
        .admin
        .query_one(
            "SELECT activation_id::text FROM registry_internal.registry_migrations",
            &[],
        )
        .await
        .expect("the one ledger entry reads")
        .get(0);

    let timeouts = ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(60))
        .expect("test timeouts are bounded");
    let recorded = read_recorded_registry_state(
        &database.migration_config,
        &package.manifest().package_id,
        &database.migration_role,
        timeouts,
    )
    .await
    .expect("the recorded state reads")
    .expect("the failed initial activation left a state row");
    assert!(!recorded.ready);
    assert!(
        !recorded.activation_applied,
        "the ledger records no applied activation"
    );

    let rebuilt_root = TempRoot::create();
    let rebuilt_module = module_bytes(PlanChoice::Schema);
    let module = parse_module_yaml(&rebuilt_module).expect("rebuilt module parses");
    let mut rebuilt_request = build_request(BuildRequestParts {
        prior_revision: None,
        schema_fingerprint: schema,
        project_bytes: project_bytes_with_source_revision(
            &module_digest(&module),
            "rebuilt-source",
        ),
        module_bytes: rebuilt_module,
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    });
    rebuilt_request.compiler_source_revision = "rebuilt-source".to_owned();
    prepare_package(rebuilt_request)
        .expect("rebuilt initial package prepares")
        .publish_to_directory(rebuilt_root.path())
        .expect("rebuilt initial package publishes");
    let rebuilt = load_package(rebuilt_root.path(), &local_context())
        .expect("rebuilt package verifies independently");
    assert_ne!(rebuilt.package_digest(), package.package_digest());
    let audit_before = database.activation_audit_entries().len();
    database.provision_policy_roles(rebuilt.registry()).await;
    let refused = MigrationError::CatalogRefused(
        "recorded initial activation does not match this target; inspect bregctl status and retry the exact pinned package, or preserve this database and provision a separate empty database for a rebuilt initial package",
    );
    assert_eq!(
        plan_verified_package(ApplyVerifiedPackageRequest::plan(
            &database.migration_config,
            &rebuilt,
            ActivationDeployment::new("local", INSTANCE, DATABASE),
            ApplyPrecondition::InitialActivation,
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            timeouts,
        ))
        .await
        .err(),
        Some(refused.clone()),
    );
    assert_eq!(
        apply_package(
            &database,
            &rebuilt,
            ApplyPrecondition::InitialActivation,
            Duration::from_secs(1),
            Duration::from_secs(30),
        )
        .await
        .err(),
        Some(refused),
    );
    assert_eq!(registry_state_snapshot(&database.admin).await, state);
    assert_eq!(migration_ledger_snapshot(&database.admin).await, ledger);
    assert_eq!(database.activation_audit_entries().len(), audit_before);

    let plan = plan_verified_package(ApplyVerifiedPackageRequest::plan(
        &database.migration_config,
        &package,
        ActivationDeployment::new("local", INSTANCE, DATABASE),
        ApplyPrecondition::InitialActivation,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        timeouts,
    ))
    .await
    .expect("the plan reports the interrupted initial activation");
    assert_eq!(plan.activation, PlannedActivation::Initial);
    assert_eq!(
        plan.resumes_activation_id.as_deref(),
        Some(failed_activation.as_str())
    );
    database
        .admin
        .batch_execute("DROP EVENT TRIGGER refuse_unrehearsed_registry_ddl")
        .await
        .expect("administrator removes the test-only failure injection");
    let resumed = apply_package(
        &database,
        &package,
        ApplyPrecondition::InitialActivation,
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await
    .expect("the exact original target resumes after its cause is fixed");
    assert_eq!(resumed.activation_id, failed_activation);
    assert_eq!(registry_state_snapshot(&database.admin).await.5, "ready");
    database.cleanup().await;
}

/// A plain successor verifies the catalog before its DDL transaction commits.
/// A wrong target fingerprint leaves its new table absent and the previous
/// active identity intact, while the durable target remains failed and pinned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_successor_catalog_verification_precedes_ddl_commit() {
    for valid_fingerprint in [false, true] {
        let database = TestDatabase::create(1).await;
        database
            .admin
            .batch_execute("CREATE EXTENSION btree_gist")
            .await
            .expect("administrator installs the test prerequisite");
        let base = compile_fixture_registry(PlanChoice::Schema);
        let candidate = compile_fixture_registry(PlanChoice::SecondTable);
        let initial_schema = measure_fresh_compiled_schema(&database, &base).await;
        let target_schema = measure_fresh_compiled_schema(&database, &candidate).await;
        let initial_fixture =
            PackageFixture::build(None, initial_schema.clone(), PlanChoice::Schema);
        let initial = load_package(initial_fixture.root.path(), &local_context())
            .expect("initial package verifies");
        let active = apply_package(
            &database,
            &initial,
            ApplyPrecondition::InitialActivation,
            Duration::from_secs(1),
            Duration::from_secs(30),
        )
        .await
        .expect("initial package activates");
        let declared = if valid_fingerprint {
            target_schema.clone()
        } else {
            fingerprint(7)
        };
        if !valid_fingerprint {
            assert_ne!(declared, target_schema);
        }
        let successor_fixture = PackageFixture::build(
            Some(initial.package_digest()),
            declared.clone(),
            PlanChoice::SecondTable,
        );
        let successor = load_package(successor_fixture.root.path(), &local_context())
            .expect("successor package verifies before database contact");
        let result = apply_package(
            &database,
            &successor,
            ApplyPrecondition::Successor { current: &active },
            Duration::from_secs(1),
            Duration::from_secs(30),
        )
        .await;
        let second_table = format!(
            "registry_data.{}",
            quote_identifier(&successor.registry().entities()["second-record"].physical_table,)
        );
        let table: Option<String> = database
            .admin
            .query_one("SELECT to_regclass($1)::text", &[&second_table])
            .await
            .expect("candidate table existence reads")
            .get(0);
        let state = registry_state_snapshot(&database.admin).await;
        let ledger = migration_ledger_snapshot(&database.admin).await;
        assert_eq!(ledger.len(), 2);
        assert_eq!(ledger[1].1, successor.package_digest());
        if valid_fingerprint {
            let activated = result.expect("the exact target catalog activates");
            assert_eq!(activated.package_digest, successor.package_digest());
            assert!(table.is_some());
            assert_eq!(state.2, successor.package_digest());
            assert_eq!(state.3, activated.activation_id);
            assert_eq!(state.4, target_schema);
            assert_eq!(state.5, "ready");
            assert_eq!(state.6, None);
            assert_eq!(ledger[1].4, "applied");
            let grants = database.admin.query_one(
                "SELECT has_table_privilege($1, $2, 'SELECT'), has_table_privilege($1, $2, 'INSERT'), has_table_privilege($1, $2, 'UPDATE')",
                &[&database.runtime_role.as_str(), &second_table],
            ).await.expect("successor runtime grants read");
            assert!(grants.get::<_, bool>(0));
            assert!(grants.get::<_, bool>(1));
            assert!(!grants.get::<_, bool>(2));
        } else {
            assert_eq!(
                result.err(),
                Some(MigrationError::SchemaFingerprintMismatchAfterMaintenance {
                    declared,
                    measured: target_schema,
                })
            );
            assert_eq!(table, None, "refused target DDL did not commit");
            assert_eq!(state.2, active.package_digest);
            assert_eq!(state.3, active.activation_id);
            assert_eq!(state.4, initial_schema);
            assert_eq!(state.5, "failed");
            assert_eq!(state.6.as_deref(), Some(successor.package_digest()));
            assert_eq!(ledger[1].4, "failed");
        }
        database.cleanup().await;
    }
}

async fn measure_fresh_compiled_schema(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
) -> String {
    database.provision_policy_roles(registry).await;
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("fingerprint transaction starts");
    install_compiled_schema(&transaction, registry, &database.runtime_role)
        .await
        .expect("compiled schema installs in disposable transaction");
    let fingerprint = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(registry),
    )
    .await
    .expect("exact compiled catalog fingerprints");
    transaction
        .rollback()
        .await
        .expect("fingerprint rehearsal rolls back");
    drop(migration);
    task.abort();
    fingerprint
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_package_startup_apply_failure_and_old_process_are_closed() {
    let database = TestDatabase::create(1).await;
    let _unused_by_this_slice = &database.tls_runtime_config;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs prerequisite");
    let (mut migration, migration_task) = database.connect_migration().await;
    let first = PackageFixture::build(None, fingerprint(1), PlanChoice::Schema);
    let first_for_install = load_package(first.root.path(), &local_context())
        .expect("initial package verifies before database installation");
    database
        .provision_policy_roles(first_for_install.registry())
        .await;
    let initial_fingerprint_transaction = migration
        .transaction()
        .await
        .expect("initial fingerprint rehearsal transaction starts");
    install_compiled_schema(
        &initial_fingerprint_transaction,
        first_for_install.registry(),
        &database.runtime_role,
    )
    .await
    .expect("initial fingerprint rehearsal installs the exact compiled Registry schema");
    let first_catalog = ExpectedManagedCatalog::compiled(first_for_install.registry());
    let schema = managed_schema_fingerprint(
        &initial_fingerprint_transaction,
        &database.runtime_role,
        &first_catalog,
    )
    .await
    .expect("initial compiled fingerprint computes");
    initial_fingerprint_transaction
        .rollback()
        .await
        .expect("initial fingerprint rehearsal leaves no target objects");
    rewrite_unsigned(first.root.path(), |manifest| {
        manifest.schema_fingerprint.clone_from(&schema);
    });
    let first_for_state = load_package(first.root.path(), &local_context())
        .expect("initial package reloads after finalized schema fingerprint");
    let first_digest = first_for_state.package_digest().to_owned();
    let wrong_migration_role = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.runtime_config,
        &first_for_state,
        ActivationDeployment::new("local", INSTANCE, DATABASE),
        ApplyPrecondition::InitialActivation,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(60))
            .expect("test apply timeouts are bounded"),
        database.activation_audit(),
    ))
    .await;
    assert_eq!(
        wrong_migration_role.err(),
        Some(MigrationError::MigrationRoleRefused(
            "migration connection uses the wrong role"
        )),
        "the exact configured migration role is verified before control-plane DDL"
    );
    let state_table: Option<String> = database
        .admin
        .query_one(
            "SELECT to_regclass('registry_internal.registry_state')::text",
            &[],
        )
        .await
        .expect("control-plane absence can be inspected after refused intent")
        .get(0);
    assert_eq!(state_table, None);
    let initial = apply_package(
        &database,
        &first_for_state,
        ApplyPrecondition::InitialActivation,
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await
    .expect("one coordinator durably applies and activates the initial verified package");
    let pool = database
        .runtime_config
        .build_pool()
        .expect("runtime pool builds");
    let mut runtime = pool.get_for_test().await.expect("runtime connects");
    let first_startup = local_context();
    prepare_startup(
        first.root.path(),
        &first_startup,
        DATABASE,
        &mut runtime,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("matching package produces the listener gate");
    drop(runtime);
    // The recorded instance and environment are the database's own, so only
    // the registry and the database id bind a startup to this database.
    for (column, original, expected) in [
        (
            "package_id",
            initial.package_id.as_str(),
            StartupError::DatabaseUnready,
        ),
        (
            "database_id",
            initial.database_id.as_str(),
            StartupError::DatabaseIdentityMismatch,
        ),
    ] {
        database
            .admin
            .execute(
                &format!(
                    "UPDATE registry_internal.registry_state SET {column} = $1 WHERE singleton"
                ),
                &[&format!("wrong-{column}")],
            )
            .await
            .expect("test can seed durable identity drift");
        let mut runtime = pool
            .get_for_test()
            .await
            .expect("runtime reconnects for durable identity drift proof");
        let refused = prepare_startup(
            first.root.path(),
            &first_startup,
            DATABASE,
            &mut runtime,
            &database.migration_role,
            &database.runtime_role,
        )
        .await;
        assert_eq!(
            refused.err(),
            Some(expected),
            "startup refuses durable {column} drift"
        );
        drop(runtime);
        database
            .admin
            .execute(
                &format!(
                    "UPDATE registry_internal.registry_state SET {column} = $1 WHERE singleton"
                ),
                &[&original],
            )
            .await
            .expect("test restores durable identity");
    }

    let tampered_startup = PackageFixture::build(None, schema.clone(), PlanChoice::Schema);
    let tampered_artifact = first_generated_path(tampered_startup.root.path());
    fs::write(tampered_artifact, b"pre-listener tamper").expect("startup artifact tamper writes");
    let mut runtime = pool.get_for_test().await.expect("runtime reconnects");
    let no_listener_gate = prepare_startup(
        tampered_startup.root.path(),
        &first_startup,
        DATABASE,
        &mut runtime,
        &database.migration_role,
        &database.runtime_role,
    )
    .await;
    assert!(matches!(
        no_listener_gate.err(),
        Some(StartupError::PackageEnvelopeRefused(_))
    ));
    drop(runtime);

    let second =
        PackageFixture::build(Some(&first_digest), schema.clone(), PlanChoice::SecondTable);
    let activation_context = local_context();
    let provisional_second = load_package(second.root.path(), &activation_context)
        .expect("successor package verifies before apply");
    database
        .provision_policy_roles(provisional_second.registry())
        .await;
    let transaction = migration
        .transaction()
        .await
        .expect("target fingerprint transaction starts");
    for statement in &provisional_second.manifest().migration_plan.statements {
        transaction
            .batch_execute(&statement.sql)
            .await
            .expect("exact additive target plan applies in fingerprint transaction");
    }
    let provisional_second_table =
        &provisional_second.registry().entities()["second-record"].physical_table;
    registry_breg::postgres::reconcile_compiled_runtime_acl_for_test(
        &transaction,
        provisional_second.registry(),
        &database.runtime_role,
    )
    .await
    .expect("target fingerprint transaction installs the exact compiled runtime ACL");
    let second_catalog = ExpectedManagedCatalog::compiled(provisional_second.registry());
    let target_schema =
        managed_schema_fingerprint(&transaction, &database.runtime_role, &second_catalog)
            .await
            .expect("target compiled fingerprint computes from the exact plan");
    transaction
        .rollback()
        .await
        .expect("fingerprint transaction rolls back");
    rewrite_unsigned(second.root.path(), |manifest| {
        manifest.schema_fingerprint.clone_from(&target_schema);
    });
    let verified_second = load_package(second.root.path(), &activation_context)
        .expect("successor package verifies with its target fingerprint");
    migration_task.abort();

    let claims = ClaimContext::for_compiled(
        first_for_install.registry(),
        "neutral-record",
        Some("record-reader".to_owned()),
        "reader",
        None,
        Vec::new(),
    )
    .expect("compiled claims are accepted");
    let package_lock = RegistryLockKey::derive(&verified_second.manifest().package_id)
        .expect("verified package lock key derives")
        .for_posture(verified_second.posture());
    let mut wrong_record_client = pool
        .get_for_test()
        .await
        .expect("record client connects for durable identity refusal");
    let mut wrong_expected = initial.clone();
    wrong_expected.database_id = "wrong-database".to_owned();
    match begin_record_transaction(
        &mut wrong_record_client,
        package_lock,
        Duration::from_secs(1),
        &wrong_expected,
        &claims,
    )
    .await
    {
        Err(registry_breg::postgres::PostgresKernelError::RegistryUnavailable) => {}
        Err(_) => panic!("record transaction returned the wrong value-free error"),
        Ok(transaction) => {
            transaction
                .rollback()
                .await
                .expect("unexpected transaction rolls back");
            panic!("record transaction accepted a wrong durable binding");
        }
    }
    drop(wrong_record_client);
    let drift_before_apply = registry_state_snapshot(&database.admin).await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state SET package_id = $1 WHERE singleton",
            &[&"wrong-package"],
        )
        .await
        .expect("test can seed durable package_id drift");
    let drifted_state = registry_state_snapshot(&database.admin).await;
    let refused_apply = apply_package(
        &database,
        &verified_second,
        ApplyPrecondition::Successor { current: &initial },
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await;
    assert_eq!(refused_apply.err(), Some(MigrationError::ApplyFailed));
    assert_eq!(
        registry_state_snapshot(&database.admin).await,
        drifted_state,
        "apply refusal must not mutate a wrong durable binding"
    );
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state SET package_id = $1 WHERE singleton",
            &[&initial.package_id],
        )
        .await
        .expect("test restores durable package_id");
    assert_eq!(
        registry_state_snapshot(&database.admin).await,
        drift_before_apply
    );
    let mut record_client = pool.get_for_test().await.expect("record client connects");
    let held_record = begin_record_transaction(
        &mut record_client,
        package_lock,
        Duration::from_secs(1),
        &initial,
        &claims,
    )
    .await
    .expect("record transaction holds the package shared lock");
    let blocked = apply_package(
        &database,
        &verified_second,
        ApplyPrecondition::Successor { current: &initial },
        Duration::from_millis(50),
        Duration::from_secs(1),
    )
    .await;
    assert!(
        blocked.is_err(),
        "package apply cannot pass a concurrent record transaction"
    );
    let blocked_state = database
        .admin
        .query_one(
            "SELECT maintenance_status, active_package_digest
             FROM registry_internal.registry_state
             WHERE singleton",
            &[],
        )
        .await
        .expect("blocked apply leaves state readable");
    assert_eq!(blocked_state.get::<_, String>(0), "ready");
    assert_eq!(blocked_state.get::<_, String>(1), initial.package_digest);
    held_record
        .rollback()
        .await
        .expect("record transaction releases the shared lock");
    drop(record_client);

    let (mut ddl_blocker, ddl_blocker_task) = database.connect_migration().await;
    let ddl_blocker_pid: i32 = ddl_blocker
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("DDL blocker backend identity reads")
        .get(0);
    let blocked_ddl = ddl_blocker
        .transaction()
        .await
        .expect("DDL cancellation blocker transaction starts");
    blocked_ddl
        .batch_execute(&verified_second.manifest().migration_plan.statements[0].sql)
        .await
        .expect("uncommitted target object deterministically blocks package DDL");
    let interrupted = {
        let interrupted_apply = apply_package(
            &database,
            &verified_second,
            ApplyPrecondition::Successor { current: &initial },
            Duration::from_secs(5),
            Duration::from_secs(30),
        );
        tokio::pin!(interrupted_apply);
        tokio::select! {
            result = &mut interrupted_apply => {
                panic!("blocked apply completed before deterministic connection interruption: {result:?}")
            }
            () = wait_for_maintenance_status(&database.admin, "applying") => {}
        }
        let apply_pid = tokio::select! {
            result = &mut interrupted_apply => {
                panic!("apply completed before its dedicated connection could be interrupted: {result:?}")
            }
            pid = wait_for_blocked_apply_backend(
                &database.admin,
                database.migration_role.as_str(),
                ddl_blocker_pid,
            ) => pid,
        };
        let terminated: bool = database
            .admin
            .query_one("SELECT pg_terminate_backend($1)", &[&apply_pid])
            .await
            .expect("administrator interrupts the exact dedicated apply connection")
            .get(0);
        assert!(terminated);
        interrupted_apply.await
    };
    let interrupted_error = interrupted.expect_err("terminated apply connection fails closed");
    assert_eq!(interrupted_error, MigrationError::ApplyFailed);
    let diagnostic = format!("{interrupted_error:?} {interrupted_error}");
    for forbidden in [
        verified_second.package_digest(),
        provisional_second_table.as_str(),
        "registry_data",
        "pg_terminate_backend",
    ] {
        assert!(!diagnostic.contains(forbidden));
    }
    blocked_ddl
        .rollback()
        .await
        .expect("DDL blocker rolls back after apply connection interruption");
    ddl_blocker_task.abort();
    let interrupted_state = registry_state_snapshot(&database.admin).await;
    assert_eq!(interrupted_state.2, initial.package_digest);
    assert_eq!(interrupted_state.5, "applying");
    assert_eq!(
        interrupted_state.6.as_deref(),
        Some(verified_second.package_digest())
    );
    assert_eq!(
        migration_ledger_snapshot(&database.admin)
            .await
            .last()
            .map(|entry| entry.4.as_str()),
        Some("applying"),
        "connection loss leaves a durable non-ready target without unsafe activation"
    );
    {
        let mut interrupted_record_client = pool
            .get_for_test()
            .await
            .expect("runtime reconnects after apply connection loss");
        match begin_record_transaction(
            &mut interrupted_record_client,
            package_lock,
            Duration::from_secs(1),
            &initial,
            &claims,
        )
        .await
        {
            Err(registry_breg::postgres::PostgresKernelError::RegistryUnavailable) => {}
            Err(_) => panic!("interrupted maintenance returned the wrong value-free refusal"),
            Ok(transaction) => {
                transaction
                    .rollback()
                    .await
                    .expect("unexpected interrupted record transaction rolls back");
                panic!("record work entered while interrupted maintenance was unavailable");
            }
        };
    }

    let active = apply_package(
        &database,
        &verified_second,
        ApplyPrecondition::Successor { current: &initial },
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await
    .expect("exact rederived schema statement and activation succeed");
    assert_eq!(active.package_digest, verified_second.package_digest());
    let activated_state = registry_state_snapshot(&database.admin).await;
    assert_eq!(activated_state.0, active.package_id);
    assert_eq!(activated_state.1, active.database_id);
    assert_eq!(activated_state.3, active.activation_id);
    let applied_ledger = migration_ledger_snapshot(&database.admin).await;
    assert_eq!(applied_ledger.len(), 2);
    assert_eq!(applied_ledger[0].0, None);
    assert_eq!(applied_ledger[0].1, first_digest);
    assert_eq!(applied_ledger[0].2, 1);
    assert_eq!(applied_ledger[0].4, "applied");
    assert_eq!(
        applied_ledger[1].0.as_deref(),
        Some(initial.package_digest.as_str())
    );
    assert_eq!(applied_ledger[1].1, active.package_digest);
    assert_eq!(applied_ledger[1].2, 2);
    assert_eq!(applied_ledger[1].4, "applied");
    assert_eq!(
        applied_ledger[1].3,
        verified_second
            .manifest()
            .migration_plan
            .statements
            .iter()
            .map(|statement| format!("sha256:{}", hex(&Sha256::digest(statement.sql.as_bytes()))))
            .collect::<Vec<_>>()
    );
    let immutable_replay = apply_package(
        &database,
        &verified_second,
        ApplyPrecondition::Successor { current: &initial },
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await;
    assert_eq!(immutable_replay.err(), Some(MigrationError::ApplyFailed));
    assert_eq!(
        migration_ledger_snapshot(&database.admin).await,
        applied_ledger,
        "an applied migration row is never rewritten"
    );

    let mut runtime = pool.get_for_test().await.expect("runtime reconnects");
    let second_startup = local_context();
    prepare_startup(
        second.root.path(),
        &second_startup,
        DATABASE,
        &mut runtime,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("activated package is listener-ready");
    let second_table = format!(
        "registry_data.{}",
        verified_second.registry().entities()["second-record"].physical_table
    );
    let runtime_privileges = runtime
        .query_one(
            "SELECT has_table_privilege(current_user, $1, 'SELECT'),
                    has_table_privilege(current_user, $1, 'INSERT'),
                    has_table_privilege(current_user, $1, 'UPDATE')",
            &[&second_table],
        )
        .await
        .expect("successor runtime privilege probe succeeds");
    assert!(runtime_privileges.get::<_, bool>(0));
    assert!(runtime_privileges.get::<_, bool>(1));
    assert!(!runtime_privileges.get::<_, bool>(2));
    let old_process = prepare_startup(
        first.root.path(),
        &first_startup,
        DATABASE,
        &mut runtime,
        &database.migration_role,
        &database.runtime_role,
    )
    .await;
    assert_eq!(old_process.err(), Some(StartupError::ActivePackageMismatch));
    drop(runtime);

    let wrong_schema =
        PackageFixture::build(Some(&first_digest), fingerprint(7), PlanChoice::SecondTable);
    let wrong_digest = wrong_schema.digest();
    let wrong_startup = local_context();
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
             SET active_package_digest = $1
             WHERE singleton",
            &[&wrong_digest],
        )
        .await
        .expect("test binds the active revision while leaving the real schema fingerprint intact");
    let mut runtime = pool.get_for_test().await.expect("runtime reconnects");
    let refused = prepare_startup(
        wrong_schema.root.path(),
        &wrong_startup,
        DATABASE,
        &mut runtime,
        &database.migration_role,
        &database.runtime_role,
    )
    .await;
    assert_eq!(refused.err(), Some(StartupError::DatabaseUnready));
    drop(runtime);
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
             SET active_package_digest = $1
             WHERE singleton",
            &[&active.package_digest],
        )
        .await
        .expect("test restores the active revision after schema mismatch proof");

    let third = PackageFixture::build(
        Some(&active.package_digest),
        target_schema.clone(),
        PlanChoice::ThirdTable,
    );
    let third_context = local_context();
    let provisional_third =
        load_package(third.root.path(), &third_context).expect("third package verifies");
    let (mut fingerprint_connection, fingerprint_task) = database.connect_migration().await;
    let transaction = fingerprint_connection
        .transaction()
        .await
        .map_err(|_| ())
        .expect("third target fingerprint transaction starts");
    for statement in &provisional_third.manifest().migration_plan.statements {
        transaction
            .batch_execute(&statement.sql)
            .await
            .map_err(|_| ())
            .expect("third exact additive plan applies in fingerprint transaction");
    }
    reconcile_view_acl_for_fingerprint(
        &transaction,
        provisional_third.registry(),
        database.runtime_role.as_str(),
    )
    .await;
    let third_catalog = ExpectedManagedCatalog::compiled(provisional_third.registry());
    let third_schema =
        managed_schema_fingerprint(&transaction, &database.runtime_role, &third_catalog)
            .await
            .map_err(|_| ())
            .expect("third target fingerprint computes");
    transaction
        .rollback()
        .await
        .map_err(|_| ())
        .expect("third target fingerprint transaction rolls back");
    fingerprint_task.abort();
    rewrite_unsigned(third.root.path(), |manifest| {
        manifest.schema_fingerprint.clone_from(&third_schema);
    });
    let verified_third = load_package(third.root.path(), &third_context)
        .expect("third package verifies with its target fingerprint");
    let table_sql = &verified_third.manifest().migration_plan.statements[0].sql;
    database
        .admin
        .batch_execute(table_sql)
        .await
        .map_err(|_| ())
        .expect("administrator injects an existing target table");
    let failed = apply_package(
        &database,
        &verified_third,
        ApplyPrecondition::Successor { current: &active },
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await;
    assert!(
        failed.is_err(),
        "injected exact DDL failure refuses activation"
    );
    let status: String = database
        .admin
        .query_one(
            "SELECT maintenance_status FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("maintenance state reads")
        .get(0);
    assert_eq!(status, "failed");
    let failed_ledger = migration_ledger_snapshot(&database.admin).await;
    let active_startup_package = load_package(second.root.path(), &second_startup)
        .expect("the active package still verifies only for startup intent");
    let refused_noop_clear = apply_package(
        &database,
        &active_startup_package,
        ApplyPrecondition::Successor { current: &active },
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await;
    assert_eq!(
        refused_noop_clear.err(),
        Some(MigrationError::AlreadyActive),
        "a no-op startup package cannot clear failed maintenance"
    );
    assert_eq!(
        migration_ledger_snapshot(&database.admin).await,
        failed_ledger
    );

    let wrong_recovery = PackageFixture::build(
        Some(&active.package_digest),
        third_schema.clone(),
        PlanChoice::ThirdTable,
    );
    let verified_wrong_recovery = load_package(wrong_recovery.root.path(), &third_context)
        .expect("different recovery target verifies as a package");
    let refused_recovery = apply_package(
        &database,
        &verified_wrong_recovery,
        ApplyPrecondition::Successor { current: &active },
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await;
    assert!(
        refused_recovery.is_err(),
        "failed maintenance refuses a different package target"
    );
    let failed_target = database
        .admin
        .query_one(
            "SELECT maintenance_status, maintenance_target_package_digest
             FROM registry_internal.registry_state
             WHERE singleton",
            &[],
        )
        .await
        .expect("failed target remains readable");
    assert_eq!(failed_target.get::<_, String>(0), "failed");
    assert_eq!(
        failed_target.get::<_, String>(1),
        verified_third.package_digest()
    );

    let third_table = &verified_third.registry().entities()["third-record"].physical_table;
    database
        .admin
        .batch_execute(&format!(
            "DROP TABLE registry_data.{}",
            quote_identifier(third_table)
        ))
        .await
        .map_err(|_| ())
        .expect("operator removes the conflicting object");
    let recovered = apply_package(
        &database,
        &verified_third,
        ApplyPrecondition::Successor { current: &active },
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await
    .expect("the exact failed package resumes after operator repair");
    assert_eq!(recovered.package_digest, verified_third.package_digest());
    let recovered_status: String = database
        .admin
        .query_one(
            "SELECT maintenance_status FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("recovered maintenance state reads")
        .get(0);
    assert_eq!(recovered_status, "ready");

    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn successor_apply_refuses_to_strand_retained_webhook_work() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs prerequisite");
    let (mut migration, migration_task) = database.connect_migration().await;
    let destination_fixture = EventDestinationCompatibilityFixture::create();

    let first = PackageFixture::build(None, fingerprint(1), PlanChoice::HookSchema);
    let provisional_first = load_package(first.root.path(), &local_context())
        .expect("initial hook package verifies before fingerprinting");
    database
        .provision_policy_roles(provisional_first.registry())
        .await;
    let transaction = migration
        .transaction()
        .await
        .expect("initial hook fingerprint transaction starts");
    install_compiled_schema(
        &transaction,
        provisional_first.registry(),
        &database.runtime_role,
    )
    .await
    .expect("initial hook schema installs for fingerprinting");
    let first_catalog = ExpectedManagedCatalog::compiled(provisional_first.registry());
    let first_fingerprint =
        managed_schema_fingerprint(&transaction, &database.runtime_role, &first_catalog)
            .await
            .expect("initial hook fingerprint derives");
    transaction
        .rollback()
        .await
        .expect("initial hook fingerprint transaction rolls back");
    rewrite_unsigned(first.root.path(), |manifest| {
        manifest.schema_fingerprint.clone_from(&first_fingerprint);
    });
    let verified_first = load_package(first.root.path(), &local_context())
        .expect("initial hook package reloads with exact fingerprint");
    let active = apply_package(
        &database,
        &verified_first,
        ApplyPrecondition::InitialActivation,
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await
    .expect("initial hook package activates");

    let exact_inventory = destination_fixture.inventory(verified_first.registry(), "/events/v1");
    let exact_digest = exact_inventory
        .binding_digest("neutral-events")
        .expect("compiled logical destination has an activated digest")
        .to_owned();
    let data_schema = verified_first.registry().event_deliveries().deliveries[0]
        .data_schema
        .as_str();
    let pending_event = Uuid::new_v4();
    insert_upgrade_hook_delivery(
        &database,
        &active,
        pending_event,
        "neutral-events",
        &exact_digest,
        data_schema,
        UpgradeDeliveryState::Pending,
    )
    .await;
    insert_upgrade_hook_delivery(
        &database,
        &active,
        Uuid::new_v4(),
        "removed-delivered-destination",
        &fingerprint(31),
        data_schema,
        UpgradeDeliveryState::Delivered,
    )
    .await;
    let erased_pending_event = Uuid::new_v4();
    insert_upgrade_hook_delivery(
        &database,
        &active,
        erased_pending_event,
        "removed-erased-pending-destination",
        &fingerprint(34),
        data_schema,
        UpgradeDeliveryState::Pending,
    )
    .await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_outbox
             SET payload = NULL
             WHERE event_id = $1",
            &[&erased_pending_event],
        )
        .await
        .expect("upgrade test erases one pending payload before retention cleanup");
    let expired_pending_event = Uuid::new_v4();
    insert_upgrade_hook_delivery(
        &database,
        &active,
        expired_pending_event,
        "removed-expired-pending-destination",
        &fingerprint(35),
        data_schema,
        UpgradeDeliveryState::Pending,
    )
    .await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_outbox
             SET payload_expires_at = transaction_timestamp() - interval '1 second'
             WHERE event_id = $1",
            &[&expired_pending_event],
        )
        .await
        .expect("upgrade test expires one pending payload before retention cleanup");
    let replayable_dead_letter_event = Uuid::new_v4();
    insert_upgrade_hook_delivery(
        &database,
        &active,
        replayable_dead_letter_event,
        "removed-dead-letter-destination",
        &fingerprint(32),
        data_schema,
        UpgradeDeliveryState::DeadLettered,
    )
    .await;
    insert_upgrade_hook_delivery(
        &database,
        &active,
        Uuid::new_v4(),
        "removed-expired-destination",
        &fingerprint(33),
        data_schema,
        UpgradeDeliveryState::Expired,
    )
    .await;

    let second = PackageFixture::build(
        Some(&active.package_digest),
        first_fingerprint,
        PlanChoice::HookSecondTable,
    );
    let activation_context = local_context();
    let provisional_second = load_package(second.root.path(), &activation_context)
        .expect("unrelated additive hook successor verifies before fingerprinting");
    let transaction = migration
        .transaction()
        .await
        .expect("successor hook fingerprint transaction starts");
    for statement in &provisional_second.manifest().migration_plan.statements {
        transaction
            .batch_execute(&statement.sql)
            .await
            .expect("successor additive DDL applies for fingerprinting");
    }
    database
        .provision_policy_roles(provisional_second.registry())
        .await;
    registry_breg::postgres::reconcile_compiled_runtime_acl_for_test(
        &transaction,
        provisional_second.registry(),
        &database.runtime_role,
    )
    .await
    .expect("successor fingerprint transaction installs target runtime ACL");
    let second_catalog = ExpectedManagedCatalog::compiled(provisional_second.registry());
    let second_fingerprint =
        managed_schema_fingerprint(&transaction, &database.runtime_role, &second_catalog)
            .await
            .expect("successor hook fingerprint derives");
    transaction
        .rollback()
        .await
        .expect("successor hook fingerprint transaction rolls back");
    rewrite_unsigned(second.root.path(), |manifest| {
        manifest.schema_fingerprint.clone_from(&second_fingerprint);
    });
    let verified_second = load_package(second.root.path(), &activation_context)
        .expect("successor hook package reloads with exact fingerprint");
    migration_task.abort();

    let before_refusals = registry_state_snapshot(&database.admin).await;
    let changed_inventory =
        destination_fixture.inventory(verified_second.registry(), "/events/changed");
    let removed_inventory = EventDestinationCompatibilityInventory::default();
    let changed_refused = apply_package_with_event_destination_compatibility(
        &database,
        &verified_second,
        ApplyPrecondition::Successor { current: &active },
        &changed_inventory,
    )
    .await;
    assert_eq!(
        changed_refused.err(),
        Some(MigrationError::RetainedHookBindings(
            RetainedHookDestinations {
                retained_deliveries: 2,
                logical_destination_ids: vec![
                    "neutral-events".to_owned(),
                    "removed-dead-letter-destination".to_owned(),
                ],
            }
        ))
    );
    assert_eq!(
        registry_state_snapshot(&database.admin).await,
        before_refusals,
        "a changed pending binding is refused before maintenance state changes"
    );

    let lease_token = Uuid::new_v4();
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET state = 'leased', attempt = 1, next_attempt_at = NULL,
                 attempt_started_at = transaction_timestamp(),
                 lease_expires_at = transaction_timestamp() + interval '1 hour',
                 lease_token = $2, updated_at = transaction_timestamp()
             WHERE event_id = $1",
            &[&pending_event, &lease_token],
        )
        .await
        .expect("upgrade test simulates retained leased work");
    let removed_refused = apply_package_with_event_destination_compatibility(
        &database,
        &verified_second,
        ApplyPrecondition::Successor { current: &active },
        &removed_inventory,
    )
    .await;
    assert!(matches!(
        removed_refused.err(),
        Some(MigrationError::RetainedHookBindings(retained))
            if retained.retained_deliveries == 2
    ));
    assert_eq!(
        registry_state_snapshot(&database.admin).await,
        before_refusals,
        "a removed leased binding is refused before maintenance state changes"
    );
    let retained_lease: String = database
        .admin
        .query_one(
            "SELECT state FROM registry_internal.registry_webhook_delivery_state
             WHERE event_id = $1",
            &[&pending_event],
        )
        .await
        .expect("leased state remains after refused activation")
        .get(0);
    assert_eq!(retained_lease, "leased");
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET state = 'pending', attempt = 0,
                 next_attempt_at = transaction_timestamp(), attempt_started_at = NULL,
                 lease_expires_at = NULL, lease_token = NULL,
                 updated_at = transaction_timestamp()
             WHERE event_id = $1 AND state = 'leased' AND lease_token = $2",
            &[&pending_event, &lease_token],
        )
        .await
        .expect("upgrade test restores pending old delivery for worker proof");

    // The same recipient under another attempt timeout.
    let target_inventory =
        destination_fixture.inventory_with_timeout(verified_second.registry(), "/events/v1", 3000);
    assert_ne!(
        target_inventory.binding_digest("neutral-events"),
        Some(exact_digest.as_str())
    );
    let replayable_dead_letter_refused = apply_package_with_event_destination_compatibility(
        &database,
        &verified_second,
        ApplyPrecondition::Successor { current: &active },
        &target_inventory,
    )
    .await;
    assert_eq!(
        replayable_dead_letter_refused.err(),
        Some(MigrationError::RetainedHookBindings(
            RetainedHookDestinations {
                retained_deliveries: 1,
                logical_destination_ids: vec!["removed-dead-letter-destination".to_owned()],
            }
        ))
    );
    assert_eq!(
        registry_state_snapshot(&database.admin).await,
        before_refusals,
        "an incompatible retained replayable dead letter is refused before maintenance state changes"
    );
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_deliveries
             SET operator_replay = false
             WHERE event_id = $1",
            &[&replayable_dead_letter_event],
        )
        .await
        .expect("upgrade test disables replay for one retained dead letter");
    let upgraded = apply_package_with_event_destination_compatibility(
        &database,
        &verified_second,
        ApplyPrecondition::Successor { current: &active },
        &target_inventory,
    )
    .await
    .expect("an unrelated additive successor with the same recipient activates");
    assert_eq!(
        ledger_apply_order(&database, &upgraded.activation_id).await,
        2
    );
    let after_upgrade = registry_state_snapshot(&database.admin).await;
    assert_eq!(after_upgrade.3, upgraded.activation_id);
    assert_eq!(after_upgrade.5, "ready");

    let retained = database
        .admin
        .query_one(
            "SELECT delivery.package_revision, delivery.logical_destination_id,
                    delivery.destination_binding_digest, state.state
             FROM registry_internal.registry_webhook_deliveries AS delivery
             JOIN registry_internal.registry_webhook_delivery_state AS state
               ON state.event_id = delivery.event_id
              AND state.compiled_delivery_id = delivery.compiled_delivery_id
             WHERE delivery.event_id = $1",
            &[&pending_event],
        )
        .await
        .expect("retained pre-upgrade delivery remains queryable");
    assert_eq!(retained.get::<_, String>(0), active.activation_id);
    assert_eq!(retained.get::<_, String>(1), "neutral-events");
    assert_eq!(retained.get::<_, String>(2), exact_digest);
    assert_eq!(retained.get::<_, String>(3), "pending");
    let ignored_event_ids = vec![erased_pending_event, expired_pending_event];
    let ignored_pending: Vec<(String, bool, bool)> = database
        .admin
        .query(
            "SELECT state.state, outbox.payload IS NULL,
                    outbox.payload_expires_at <= transaction_timestamp()
             FROM registry_internal.registry_webhook_delivery_state AS state
             JOIN registry_internal.registry_outbox AS outbox
               ON outbox.event_id = state.event_id
             WHERE state.event_id = ANY($1::uuid[])
             ORDER BY state.event_id",
            &[&ignored_event_ids],
        )
        .await
        .expect("ignored pending retention states remain inspectable")
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    assert_eq!(ignored_pending.len(), 2);
    assert!(ignored_pending
        .iter()
        .all(|(state, payload_erased, payload_expired)| {
            state == "pending" && (*payload_erased || *payload_expired)
        }));

    database.cleanup().await;
}

async fn reconcile_view_acl_for_fingerprint(
    client: &impl GenericClient,
    registry: &registry_breg::CompiledRegistry,
    runtime_role: &str,
) {
    for view in &registry.ddl().views {
        let schema = quote_identifier(&view.schema);
        let name = quote_identifier(&view.name);
        client
            .batch_execute(&format!(
                "REVOKE ALL ON TABLE {schema}.{name} FROM PUBLIC, \"{runtime_role}\";"
            ))
            .await
            .expect("fingerprint transaction reconciles compiled view revocations");
        if !view.runtime_privileges.is_empty() {
            let privileges = view
                .runtime_privileges
                .iter()
                .map(|privilege| privilege.as_sql())
                .collect::<Vec<_>>()
                .join(", ");
            client
                .batch_execute(&format!(
                    "GRANT {privileges} ON TABLE {schema}.{name} TO \"{runtime_role}\";"
                ))
                .await
                .expect("fingerprint transaction reconciles compiled view grants");
        }
    }
}

#[derive(Clone, Copy)]
enum PlanChoice {
    Schema,
    SecondTable,
    ThirdTable,
    AreaTables,
    HookSchema,
    HookSecondTable,
    TemporalSchema,
}

fn predecessor_plan_choice(plan: PlanChoice) -> PlanChoice {
    match plan {
        PlanChoice::Schema | PlanChoice::SecondTable | PlanChoice::AreaTables => PlanChoice::Schema,
        PlanChoice::ThirdTable => PlanChoice::SecondTable,
        PlanChoice::HookSchema => PlanChoice::HookSchema,
        PlanChoice::HookSecondTable => PlanChoice::HookSchema,
        PlanChoice::TemporalSchema => PlanChoice::TemporalSchema,
    }
}

fn compile_fixture_registry(plan: PlanChoice) -> registry_breg::CompiledRegistry {
    let module_bytes = module_bytes(plan);
    let module = parse_module_yaml(&module_bytes).expect("fixture module parses");
    let project_bytes = project_bytes(&module_digest(&module));
    let project = parse_project_yaml(&project_bytes).expect("fixture project parses");
    compile_project(&project, &[module], CompileProfile::Production)
        .expect("fixture project compiles in production")
}

struct PackageFixture {
    root: TempRoot,
}

impl PackageFixture {
    fn build(prior_revision: Option<&str>, schema_fingerprint: String, plan: PlanChoice) -> Self {
        let root = TempRoot::create();
        let module_bytes = module_bytes(plan);
        let module = parse_module_yaml(&module_bytes).expect("fixture module parses");
        let project_bytes = project_bytes(&module_digest(&module));
        let migration_plan = if prior_revision.is_none() {
            PackageMigrationPlanInput::InitialCompiledDdl
        } else {
            let prior_registry = compile_fixture_registry(predecessor_plan_choice(plan));
            PackageMigrationPlanInput::Successor {
                prior_registry: Box::new(prior_registry),
            }
        };
        let prepared = prepare_package(build_request(BuildRequestParts {
            prior_revision,
            schema_fingerprint,
            project_bytes,
            module_bytes,
            migration_plan,
        }))
        .expect("fixture package prepares");
        prepared
            .publish_to_directory(root.path())
            .expect("fixture package publishes");
        Self { root }
    }

    fn context(&self) -> PackageLoadContext {
        PackageLoadContext {
            posture: registry_platform_config::Posture::Production,
        }
    }

    fn digest(&self) -> String {
        package_digest_of(self.root.path())
    }
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn create() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock follows epoch")
            .as_nanos();
        let parent = std::env::temp_dir()
            .canonicalize()
            .expect("temporary parent canonicalizes");
        let ordinal = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(
            "breg-package-{}-{nanos}-{ordinal}",
            std::process::id(),
        ));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        if self
            .0
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("breg-package-"))
        {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn project_bytes(module_digest: &str) -> Vec<u8> {
    format!(
        r#"{{"datasets":{{"neutral-registry": {{}}}},"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject","project":{{"id":"neutral-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://package.example.test","timezone":"UTC"}},"package":{{"sourceRevision":"{SOURCE_REVISION}"}},"manifestProjection":{{"accessProfile":"reader","classificationCeiling":"internal","catalog":{{"baseUrl":"https://package.example.test","title":"Neutral Registry Catalog","publisher":{{"id":"neutral-registry-authority","name":"Package Test Publisher"}}}},"authorities":[{{"id":"neutral-registry-authority","name":"Package Test Publisher"}}],"publicServices":[{{"id":"neutral-registry-service","title":"Neutral Registry Catalog","competentAuthority":"neutral-registry-authority"}}],"datasets":[{{"id":"neutral-registry","title":"Neutral Registry Dataset","owner":"Package Test Publisher","status":"active"}}],"dataServices":[{{"id":"neutral-registry-data-service","title":"Neutral Registry Catalog","endpointUrl":"https://package.example.test","servesDatasets":["neutral-registry"]}}]}},"modules":{{"core":{{"version":"1","digest":"{module_digest}"}}}}}}"#
    )
    .into_bytes()
}

fn project_bytes_without_manifest(module_digest: &str) -> Vec<u8> {
    format!(
        r#"{{"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject","project":{{"id":"neutral-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://package.example.test","timezone":"UTC"}},"package":{{"sourceRevision":"{SOURCE_REVISION}"}},"modules":{{"core":{{"version":"1","digest":"{module_digest}"}}}}}}"#
    )
    .into_bytes()
}

fn project_bytes_with_source_revision(module_digest: &str, source_revision: &str) -> Vec<u8> {
    String::from_utf8(project_bytes(module_digest))
        .expect("fixture project is UTF-8")
        .replace(SOURCE_REVISION, source_revision)
        .into_bytes()
}

#[cfg(feature = "tooling")]
fn metadata_only_review_source(
    changes: &[registry_breg::package::CompiledRegistryChange],
    prior_revision: &str,
    prior_schema_fingerprint: &str,
    final_schema_fingerprint: &str,
) -> ReviewedMigrationSource {
    let mut covers = changes
        .iter()
        .filter(|change| change.class != CompiledRegistryChangeClass::CompatibleAdditive)
        .map(ReviewedChangeCover::from)
        .collect::<Vec<_>>();
    covers.sort();
    assert!(!covers.is_empty());
    let base = "modules/core/migrations/metadata-access";
    let descriptor = ReviewedMigrationDescriptor {
        id: "metadata-access".to_owned(),
        change_class: CompiledRegistryChangeClass::AccessOrDisclosureChange,
        covers,
        open_work: Vec::new(),
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        history: None,
        lock_timeout_ms: 1000,
        statement_timeout_ms: 5000,
        steps: Vec::new(),
        pre_assertions: Vec::new(),
        post_assertions: Vec::new(),
        rehearsal_receipt_path: format!("{base}/rehearsal.json"),
        backup_binding_path: None,
    };
    let descriptor_bytes =
        canonicalize_json(&serde_json::to_value(descriptor).expect("descriptor serializes"))
            .expect("descriptor canonicalizes");
    let receipt = MigrationRehearsalReceipt {
        prior_package_digest: prior_revision.to_owned(),
        prior_schema_fingerprint: prior_schema_fingerprint.to_owned(),
        plan_sha256: format!("sha256:{}", hex(&Sha256::digest(&descriptor_bytes))),
        sql_sha256: Vec::new(),
        assertion_sha256: Vec::new(),
        fixture_inventory: Vec::new(),
        postgres_major: 17,
        row_assertions: Vec::new(),
        final_schema_fingerprint: final_schema_fingerprint.to_owned(),
    };
    ReviewedMigrationSource {
        module_id: "core".to_owned(),
        descriptor: ReviewedMigrationFile {
            path: format!("{base}/descriptor.json"),
            bytes: descriptor_bytes,
        },
        files: vec![ReviewedMigrationFile {
            path: format!("{base}/rehearsal.json"),
            bytes: canonicalize_json(&serde_json::to_value(receipt).expect("receipt serializes"))
                .expect("receipt canonicalizes"),
        }],
    }
}

fn temporal_policy_module_bytes(snapshot: bool) -> Vec<u8> {
    temporal_policy_module_bytes_with(snapshot, "", "")
}

#[cfg(feature = "tooling")]
fn timer_preview_project_bytes(at_field: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{
            "id":"timer-preview", "version":"1", "defaultLanguage":"en",
            "canonicalBaseIri":"https://timer-preview.example.test"
        },
        "package":{"sourceRevision":SOURCE_REVISION},
        "datasets":{"timer-preview": {}},
        "recordTypes":{"contact": { "primaryDataset":"timer-preview", "route":"contacts",
            "mutationMode":"mutable",
            "fields":[
                {"id":"active","type":"boolean","classification":"internal"},
                {"id":"processed","type":"boolean","classification":"internal"},
                {"id":"activates-at","type":"timestamp","classification":"internal"},
                {"id":"alternate-activates-at","type":"timestamp","classification":"internal"},
                {"id":"window-end","type":"timestamp","classification":"internal"},
                {"id":"activation-revision","type":"uuid","classification":"internal"}
            ],
            "timers":[{
                "id":"activate", "at":at_field, "notAfter":"window-end",
                "rearmOn":"activation-revision",
                "when":{"field":"active","equals":false},
                "invoke":"activate-contact",
                "input":{"contact":{"fromRecordId":true}}
            }]
        }},
        "timerGrants":[{"recordType":"contact","timer":"activate"}],
        "actions":{"activate-contact": { "execution":{"mode":"immediate"},
            "inputs":[{
                "id":"contact", "type":"reference", "target":"contact",
                "required":true, "classification":"internal"
            }],
            "plan":{"type":"fixed","effects":[{
                "id":"mark-processed", "target":{"fromInput":"contact"},
                "operation":"patch", "set":{"processed":{"value":true}}
            }]}
        }}
    }))
    .expect("timer preview source serializes")
}

#[cfg(feature = "tooling")]
fn publish_timer_preview_package(
    prior_revision: Option<&str>,
    schema_fingerprint: String,
    project_bytes: Vec<u8>,
    migration_plan: PackageMigrationPlanInput,
) -> TempRoot {
    let root = TempRoot::create();
    let prepared = prepare_package(PackageBuildRequest {
        from_package_digest: prior_revision.map(str::to_owned),
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint,
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: project_bytes,
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: FIXTURE_JOURNEYS.to_vec(),
        },
        migration_plan,
    })
    .expect("timer preview package prepares");
    prepared
        .publish_to_directory(root.path())
        .expect("timer preview package publishes");
    root
}

fn temporal_policy_module_bytes_with(
    snapshot: bool,
    extra_membership_fields: &str,
    reader_profile_extra: &str,
) -> Vec<u8> {
    let operations = if snapshot {
        r#""get","list","snapshot""#
    } else {
        r#""get","list""#
    };
    format!(
        r#"{{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{{"neutral-record":{{"primaryDataset":"neutral-registry","route":"neutral-records","mutationMode":"create-only","fields":[{{"id":"code","type":"string","maximumLength":8,"classification":"internal"}}],"accessProfiles":{{"reader":{{"requiredScopes":"unrestricted","rowBoundaries":"unrestricted","principalClaim":"principal","operations":["get","list"],"readableFields":["code"]}}}}}},"membership":{{"primaryDataset":"neutral-registry","route":"memberships","mutationMode":"mutable","fields":[{{"id":"person","type":"string","maximumLength":32,"required":true,"classification":"internal"}},{{"id":"valid-from","type":"date","required":true,"classification":"internal"}},{{"id":"valid-to","type":"date","classification":"internal"}}{extra_membership_fields}],"temporal":{{"startField":"valid-from","endField":"valid-to"}},"constraints":[{{"id":"membership-window","type":"temporal-non-overlap","scopeFields":["person"],"startField":"valid-from","endField":"valid-to"}}],"accessProfiles":{{"reader":{{"requiredScopes":"unrestricted","rowBoundaries":"unrestricted","principalClaim":"principal","operations":[{operations}],"readableFields":["person","valid-from","valid-to"],"filterableFields":["person","valid-from"]{reader_profile_extra}}}}}}}}}}}"#
    )
    .into_bytes()
}

fn publish_temporal_policy_package(
    prior_revision: Option<&str>,
    schema_fingerprint: String,
    module_bytes: Vec<u8>,
    migration_plan: PackageMigrationPlanInput,
) -> TempRoot {
    let root = TempRoot::create();
    let module = parse_module_yaml(&module_bytes).expect("temporal policy module parses");
    let prepared = prepare_package(build_request(BuildRequestParts {
        prior_revision,
        schema_fingerprint,
        project_bytes: project_bytes(&module_digest(&module)),
        module_bytes,
        migration_plan,
    }))
    .expect("temporal policy package prepares");
    prepared
        .publish_to_directory(root.path())
        .expect("temporal policy package publishes");
    root
}

fn module_bytes(plan: PlanChoice) -> Vec<u8> {
    if matches!(plan, PlanChoice::TemporalSchema) {
        return br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{"neutral-record": {"primaryDataset":"neutral-registry","route":"neutral-records","mutationMode":"create-only","fields":[{"id":"code","type":"string","maximumLength":8,"classification":"internal"}],"accessProfiles":{"reader": {"principalClaim":"principal","operations":["get","list"],"readableFields":["code"], "requiredScopes":"unrestricted","rowBoundaries":"unrestricted"}}},"membership": {"primaryDataset":"neutral-registry","route":"memberships","mutationMode":"mutable","fields":[{"id":"person","type":"string","maximumLength":32,"required":true,"classification":"internal"},{"id":"valid-from","type":"date","required":true,"classification":"internal"},{"id":"valid-to","type":"date","classification":"internal"}],"temporal":{"startField":"valid-from","endField":"valid-to"},"constraints":[{"id":"membership-window","type":"temporal-non-overlap","scopeFields":["person"],"startField":"valid-from","endField":"valid-to"}],"accessProfiles":{"reader": {"principalClaim":"principal","operations":["get","list"],"readableFields":["person","valid-from","valid-to"], "requiredScopes":"unrestricted","rowBoundaries":"unrestricted"}}}}}"#
            .to_vec();
    }
    let second = if matches!(
        plan,
        PlanChoice::SecondTable | PlanChoice::ThirdTable | PlanChoice::HookSecondTable
    ) {
        r#","second-record":{"primaryDataset":"neutral-registry","route":"second-records","mutationMode":"create-only","fields":[{"id":"code","type":"string","maximumLength":8,"classification":"internal"}],"accessProfiles":{"writer": {"principalClaim":"principal","operations":["get","create"],"readableFields":["code"],"writableFields":["code"], "requiredScopes":["records:write"],"rowBoundaries":"unrestricted"}}}"#
    } else {
        ""
    };
    let third = if matches!(plan, PlanChoice::ThirdTable) {
        r#","third-record":{"primaryDataset":"neutral-registry","route":"third-records","mutationMode":"create-only","fields":[{"id":"code","type":"string","maximumLength":8,"classification":"internal"}]}"#
    } else {
        ""
    };
    let areas = if matches!(plan, PlanChoice::AreaTables) {
        r#","area":{"primaryDataset":"neutral-registry","route":"areas","mutationMode":"mutable","hierarchy":{"parent":"parent"},"fields":[{"id":"parent","type":"reference","target":"area","classification":"internal"}]},"area-assignment":{"primaryDataset":"neutral-registry","route":"area-assignments","mutationMode":"mutable","membership":{"key":"area","principal":"subject","active":"active","profiles":["area-reader"]},"fields":[{"id":"area","type":"reference","target":"area","required":true,"classification":"internal"},{"id":"subject","type":"string","maximumLength":64,"required":true,"classification":"internal"},{"id":"active","type":"boolean","required":true,"classification":"internal"}]},"area-record":{"primaryDataset":"neutral-registry","route":"area-records","mutationMode":"mutable","fields":[{"id":"area","type":"reference","target":"area","required":true,"classification":"internal"}],"accessProfiles":{"area-reader":{"principalClaim":"principal","operations":["get","list"],"readableFields":["area"],"requiredScopes":["areas:read"],"rowBoundaries":[{"within":"area","fields":["area"],"membership":"area-assignment"}]}}}"#
    } else {
        ""
    };
    let events = if matches!(plan, PlanChoice::HookSchema | PlanChoice::HookSecondTable) {
        r#","hooks":[{"phase":"after","id":"neutral-created-v1","trigger":"created","projection":["code"],"handler":{"type":"url","destinationId":"neutral-events"}}]"#
    } else {
        ""
    };
    format!(
        r#"{{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{{"neutral-record":{{"primaryDataset":"neutral-registry","route":"neutral-records","mutationMode":"create-only","fields":[{{"id":"code","type":"string","maximumLength":8,"classification":"internal"}}],"accessProfiles":{{"reader":{{"requiredScopes":"unrestricted","rowBoundaries":"unrestricted","principalClaim":"principal","operations":["get","list"],"readableFields":["code"]}}}}{events}}}{second}{third}{areas}}}}}"#
    )
    .into_bytes()
}

fn derived_module_bytes() -> Vec<u8> {
    br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{"neutral-record": {"primaryDataset":"neutral-registry","route":"neutral-records","mutationMode":"create-only","fields":[{"id":"code","type":"string","maximumLength":32,"classification":"internal"}],"derived":[{"id":"summary","sql":"sql/summary.sql","key":"id","fields":[{"id":"summary","type":"string","maximumLength":64,"classification":"internal"}]}],"accessProfiles":{"reader": {"principalClaim":"principal","operations":["get","list"],"readableFields":["code","summary"], "requiredScopes":"unrestricted","rowBoundaries":"unrestricted"}}}}}"#.to_vec()
}

fn derived_asset_request(sql: &[u8]) -> PackageBuildRequest {
    derived_asset_request_with_module(derived_module_bytes(), sql)
}

fn derived_asset_request_with_module(module_bytes: Vec<u8>, sql: &[u8]) -> PackageBuildRequest {
    let module = parse_module_yaml(&module_bytes).expect("fixture module parses");
    let digest = module_digest_with_assets(
        &module,
        &[ModuleAssetSource {
            module: Some("core".to_owned()),
            path: "sql/summary.sql".to_owned(),
            bytes: sql.to_vec(),
        }],
    );
    let mut request = build_request(BuildRequestParts {
        prior_revision: None,
        schema_fingerprint: fingerprint(1),
        project_bytes: project_bytes(&digest),
        module_bytes,
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    });
    request.modules[0].assets = vec![PackageSourceFile {
        path: "sql/summary.sql".to_owned(),
        bytes: sql.to_vec(),
    }];
    request
}

struct BuildRequestParts<'a> {
    prior_revision: Option<&'a str>,
    schema_fingerprint: String,
    project_bytes: Vec<u8>,
    module_bytes: Vec<u8>,
    migration_plan: PackageMigrationPlanInput,
}

fn build_request(parts: BuildRequestParts<'_>) -> PackageBuildRequest {
    PackageBuildRequest {
        from_package_digest: parts.prior_revision.map(str::to_owned),
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint: parts.schema_fingerprint,
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: parts.project_bytes,
        },
        modules: vec![PackageModuleSource {
            id: "core".to_owned(),
            path: "source/modules/core/module.yaml".to_owned(),
            bytes: parts.module_bytes,
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: FIXTURE_JOURNEYS.to_vec(),
        },
        migration_plan: parts.migration_plan,
    }
}

fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn legacy_compiler_fixture(source_revision: &str) -> PackageFixture {
    let root = TempRoot::create();
    let module_bytes = module_bytes(PlanChoice::Schema);
    let module = parse_module_yaml(&module_bytes).expect("fixture module parses");
    let project_bytes =
        project_bytes_with_source_revision(&module_digest(&module), source_revision);
    let mut request = build_request(BuildRequestParts {
        prior_revision: None,
        schema_fingerprint: fingerprint(1),
        project_bytes,
        module_bytes,
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    });
    request.compiler_source_revision = source_revision.to_owned();
    let prepared = prepare_package(request).expect("legacy compiler fixture prepares");
    prepared
        .publish_to_directory(root.path())
        .expect("legacy compiler fixture publishes");
    PackageFixture { root }
}

fn local_context() -> PackageLoadContext {
    PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    }
}

/// The package identity the database ledger records: the digest of the
/// package's sum file.
fn package_digest_of(root: &Path) -> String {
    registry_breg::package::verify_shared_package(root)
        .expect("fixture package envelope verifies")
        .digest()
        .to_owned()
}

async fn ledger_apply_order(database: &TestDatabase, activation_id: &str) -> i64 {
    database
        .admin
        .query_one(
            "SELECT apply_order FROM registry_internal.registry_migrations
             WHERE activation_id = $1::text::uuid",
            &[&activation_id],
        )
        .await
        .expect("the activation has one ledger row")
        .get(0)
}

async fn apply_package(
    database: &TestDatabase,
    package: &registry_breg::package::VerifiedPackage,
    precondition: ApplyPrecondition<'_>,
    lock_timeout: Duration,
    statement_timeout: Duration,
) -> registry_breg::migration::Result<ExpectedRegistryIdentity> {
    let timeouts = ApplyTimeouts::new(lock_timeout, statement_timeout)
        .expect("test apply timeouts are bounded");
    database.provision_policy_roles(package.registry()).await;
    apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        package,
        ActivationDeployment::new("local", INSTANCE, DATABASE),
        precondition,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        timeouts,
        database.activation_audit(),
    ))
    .await
}

async fn apply_package_with_event_destination_compatibility(
    database: &TestDatabase,
    package: &registry_breg::package::VerifiedPackage,
    precondition: ApplyPrecondition<'_>,
    inventory: &EventDestinationCompatibilityInventory,
) -> registry_breg::migration::Result<ExpectedRegistryIdentity> {
    let timeouts = ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(60))
        .expect("test apply timeouts are bounded");
    database.provision_policy_roles(package.registry()).await;
    apply_verified_package(
        ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            package,
            ActivationDeployment::new("local", INSTANCE, DATABASE),
            precondition,
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            timeouts,
            database.activation_audit(),
        )
        .with_event_destination_compatibility_inventory(inventory),
    )
    .await
}

#[derive(Clone, Copy)]
enum UpgradeDeliveryState {
    Pending,
    Delivered,
    DeadLettered,
    Expired,
}

async fn insert_upgrade_hook_delivery(
    database: &TestDatabase,
    active: &ExpectedRegistryIdentity,
    event_id: Uuid,
    logical_destination_id: &str,
    binding_digest: &str,
    data_schema: &str,
    state: UpgradeDeliveryState,
) {
    let compiled_delivery_id = "events.neutral-record.neutral-created-v1.webhook";
    let payload = br#"{"code":"old"}"#.as_slice();
    let payload_digest = Sha256::digest(payload).to_vec();
    let retry_delays_ms = vec![1_000_i64, 2_000, 4_000, 8_000];
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_outbox
                 (event_id, event_type, trigger, entity_id, record_reference,
                  record_revision, package_revision, schema_fingerprint, payload,
                  payload_expires_at)
             VALUES ($1, 'neutral-created-v1', 'created', 'neutral-record',
                     'record-reference', 1, $2, $3, $4,
                     transaction_timestamp() + interval '7 days')",
            &[
                &event_id,
                &active.activation_id,
                &active.schema_fingerprint,
                &payload,
            ],
        )
        .await
        .expect("upgrade test outbox row inserts");
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_webhook_deliveries
                 (event_id, compiled_delivery_id, handler_kind, logical_destination_id,
                  destination_binding_digest, package_revision, schema_fingerprint,
                  data_schema, classification_ceiling, authentication_profile, delivery_mode,
                  attempt_timeout_ms, initial_backoff_ms, maximum_backoff_ms,
                  exponential_backoff_multiplier, maximum_attempts, retry_delays_ms,
                  maximum_payload_bytes, payload_digest, deployed_attempt_timeout_ms,
                  deployed_maximum_attempts, dead_letter, operator_replay)
             VALUES ($1, $2, 'url', $3, $4, $5, $6, $7, 'internal', 'hmac-sha256-v1',
                     'after-commit', 5000, 1000, 8000, 2, 5, $8, 1024, $9,
                     4000, 4, 'required', true)",
            &[
                &event_id,
                &compiled_delivery_id,
                &logical_destination_id,
                &binding_digest,
                &active.activation_id,
                &active.schema_fingerprint,
                &data_schema,
                &retry_delays_ms,
                &payload_digest,
            ],
        )
        .await
        .expect("upgrade test captured delivery inserts");
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_webhook_delivery_state
                 (event_id, compiled_delivery_id, generation, state, attempt, next_attempt_at)
             VALUES ($1, $2, 1, 'pending', 0, transaction_timestamp())",
            &[&event_id, &compiled_delivery_id],
        )
        .await
        .expect("upgrade test pending state inserts");

    let terminal_update = match state {
        UpgradeDeliveryState::Pending => return,
        UpgradeDeliveryState::Delivered => {
            "SET state = 'delivered', attempt = 1, next_attempt_at = NULL,
                 delivered_at = transaction_timestamp(), updated_at = transaction_timestamp()"
        }
        UpgradeDeliveryState::DeadLettered => {
            "SET state = 'dead-lettered', attempt = 1, next_attempt_at = NULL,
                 dead_lettered_at = transaction_timestamp(), updated_at = transaction_timestamp()"
        }
        UpgradeDeliveryState::Expired => {
            "SET state = 'expired', next_attempt_at = NULL,
                 expired_at = transaction_timestamp(), updated_at = transaction_timestamp()"
        }
    };
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_internal.registry_webhook_delivery_state {terminal_update}
                 WHERE event_id = $1 AND compiled_delivery_id = $2"
            ),
            &[&event_id, &compiled_delivery_id],
        )
        .await
        .expect("upgrade test terminal state installs");
    if matches!(
        state,
        UpgradeDeliveryState::Delivered | UpgradeDeliveryState::Expired
    ) {
        database
            .admin
            .execute(
                "UPDATE registry_internal.registry_outbox
                 SET payload = NULL,
                     payload_expires_at = CASE
                         WHEN $2 THEN transaction_timestamp() - interval '1 second'
                         ELSE payload_expires_at
                     END
                 WHERE event_id = $1",
                &[&event_id, &matches!(state, UpgradeDeliveryState::Expired)],
            )
            .await
            .expect("upgrade test terminal payload is erased");
    }
}

struct EventDestinationCompatibilityFixture {
    _root: TempRoot,
    secret_root: PathBuf,
    package_root: PathBuf,
}

impl EventDestinationCompatibilityFixture {
    fn create() -> Self {
        let root = TempRoot::create();
        fs::create_dir(root.path()).expect("destination compatibility root creates");
        let secret_root = root.path().join("secrets");
        let package_root = root.path().join("package");
        fs::create_dir(&secret_root).expect("destination compatibility secrets create");
        fs::create_dir(&package_root).expect("destination compatibility package root creates");
        let key_path = secret_root.join("webhook-key");
        fs::write(&key_path, [0x51_u8; 32]).expect("destination compatibility key writes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
                .expect("destination compatibility key permissions set");
        }
        Self {
            _root: root,
            secret_root,
            package_root,
        }
    }

    fn inventory(
        &self,
        registry: &registry_breg::CompiledRegistry,
        path: &str,
    ) -> EventDestinationCompatibilityInventory {
        self.inventory_with_timeout(registry, path, 4000)
    }

    fn inventory_with_timeout(
        &self,
        registry: &registry_breg::CompiledRegistry,
        path: &str,
        attempt_timeout: u32,
    ) -> EventDestinationCompatibilityInventory {
        let audit_path = self
            .secret_root
            .with_file_name("audit")
            .join("audit.jsonl")
            .display()
            .to_string();
        let raw = format!(
            r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: 127.0.0.1:8080
  tlsTermination: loopback-plaintext
identity:
  environment: local
  instanceId: {INSTANCE}
  databaseId: {DATABASE}
secretProviders:
  file:
    root: {}
database:
  runtimeUrlRef: secret:file/runtime-database-url
  migrationUrlRef: secret:file/migration-database-url
  pool:
    maximumConnections: 4
    waitTimeoutMilliseconds: 1000
    createTimeoutMilliseconds: 1000
    recycleTimeoutMilliseconds: 1000
  roles:
    migration: registry_migration
    runtime: registry_runtime
package:
  root: {}
authentication:
  oidc:
    issuers:
      primary:
        issuer: https://issuer.example
        audience: urn:breg:hook-upgrade
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: [registry-client]
        revokedKeyIds: [denied-kid]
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
  hashKeyRef: secret:file/audit-key
  path: {audit_path}
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
  maximumAgeSeconds: 300
destinations:
  hooks:
    neutral-events:
      origin: https://events.example/
      path: {path}
      networkProfile: production-https
      dnsFamily: dual-stack-strict
      allowedPrivateCidrs: []
      hmacSha256KeyRef: secret:file/webhook-key
      classificationCeiling: internal
      deliveryCeilings:
        attemptTimeoutMilliseconds: {attempt_timeout}
        maximumAttempts: 4
operationalTimeouts:
  httpRequestMilliseconds: 10000
  shutdownGraceMilliseconds: 30000
  recordLockMilliseconds: 5000
  migrationLockMilliseconds: 30000
  migrationStatementMilliseconds: 60000
"#,
            self.secret_root.display(),
            self.package_root.display(),
        );
        parse_runtime_config(
            &raw,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("upgrade compatibility runtime parses")
        .activate_event_destinations(registry)
        .expect("upgrade compatibility destination activates")
        .compatibility_inventory()
    }
}

async fn registry_state_snapshot(
    client: &impl GenericClient,
) -> (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
) {
    let row = client
        .query_one(
            "SELECT package_id, database_id, active_package_digest,
                    active_activation_id::text, schema_fingerprint,
                    maintenance_status, maintenance_target_package_digest
             FROM registry_internal.registry_state
             WHERE singleton",
            &[],
        )
        .await
        .expect("Registry state snapshot reads");
    (
        row.get(0),
        row.get(1),
        row.get(2),
        row.get(3),
        row.get(4),
        row.get(5),
        row.get(6),
    )
}

async fn migration_ledger_snapshot(
    client: &impl GenericClient,
) -> Vec<(
    Option<String>,
    String,
    i64,
    Vec<String>,
    String,
    String,
    Option<String>,
)> {
    client
        .query(
            "SELECT predecessor_package_digest, package_digest, apply_order,
                    statement_checksums, outcome, started_at::text, completed_at::text
             FROM registry_internal.registry_migrations
             ORDER BY apply_order",
            &[],
        )
        .await
        .expect("migration ledger snapshot reads")
        .into_iter()
        .map(|row| {
            (
                row.get(0),
                row.get(1),
                row.get(2),
                row.get(3),
                row.get(4),
                row.get(5),
                row.get(6),
            )
        })
        .collect()
}

async fn wait_for_maintenance_status(client: &impl GenericClient, expected: &str) {
    for _ in 0..200 {
        let status: Option<String> = client
            .query_opt(
                "SELECT maintenance_status
                 FROM registry_internal.registry_state
                 WHERE singleton",
                &[],
            )
            .await
            .expect("maintenance polling remains available")
            .map(|row| row.get(0));
        if status.as_deref() == Some(expected) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("maintenance state did not reach the expected value");
}

async fn wait_for_blocked_apply_backend(
    client: &impl GenericClient,
    migration_role: &str,
    blocker_pid: i32,
) -> i32 {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let rows = client
                .query(
                    "SELECT pid
                     FROM pg_stat_activity
                     WHERE datname = current_database()
                       AND usename = $1
                       AND backend_type = 'client backend'
                       AND $2 = ANY(pg_catalog.pg_blocking_pids(pid))",
                    &[&migration_role, &blocker_pid],
                )
                .await
                .expect("administrator observes blocked database sessions");
            if let [row] = rows.as_slice() {
                return row.get(0);
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the dedicated apply backend reaches its deterministic DDL wait")
}

fn rewrite_temporal_metadata(root: &Path, add_scope_fields: bool, mutate: impl Fn(&mut Value)) {
    let mut effective_model: Value =
        serde_json::from_slice(&fs::read(governed_model_path(root)).expect("governed model reads"))
            .expect("governed model parses");
    if add_scope_fields {
        let membership = effective_model["recordTypes"]["membership"]
            .as_object_mut()
            .expect("membership entity exists");
        membership["temporal"]
            .as_object_mut()
            .expect("membership temporal exists")
            .insert("scopeFields".to_owned(), json!(["person"]));
    }
    mutate_temporal_query_bindings(
        effective_model
            .get_mut("queryInventory")
            .expect("effective model query inventory exists"),
        add_scope_fields,
        &mutate,
    );
    let effective_model_bytes = canonicalize_json(&effective_model).expect("model canonicalizes");

    let query_inventory_path = manifest_file_path(root, PackageFileRole::QueryInventory);
    let mut query_inventory: Value =
        serde_json::from_slice(&fs::read(&query_inventory_path).expect("query inventory reads"))
            .expect("query inventory parses");
    mutate_temporal_query_bindings(&mut query_inventory, add_scope_fields, &mutate);
    let query_inventory_bytes =
        canonicalize_json(&query_inventory).expect("query inventory canonicalizes");

    write_signed_files(
        root,
        [
            ("effective-model.json", effective_model_bytes),
            ("inventories/queries.json", query_inventory_bytes),
        ],
    );
}

fn mutate_temporal_query_bindings(
    query_inventory: &mut Value,
    add_scope_fields: bool,
    mutate: &impl Fn(&mut Value),
) {
    for operation in query_inventory
        .get_mut("operations")
        .and_then(Value::as_array_mut)
        .expect("query operations exist")
    {
        if let Some(temporal) = operation
            .as_object_mut()
            .expect("query operation is an object")
            .get_mut("temporal")
        {
            if add_scope_fields {
                temporal
                    .as_object_mut()
                    .expect("temporal binding is an object")
                    .insert("scopeFields".to_owned(), json!(["person"]));
            }
            mutate(temporal);
        }
    }
}

fn write_signed_files<const N: usize>(root: &Path, files: [(&str, Vec<u8>); N]) {
    let mut envelope = read_envelope(root);
    for (relative, bytes) in files {
        fs::write(root.join(relative), &bytes).expect("signed file writes");
        let entry = envelope
            .manifest
            .files
            .iter_mut()
            .find(|entry| entry.path == relative)
            .expect("signed file entry exists");
        entry.size = bytes.len() as u64;
        entry.sha256 = format!("sha256:{}", hex(&Sha256::digest(&bytes)));
    }
    write_json(&root.join("package.json"), &envelope);
    refresh_shared_package_envelope(root);
}

fn rewrite_unsigned(root: &Path, mutate: impl FnOnce(&mut PackageManifest)) {
    let mut envelope = read_envelope(root);
    mutate(&mut envelope.manifest);
    let migration_plan_bytes = canonicalize_json(
        &serde_json::to_value(&envelope.manifest.migration_plan).expect("value serializes"),
    )
    .expect("value canonicalizes");
    let migration_plan_path = root.join("database/migration-plan.json");
    if migration_plan_path.is_file() {
        fs::write(&migration_plan_path, &migration_plan_bytes).expect("migration plan file writes");
        if let Some(entry) = envelope
            .manifest
            .files
            .iter_mut()
            .find(|entry| entry.path == "database/migration-plan.json")
        {
            entry.size = migration_plan_bytes.len() as u64;
            entry.sha256 = format!("sha256:{}", hex(&Sha256::digest(&migration_plan_bytes)));
        }
    }
    write_json(&root.join("package.json"), &envelope);
    refresh_shared_package_envelope(root);
}

fn rewrite_envelope(root: &Path, mutate: impl FnOnce(&mut PackageEnvelope)) {
    let mut envelope = read_envelope(root);
    mutate(&mut envelope);
    write_json(&root.join("package.json"), &envelope);
    refresh_shared_package_envelope(root);
}

/// Reduce a package to the layout a `bregctl` release before the shared
/// package format wrote: the signed manifest and its files, with no
/// `SHA256SUMS` or `REVISION`.
fn strip_shared_package_envelope(root: &Path) {
    fs::remove_file(root.join(SUM_FILE)).expect("shared package checksum file removes");
    let revision = root.join(REVISION_FILE);
    if revision.exists() {
        fs::remove_file(revision).expect("shared package revision file removes");
    }
}

fn refresh_shared_package_envelope(root: &Path) {
    let revision_path = root.join(REVISION_FILE);
    let revision = revision_path.exists().then(|| {
        fs::read_to_string(&revision_path)
            .expect("shared package revision reads")
            .strip_suffix('\n')
            .expect("shared package revision has one trailing newline")
            .to_owned()
    });
    fs::remove_file(root.join(SUM_FILE)).expect("old shared package checksum file removes");
    if revision.is_some() {
        fs::remove_file(revision_path).expect("old shared package revision file removes");
    }
    write_sum_file(
        root,
        revision.as_deref(),
        &SharedPackageLimits::default(),
        "bregctl package",
    )
    .expect("test-authored shared package envelope republishes");
}

fn read_envelope(root: &Path) -> PackageEnvelope {
    serde_json::from_slice(&fs::read(root.join("package.json")).expect("manifest reads"))
        .expect("manifest parses")
}

fn write_json(path: &Path, value: &impl Serialize) {
    let bytes = canonicalize_json(&serde_json::to_value(value).expect("value serializes"))
        .expect("value canonicalizes");
    write_file(path, &bytes);
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent directories create");
    }
    fs::write(path, bytes).expect("fixture file writes");
}

fn first_generated_path(root: &Path) -> PathBuf {
    let envelope = read_envelope(root);
    root.join(
        &envelope
            .manifest
            .files
            .iter()
            .find(|entry| entry.role == PackageFileRole::GeneratedOpenapi)
            .expect("generated entry exists")
            .path,
    )
}

fn manifest_projection_path(root: &Path) -> PathBuf {
    let envelope = read_envelope(root);
    root.join(
        &envelope
            .manifest
            .files
            .iter()
            .find(|entry| entry.role == PackageFileRole::LossyManifestProjection)
            .expect("Manifest projection entry exists")
            .path,
    )
}

fn governed_model_path(root: &Path) -> PathBuf {
    let envelope = read_envelope(root);
    root.join(
        &envelope
            .manifest
            .files
            .iter()
            .find(|entry| entry.role == PackageFileRole::GovernedModel)
            .expect("governed model entry exists")
            .path,
    )
}

fn manifest_file_path(root: &Path, role: PackageFileRole) -> PathBuf {
    let envelope = read_envelope(root);
    root.join(
        &envelope
            .manifest
            .files
            .iter()
            .find(|entry| entry.role == role)
            .expect("manifest file entry exists")
            .path,
    )
}

fn load_error(root: &Path, context: &PackageLoadContext) -> PackageError {
    load_package(root, context)
        .err()
        .expect("package is refused")
}

fn predecessor_load_error(root: &Path, context: &PackageLoadContext) -> PackageError {
    load_predecessor_package(root, context)
        .err()
        .expect("predecessor package is refused")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconcile_rebinds_policy_role_even_when_comment_marker_matches() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs prerequisite");
    let first = publish_temporal_policy_package(
        None,
        fingerprint(1),
        temporal_policy_module_bytes_with(true, "", ""),
        PackageMigrationPlanInput::InitialCompiledDdl,
    );
    let provisional = load_package(first.path(), &local_context())
        .expect("initial package verifies before fingerprinting");
    let first_fingerprint = measure_fresh_compiled_schema(&database, provisional.registry()).await;
    rewrite_unsigned(first.path(), |manifest| {
        manifest.schema_fingerprint.clone_from(&first_fingerprint);
    });
    let verified = load_package(first.path(), &local_context())
        .expect("initial package reloads with exact fingerprint");
    apply_package(
        &database,
        &verified,
        ApplyPrecondition::InitialActivation,
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
    .await
    .expect("initial package activates");
    let (migration, migration_task) = database.connect_migration().await;

    let row = migration
        .query_one(
            "SELECT c.relname,
                    p.polname,
                    pg_catalog.obj_description(p.oid, 'pg_policy'),
                    ARRAY(
                        SELECT r.rolname::text
                          FROM pg_catalog.unnest(p.polroles) AS role_oid
                          JOIN pg_catalog.pg_roles r ON r.oid = role_oid
                         ORDER BY r.rolname
                    )
               FROM pg_catalog.pg_policy p
               JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'registry_data'
                AND p.polroles <> ARRAY[0::oid]
              ORDER BY c.relname, p.polname
              LIMIT 1",
            &[],
        )
        .await
        .expect("at least one role-scoped policy exists");
    let table_name: String = row.get(0);
    let policy_name: String = row.get(1);
    let marker: Option<String> = row.get(2);
    let expected_roles: Vec<String> = row.get(3);
    assert!(marker.is_some());
    assert!(!expected_roles.is_empty());

    migration
        .batch_execute(&format!(
            "ALTER POLICY {} ON registry_data.{} TO PUBLIC;",
            quote_identifier(&policy_name),
            quote_identifier(&table_name),
        ))
        .await
        .expect("test alters policy role to PUBLIC without changing comment marker");

    let drifted_marker: Option<String> = migration
        .query_one(
            "SELECT pg_catalog.obj_description(p.oid, 'pg_policy')
               FROM pg_catalog.pg_policy p
               JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'registry_data'
                AND c.relname = $1
                AND p.polname = $2",
            &[&table_name, &policy_name],
        )
        .await
        .expect("drifted policy remains inspectable")
        .get(0);
    assert_eq!(drifted_marker, marker);

    registry_breg::postgres::reconcile_compiled_runtime_acl_for_test(
        &migration,
        verified.registry(),
        &database.runtime_role,
    )
    .await
    .expect("ACL reconciliation rebinds drifted policy role");

    let rebound_roles: Vec<String> = migration
        .query_one(
            "SELECT CASE
                        WHEN p.polroles = ARRAY[0::oid] THEN ARRAY[]::text[]
                        ELSE ARRAY(
                            SELECT r.rolname::text
                              FROM pg_catalog.unnest(p.polroles) AS role_oid
                              JOIN pg_catalog.pg_roles r ON r.oid = role_oid
                             ORDER BY r.rolname
                        )
                    END
               FROM pg_catalog.pg_policy p
               JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'registry_data'
                AND c.relname = $1
                AND p.polname = $2",
            &[&table_name, &policy_name],
        )
        .await
        .expect("rebound policy remains inspectable")
        .get(0);
    assert_eq!(rebound_roles, expected_roles);

    migration_task.abort();
    database.cleanup().await;
}

fn fingerprint(byte: u8) -> String {
    format!("sha256:{}", format!("{byte:02x}").repeat(32))
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut result, "{byte:02x}").expect("writing to String succeeds");
    }
    result
}
