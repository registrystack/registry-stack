// SPDX-License-Identifier: Apache-2.0

#![cfg(all(feature = "postgres-test", feature = "tooling", unix))]

#[path = "support/frozen_snapshot.rs"]
mod frozen_snapshot;
#[path = "support/postgres_harness.rs"]
mod postgres_harness;
#[path = "support/sealed_release.rs"]
mod sealed_release;
#[path = "support/v062_register.rs"]
mod v062_register;

use std::{collections::BTreeSet, fs, os::unix::fs::PermissionsExt as _, time::Duration};

use frozen_snapshot::{frozen_snapshot, FrozenEffect, FrozenGuard, FrozenWrite};
use postgres_harness::TestDatabase;
use registry_breg::compiler::{compile_project, module_digest, CompileProfile};
use registry_breg::contract::NormalizationStep;
use registry_breg::contract::{parse_module_yaml, parse_project_yaml};
use registry_breg::field_encryption::{
    FieldEncryptionProvider, FieldEncryptionService, FieldKeyStore,
};
use registry_breg::field_encryption_backfill::{
    preflight_field_encryption_backfill, BlindIndexReindexFieldPreflight,
    BlindIndexReindexStepPreflight, FieldEncryptionBackfillPreflightError,
    FieldEncryptionBackfillPreflightRequest, FieldEncryptionBackfillTimeouts,
};
use registry_breg::migration::{
    apply_verified_package, apply_verified_package_with_report, bind_active_package,
    plan_verified_package, read_activation_status, read_recorded_registry_state,
    ActivationDeployment, ActivationPlan, AppliedFieldEncryptionKeySource, ApplyOutcome,
    ApplyPrecondition, ApplyRoles, ApplyTimeouts, ApplyVerifiedPackageRequest,
    DestructiveBackupEvidence, MigrationError, PlannedActivation, RecordedRegistryState,
    ReviewedMigrationFaultPoint,
};
use registry_breg::migration_plan::{
    ArtifactDigestBinding, ChunkCursorProtocol, ExternalBackupBinding, MigrationRehearsalReceipt,
    RehearsalFixture, RehearsalRowAssertion, ReviewedChangeCover, ReviewedFieldEncryptionHistory,
    ReviewedMigrationAssertionDescriptor, ReviewedMigrationDescriptor, ReviewedMigrationFile,
    ReviewedMigrationObject, ReviewedMigrationObjectKind, ReviewedMigrationRecovery,
    ReviewedMigrationSource, ReviewedMigrationStepDescriptor,
};
use registry_breg::migration_reconcile::{
    reconcile_failed_migration, ReconcileActiveCatalog, ReconcileAudit, ReconcileError,
    ReconcileOutcome, ReconcileReport, ReconcileRequest, ReconcileTimeouts,
    UNRESOLVABLE_CATALOG_UNMATCHED, UNRESOLVABLE_LEDGER_DIFFERS, UNRESOLVABLE_STEPS_COMMITTED,
};
use registry_breg::package::{
    compiled_registry_change_set, load_package, load_predecessor_package, prepare_package,
    CompiledRegistryChangeClass, CompiledRegistryChangeCode, CompiledRegistryMigrationBaseline,
    PackageBuildRequest, PackageLoadContext, PackageMigrationPlanInput, PackageModuleSource,
    PackageSourceFile, PreparedPackage, VerifiedPackage, VerifiedPredecessorPackage,
};
use registry_breg::postgres::{
    begin_record_transaction, find_runtime_write_authority_for_test, index_revisions_for_test,
    install_compiled_schema, managed_schema_fingerprint, rehearse_successor_migration,
    verify_catalog_identity_for_catalog, ClaimContext, DedicatedApplyConnection,
    ExpectedManagedCatalog, ExpectedRegistryIdentity, MigrationRehearsalError, PostgresFailure,
    PostgresKernelError, RegistryLockKey, RehearsalAssertionPhase, RehearsalOutcome,
    RuntimeWriteAuthority, SuccessorMigrationRehearsal, MANAGED_SCHEMAS,
};
use registry_breg::unattended::{unattended_reasons, SuccessorTrial};
use registry_breg::{CompiledRegistry, ACTION_CONTINUATIONS_TABLE as CONTINUATIONS};
use registry_platform_audit::AuditProfile;
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::package::{write_sum_file, PackageLimits};
use registry_platform_config::{SecretProvider, SecretReference, SecretResolver};
use registry_platform_crypto::field_encryption::ENVELOPE_MEMBER_TAG;
use sealed_release::record_release;
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use uuid::Uuid;
use v062_register::{activate_as_v062, record_activation, restore_v062_schema};

const ENVIRONMENT: &str = "local";
const INSTANCE: &str = "migration-instance";
const DATABASE: &str = "migration-database";
const SOURCE_REVISION: &str = "migration-source-revision";
/// The per-statement bound of every apply in this suite. No test here proves
/// an apply statement times out (reviewed migrations declare their own, much
/// shorter, timeouts for that), so the bound only has to outlast a shared CI
/// database stalled behind another test's forced checkpoint, which has held a
/// small catalog query past five seconds.
const APPLY_STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
const RECONCILE_OPERATOR_CANARY: &str = "RECONCILE-OP-CANARY.2026_12:inc/1#1";
/// The next step for a database that its instance claim does not name. The
/// release that built the active package can read that package, a later one may
/// not.
const ADOPT_A_COPY: &str =
    "run `bregctl instance-claim adopt` with the release that built the active package";
const FIXTURE_JOURNEYS: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: asset-list
    steps:
      - id: list-assets
        recordType: asset
        accessProfile: reader
        claims: {principal: package-reader}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#;

/// Every activation installs the product-owned access-log storage, whether or
/// not the Registry collects a log. Later disabling collection retains its rows
/// and the bounded expiry authority instead of treating the log as disposable
/// schema.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subject_access_log_storage_survives_disabled_collection() {
    let database = TestDatabase::create(1).await;
    let (prior, fingerprint, active, _initial) =
        activate_without_access_log_collection(&database).await;

    let enabled = compile_variant(Variant::SubjectWithLog);
    // The log policy changes the package contract, not its entity DDL; the
    // catalog fingerprint already includes the product-owned log objects.
    let target_fingerprint = fingerprint;
    let successor = publish_and_load(
        prepare_package(build_request(
            Variant::SubjectWithLog,
            Some(&active.package_digest),
            &target_fingerprint,
            PackageMigrationPlanInput::Successor {
                prior_registry: Box::new(prior.clone()),
            },
        ))
        .unwrap(),
        local_context(),
    );
    let enabled_active = apply(
        &database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .unwrap();
    database.admin.execute("INSERT INTO registry_internal.registry_subject_access_log
        (event_id,entity_id,record_id,requester,operation_id,authority_entity,access_profile,package_revision,request_id,visible_after,expires_at)
        VALUES ($1,'asset',$2,'requesting-service','records.asset.get','asset','reader',$3,$4,transaction_timestamp(),transaction_timestamp()+interval '1 day')",
        &[&Uuid::new_v4(),&Uuid::new_v4(),&enabled_active.activation_id,&Uuid::new_v4()]).await.unwrap();

    let disabled = publish_and_load(
        prepare_package(build_request(
            Variant::SubjectWithoutLog,
            Some(&enabled_active.package_digest),
            &target_fingerprint,
            PackageMigrationPlanInput::Successor {
                prior_registry: Box::new(enabled),
            },
        ))
        .unwrap(),
        local_context(),
    );
    let disabled_active = apply(
        &database,
        &disabled,
        ApplyPrecondition::Successor {
            current: &enabled_active,
        },
    )
    .await
    .unwrap();
    assert_ready_target(&database, &disabled_active).await;
    let pool = database.runtime_config.build_pool().unwrap();
    let runtime = pool.get_for_test().await.unwrap();
    let retained: i64 = runtime
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_subject_access_log",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(retained, 1);
    let removed: i64 = runtime
        .query_one("SELECT registry_internal.expire_subject_access_log()", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        removed, 0,
        "disabling collection never erases unexpired entries"
    );
    database.admin.batch_execute("UPDATE registry_internal.registry_subject_access_log SET accessed_at=accessed_at-interval '2 days',visible_after=visible_after-interval '2 days',expires_at=expires_at-interval '2 days'").await.unwrap();
    let removed: i64 = runtime
        .query_one("SELECT registry_internal.expire_subject_access_log()", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        removed, 1,
        "the runtime retains only expired-entry erasure authority"
    );
    drop(runtime);
    drop(pool);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_only_successor_reports_its_catalog_fingerprint_mismatch() {
    let database = TestDatabase::create(1).await;
    let (prior, measured, active, _) = activate_without_access_log_collection(&database).await;
    let declared = digest(b"different metadata-only target fingerprint");
    assert_ne!(declared, measured);
    let successor = publish_and_load(
        prepare_package(build_request(
            Variant::SubjectWithLog,
            Some(&active.package_digest),
            &declared,
            PackageMigrationPlanInput::Successor {
                prior_registry: Box::new(prior),
            },
        ))
        .expect("metadata-only successor prepares"),
        local_context(),
    );
    assert!(successor.manifest().migration_plan.statements.is_empty());

    assert_value_free(
        apply(
            &database,
            &successor,
            ApplyPrecondition::Successor { current: &active },
        )
        .await
        .err(),
        MigrationError::SchemaFingerprintMismatchAfterMaintenance { declared, measured },
    );
    assert_non_ready_target(&database, &active, &successor, "failed").await;
    database.cleanup().await;
}

/// A database a release before the Proposal subject wrote has no
/// `subject_reference` column. Applying a successor package installs it in
/// place and keeps every existing Proposal, with no subject bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_successor_adds_the_proposal_subject_column_in_place() {
    let database = TestDatabase::create(1).await;
    let (prior, fingerprint, active, _initial) =
        activate_without_access_log_collection(&database).await;
    let existing = Uuid::new_v4();
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_proposal_state
             (action_id, proposal_id, owner_reference, state, submission_version, workflow_revision)
             VALUES ('earlier-action', $1, 'earlier-owner', 'cancelled', 1, 1)",
            &[&existing],
        )
        .await
        .unwrap();
    database
        .admin
        .batch_execute(
            "DROP INDEX registry_internal.registry_proposal_subject;
             ALTER TABLE registry_internal.registry_proposal_state DROP COLUMN subject_reference;",
        )
        .await
        .unwrap();

    let successor = publish_and_load(
        prepare_package(build_request(
            Variant::SubjectWithLog,
            Some(&active.package_digest),
            &fingerprint,
            PackageMigrationPlanInput::Successor {
                prior_registry: Box::new(prior),
            },
        ))
        .unwrap(),
        local_context(),
    );
    let upgraded = apply(
        &database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("a successor installs the subject column over an earlier catalog");
    assert_ready_target(&database, &upgraded).await;
    let row = database
        .admin
        .query_one(
            "SELECT subject_reference, to_regclass('registry_internal.registry_proposal_subject') IS NOT NULL
               FROM registry_internal.registry_proposal_state WHERE proposal_id=$1",
            &[&existing],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, Option<String>>(0), None);
    assert!(
        row.get::<_, bool>(1),
        "the partial subject index is installed"
    );
    let constrained: bool = database
        .admin
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
              WHERE conrelid = 'registry_internal.registry_proposal_state'::regclass
                AND contype = 'c'
                AND pg_get_constraintdef(oid) LIKE '%subject_reference%')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(constrained, "an empty subject reference is refused");
    database.cleanup().await;
}

/// Every activation installs the subject access-log storage, so a catalog
/// without it is not one an activation left behind. The catalog check refuses
/// it for a Registry that collects no log exactly as for one that does, and
/// applying the active package again reinstalls the storage inside the
/// activation rather than accepting the catalog as it stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_catalog_without_subject_access_log_storage_is_refused() {
    let database = TestDatabase::create(1).await;
    let (_prior, _fingerprint, active, initial) =
        activate_without_access_log_collection(&database).await;
    let (migration, task) = database.connect_migration().await;
    migration.batch_execute("DROP FUNCTION registry_internal.expire_subject_access_log(); DROP TABLE registry_internal.registry_subject_access_log;").await.unwrap();
    drop(migration);
    task.abort();

    let pool = database.runtime_config.build_pool().unwrap();
    let runtime = pool.get_for_test().await.unwrap();
    for variant in [Variant::SubjectWithoutLog, Variant::SubjectWithLog] {
        let refused = verify_catalog_identity_for_catalog(
            &**runtime,
            &active,
            &ExpectedManagedCatalog::compiled(&compile_variant(variant)),
            &database.migration_role,
            &database.runtime_role,
        )
        .await
        .expect_err("the closed catalog requires the access-log storage");
        assert!(
            matches!(
                refused,
                PostgresKernelError::CatalogInvariant(
                    "managed object ownership differs from the closed catalog"
                )
            ),
            "{refused:?}"
        );
    }
    drop(runtime);
    drop(pool);

    let repaired = apply(
        &database,
        &initial,
        ApplyPrecondition::RoleChange { current: &active },
    )
    .await
    .expect("the apply reinstalls the storage the active package records");
    assert_ready_target(&database, &repaired).await;
    assert_eq!(repaired.schema_fingerprint, active.schema_fingerprint);
    let installed: bool = database
        .admin
        .query_one(
            "SELECT pg_catalog.to_regclass('registry_internal.registry_subject_access_log') IS NOT NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(installed, "the activation installs the storage");
    database.cleanup().await;
}

/// Activate the variant that collects no subject access log. Returns the
/// compiled registry, the fingerprint of its catalog, the active identity,
/// and the active package.
async fn activate_without_access_log_collection(
    database: &TestDatabase,
) -> (
    CompiledRegistry,
    String,
    ExpectedRegistryIdentity,
    VerifiedPackage,
) {
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .unwrap();
    let prior = compile_variant(Variant::SubjectWithoutLog);
    let fingerprint = initial_fingerprint(database, &prior).await;
    let initial =
        prepare_and_load_initial_variant(Variant::SubjectWithoutLog, &prior, &fingerprint);
    let active = apply(database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .unwrap();
    (prior, fingerprint, active, initial)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_backfill_and_destructive_recovery_are_bounded_resumable_and_activation_closed(
) {
    let database = TestDatabase::create(1).await;
    let _unused_harness_configs = (&database.runtime_config, &database.tls_runtime_config);
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");

    let base = compile_variant(Variant::Base);
    let initial_fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &initial_fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial package activates through the library coordinator");
    seed_backfill_rows(&database, &base, 5).await;

    let required = compile_variant(Variant::RankRequired);
    let required_fingerprint = required_target_fingerprint(&database, &required).await;
    let backfill = backfill_source(BackfillSourceRequest {
        id: "rank-required",
        current: &active,
        prior: &base,
        candidate: &required,
        final_fingerprint: &required_fingerprint,
        pre: AssertionMode::True,
        post: AssertionMode::True,
        rehearsed_rows: 5,
    });
    let required_package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &required_fingerprint,
        backfill,
    );

    database
        .provision_policy_roles(required_package.registry())
        .await;
    let interrupted = apply_verified_package(
        request(
            &database,
            &required_package,
            ApplyPrecondition::Successor { current: &active },
        )
        .with_fault_for_test(ReviewedMigrationFaultPoint::AfterCommittedChunk(1)),
    )
    .await;
    assert_value_free(interrupted.err(), MigrationError::ApplyFailed);
    let first_checkpoint = step_snapshot(&database, &required_package, "backfill-rank").await;
    assert_eq!(first_checkpoint.0, "applying");
    assert_eq!(first_checkpoint.2, 2);
    assert!(first_checkpoint.1.is_some());
    assert_eq!(
        reviewed_migration_history(&database).await,
        (2, vec![2]),
        "the committed chunk appended one revision per row it changed in one commit"
    );
    assert_non_ready_target(&database, &active, &required_package, "applying").await;
    let interrupted_activation = activation_at(&database, 2).await;
    assert_ne!(interrupted_activation, active.activation_id);
    // The durable state shows the target still applying, so the attempt's
    // audit request is answered unfinished rather than failed.
    let interrupted_audit = activation_audit_records(&database, &interrupted_activation);
    assert_eq!(interrupted_audit.len(), 2, "{interrupted_audit:?}");
    assert_eq!(interrupted_audit[1].0, "response");
    assert_eq!(interrupted_audit[1].1["outcome"], "unfinished");

    let wrong_source = backfill_source(BackfillSourceRequest {
        id: "wrong-recovery-target",
        current: &active,
        prior: &base,
        candidate: &required,
        final_fingerprint: &required_fingerprint,
        pre: AssertionMode::True,
        post: AssertionMode::True,
        rehearsed_rows: 5,
    });
    let wrong_package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &required_fingerprint,
        wrong_source,
    );
    let wrong_resume = apply(
        &database,
        &wrong_package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_value_free(wrong_resume.err(), MigrationError::ApplyFailed);
    assert_eq!(
        step_snapshot(&database, &required_package, "backfill-rank").await,
        first_checkpoint,
        "a different reviewed target cannot advance the exact durable checkpoint"
    );

    let required_active = apply(
        &database,
        &required_package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the exact interrupted target resumes");
    // The resumed run is the interrupted activation, not a second one, and
    // every chunk either run committed is scoped to that one activation id.
    assert_eq!(required_active.activation_id, interrupted_activation);
    let chunk_scopes = database
        .admin
        .query(
            "SELECT DISTINCT originating_package_revision
               FROM registry_internal.registry_revision_commits
              WHERE system_origin = 'breg-reviewed-migration-v1'",
            &[],
        )
        .await
        .expect("reviewed migration commit scopes read")
        .iter()
        .map(|row| row.get::<_, String>(0))
        .collect::<Vec<_>>();
    assert_eq!(chunk_scopes, vec![interrupted_activation.clone()]);
    let completed = step_snapshot(&database, &required_package, "backfill-rank").await;
    assert_eq!(completed.0, "completed");
    assert_eq!(completed.2, 5);
    assert_all_ranks(&database, &required, 1).await;
    assert_eq!(
        reviewed_migration_history(&database).await,
        (5, vec![2, 2, 1]),
        "every chunk commit journals its own rows once, and the resumed run does not \
         journal the committed chunk again"
    );
    assert_ready_target(&database, &required_active).await;

    let ledger_before_destructive = ledger_snapshot(&database).await;
    assert_eq!(ledger_before_destructive.len(), 2);
    assert!(ledger_before_destructive
        .iter()
        .all(|entry| entry.2 == "applied"));
    let immutable_replay = apply(
        &database,
        &required_package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_value_free(immutable_replay.err(), MigrationError::ApplyFailed);
    assert_eq!(
        ledger_snapshot(&database).await,
        ledger_before_destructive,
        "an applied reviewed migration and its step checkpoints are immutable"
    );

    let removed = compile_variant(Variant::LegacyRemoved);
    let destructive_fingerprint = destructive_target_fingerprint(&database, &removed).await;
    let backup_bytes = synthetic_backup_sql(&required, &required_active, &database.runtime_role, 5);
    let backup_digest = digest(&backup_bytes);
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("current time formats");
    let reviewed_destructive_source = destructive_recovery_source(
        "remove-legacy",
        &required_active,
        &required,
        &removed,
        &destructive_fingerprint,
    );
    let destructive_package = prepare_and_load_reviewed(
        &required_active,
        &required,
        Variant::LegacyRemoved,
        &destructive_fingerprint,
        reviewed_destructive_source,
    );
    let view_transition = &destructive_package.manifest().migration_plan.statements;
    assert_eq!(view_transition.len(), 1);
    assert!(view_transition[0]
        .sql
        .starts_with("CREATE VIEW registry_source."));
    assert!(!view_transition[0].sql.contains("CASCADE"));
    let backup_root = tempfile::Builder::new()
        .prefix("registry-backup-canary-")
        .tempdir_in(
            std::env::temp_dir()
                .canonicalize()
                .expect("canonical temporary root"),
        )
        .expect("backup temporary directory creates");
    let backup_path = backup_root.path().join("path-record-sql-canary.backup");
    fs::write(&backup_path, &backup_bytes).expect("restorable backup artifact writes");
    fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600))
        .expect("backup evidence permissions close");
    let binding_path = destructive_package
        .reviewed_migration_plan()
        .expect("destructive plan remains validated")
        .migrations()[0]
        .descriptor
        .backup_binding_path
        .as_deref()
        .expect("destructive binding path exists");
    let binding = ExternalBackupBinding {
        database_id: DATABASE.to_owned(),
        prior_package_digest: required_active.package_digest.clone(),
        prior_schema_fingerprint: required_active.schema_fingerprint.clone(),
        backup_file: backup_path.to_str().expect("UTF-8 backup path").to_owned(),
        sha256: backup_digest,
        byte_length: backup_bytes.len() as u64,
        created_at: now,
        max_age_seconds: 3_600,
    };
    let binding_file = write_backup_binding(backup_root.path(), "binding.json", &binding);

    let missing = apply(
        &database,
        &destructive_package,
        ApplyPrecondition::Successor {
            current: &required_active,
        },
    )
    .await;
    assert_value_free(missing.err(), MigrationError::BackupEvidence);
    assert_ready_target(&database, &required_active).await;

    let wrong_target_evidence = [DestructiveBackupEvidence::new(
        "modules/core/migrations/wrong-target/backup.json",
        &binding_file,
    )];
    let wrong_target = apply_with_evidence(
        &database,
        &destructive_package,
        &required_active,
        &wrong_target_evidence,
    )
    .await;
    assert_value_free(wrong_target.err(), MigrationError::BackupEvidence);
    assert_ready_target(&database, &required_active).await;

    fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o644))
        .expect("test opens backup permissions");
    let loose_evidence = [DestructiveBackupEvidence::new(binding_path, &binding_file)];
    let loose = apply_with_evidence(
        &database,
        &destructive_package,
        &required_active,
        &loose_evidence,
    )
    .await;
    assert_value_free(loose.err(), MigrationError::BackupEvidence);
    assert_ready_target(&database, &required_active).await;
    fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600))
        .expect("test restores backup permissions");

    let symlink_path = backup_root.path().join("backup-link");
    std::os::unix::fs::symlink(&backup_path, &symlink_path).expect("test symlink creates");
    let symlink_binding = write_backup_binding(
        backup_root.path(),
        "symlink-binding.json",
        &ExternalBackupBinding {
            backup_file: symlink_path.to_str().expect("UTF-8 link path").to_owned(),
            ..binding.clone()
        },
    );
    let symlink_evidence = [DestructiveBackupEvidence::new(
        binding_path,
        &symlink_binding,
    )];
    let symlink = apply_with_evidence(
        &database,
        &destructive_package,
        &required_active,
        &symlink_evidence,
    )
    .await;
    assert_value_free(symlink.err(), MigrationError::BackupEvidence);
    assert_ready_target(&database, &required_active).await;

    // A binding describes one database's backup, so every refusal below is of
    // the binding an operator supplies, never of the package.
    for (name, refused) in [
        (
            "wrong-digest.json",
            ExternalBackupBinding {
                sha256: digest(b"different-backup"),
                ..binding.clone()
            },
        ),
        (
            "stale.json",
            ExternalBackupBinding {
                created_at: "2020-01-01T00:00:00Z".to_owned(),
                max_age_seconds: 60,
                ..binding.clone()
            },
        ),
        (
            "other-database.json",
            ExternalBackupBinding {
                database_id: "other-database".to_owned(),
                ..binding.clone()
            },
        ),
        (
            "other-package.json",
            ExternalBackupBinding {
                prior_package_digest: active.package_digest.clone(),
                ..binding.clone()
            },
        ),
    ] {
        let refused_file = write_backup_binding(backup_root.path(), name, &refused);
        let evidence = [DestructiveBackupEvidence::new(binding_path, &refused_file)];
        let outcome =
            apply_with_evidence(&database, &destructive_package, &required_active, &evidence).await;
        assert_value_free(outcome.err(), MigrationError::BackupEvidence);
        assert_ready_target(&database, &required_active).await;
    }

    // The runtime identity names the database; a package names none.
    database
        .provision_policy_roles(destructive_package.registry())
        .await;
    let wrong_database = apply_verified_package(
        request_for_deployment(
            &database,
            &destructive_package,
            ApplyPrecondition::Successor {
                current: &required_active,
            },
            ActivationDeployment::new(ENVIRONMENT, INSTANCE, "other-database"),
        )
        .with_destructive_backup_evidence(&[DestructiveBackupEvidence::new(
            binding_path,
            &binding_file,
        )]),
    )
    .await;
    assert_value_free(wrong_database.err(), MigrationError::DatabaseMismatch);
    assert_ready_target(&database, &required_active).await;

    let valid_evidence = [DestructiveBackupEvidence::new(binding_path, &binding_file)];
    let destructive_fault = apply_with_evidence(
        &database,
        &destructive_package,
        &required_active,
        &valid_evidence,
    )
    .await
    .expect_err("the second reviewed drop deterministically faults after the first committed drop");
    // The second drop names the column the first already dropped, so the
    // refusal carries PostgreSQL's undefined-column SQLSTATE.
    assert_value_free(
        Some(destructive_fault),
        MigrationError::StatementFailed(PostgresFailure {
            sqlstate: Some("42703".to_owned()),
            ..PostgresFailure::default()
        }),
    );
    assert_non_ready_target(&database, &required_active, &destructive_package, "failed").await;
    assert_eq!(
        step_snapshot(&database, &destructive_package, "drop-legacy")
            .await
            .0,
        "completed"
    );
    assert_eq!(
        step_snapshot(&database, &destructive_package, "drop-legacy-after-restore")
            .await
            .0,
        "pending"
    );
    assert_legacy_column_absent(&database, &required).await;

    restore_synthetic_backup(&database, &required, &binding, &backup_path).await;
    assert_restored_prior_schema_and_rows(&database, &required, &required_active, 5).await;

    let active_noop = apply(
        &database,
        &required_package,
        ApplyPrecondition::Successor {
            current: &required_active,
        },
    )
    .await;
    assert_value_free(active_noop.err(), MigrationError::AlreadyActive);
    assert_non_ready_target(&database, &required_active, &destructive_package, "failed").await;

    let substituted_source = destructive_source(
        "remove-legacy-substituted-target",
        &required_active,
        &required,
        &removed,
        &destructive_fingerprint,
    );
    let substituted_package = prepare_and_load_reviewed(
        &required_active,
        &required,
        Variant::LegacyRemoved,
        &destructive_fingerprint,
        substituted_source,
    );
    let substituted_binding_path = substituted_package
        .reviewed_migration_plan()
        .expect("substituted plan validates")
        .migrations()[0]
        .descriptor
        .backup_binding_path
        .as_deref()
        .expect("substituted binding path exists");
    let substituted_evidence = [DestructiveBackupEvidence::new(
        substituted_binding_path,
        &binding_file,
    )];
    let substituted = apply_with_evidence(
        &database,
        &substituted_package,
        &required_active,
        &substituted_evidence,
    )
    .await;
    assert_value_free(substituted.err(), MigrationError::ApplyFailed);
    assert_non_ready_target(&database, &required_active, &destructive_package, "failed").await;
    assert_restored_prior_schema_and_rows(&database, &required, &required_active, 5).await;

    // The retry verifies a backup of its own, taken after the restore, so the
    // ledger must name that backup rather than the one the failed attempt
    // started with.
    let retry_backup_path = backup_root.path().join("retry-canary.backup");
    fs::write(&retry_backup_path, &backup_bytes).expect("retry backup artifact writes");
    fs::set_permissions(&retry_backup_path, fs::Permissions::from_mode(0o600))
        .expect("retry backup evidence permissions close");
    let retry_binding = ExternalBackupBinding {
        backup_file: retry_backup_path
            .to_str()
            .expect("UTF-8 retry backup path")
            .to_owned(),
        ..binding.clone()
    };
    let retry_binding_file =
        write_backup_binding(backup_root.path(), "retry-binding.json", &retry_binding);
    let retry_evidence = [DestructiveBackupEvidence::new(
        binding_path,
        &retry_binding_file,
    )];
    let destructive_active = apply_with_evidence(
        &database,
        &destructive_package,
        &required_active,
        &retry_evidence,
    )
    .await
    .expect("the exact reviewed failed target performs the bound fix-forward step and activates");
    assert_ready_target(&database, &destructive_active).await;
    assert_legacy_column_absent(&database, &required).await;
    assert_eq!(ledger_snapshot(&database).await.len(), 3);
    assert!(ledger_snapshot(&database)
        .await
        .iter()
        .all(|entry| entry.2 == "applied"));
    // The destructive activation records the backup the applying attempt was
    // bound to, as the binding described it, so the ledger names what a
    // restore would use.
    let backup_references: serde_json::Value = database
        .admin
        .query_one(
            "SELECT backup_references FROM registry_internal.registry_migrations
              WHERE apply_order = 3",
            &[],
        )
        .await
        .expect("the ledger reads")
        .get(0);
    assert_eq!(
        backup_references,
        serde_json::json!([{
            "bindingPath": binding_path,
            "backupFile": retry_binding.backup_file,
            "sha256": retry_binding.sha256,
            "byteLength": retry_binding.byte_length,
            "createdAt": retry_binding.created_at,
        }])
    );

    database.cleanup().await;

    false_assertion_refusals_are_closed().await;
    row_count_mismatch_is_closed().await;
    lock_timeout_is_bounded().await;
    refused_step_reports_its_sqlstate().await;
}

/// Applying the active package again is refused as already active before
/// maintenance begins, and writes nothing. What the database records, read
/// under the exclusive apply lock, binds a package only when it names the
/// runtime identity's database and the exact active package digest, and
/// reports a registry held in maintenance as not ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_refuses_the_active_package_again_and_binds_only_the_recorded_package() {
    let ActivePackageFixture {
        database,
        root,
        initial,
        active,
    } = ActivePackageFixture::activate().await;

    let before = durable_snapshot(&database).await;
    assert_value_free(
        apply(
            &database,
            &initial,
            ApplyPrecondition::Successor { current: &active },
        )
        .await
        .err(),
        MigrationError::AlreadyActive,
    );
    assert_eq!(durable_snapshot(&database).await, before);

    let recorded = recorded_state(&database, &initial)
        .await
        .expect("the recorded state reads")
        .expect("an activated database records its state");
    assert_eq!(
        recorded,
        RecordedRegistryState {
            posture: initial.posture(),
            identity: active.clone(),
            ready: true,
            activation_applied: true,
        }
    );
    bind_active_package(&recorded.identity, initial.package_digest(), deployment())
        .expect("the recorded active package binds");
    assert_eq!(durable_snapshot(&database).await, before);

    // Another package of the same registry is not the active package.
    let other_root = root.path().join("other-package");
    let other = prepare_package(build_request(
        Variant::Base,
        None,
        &digest(b"another schema of the same registry"),
        PackageMigrationPlanInput::InitialCompiledDdl,
    ))
    .expect("another package prepares");
    other
        .publish_to_directory(&other_root)
        .expect("another package publishes");
    let other = load_package(&other_root, &local_context()).expect("another package loads");
    assert_value_free(
        bind_active_package(&recorded.identity, other.package_digest(), deployment()).err(),
        MigrationError::ActivePackageMismatch,
    );
    assert_value_free(
        bind_active_package(
            &recorded.identity,
            initial.package_digest(),
            ActivationDeployment::new(ENVIRONMENT, INSTANCE, "other-database"),
        )
        .err(),
        MigrationError::DatabaseMismatch,
    );

    // A registry held in maintenance is not ready, even for its own active
    // identity.
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
             SET maintenance_status = 'failed', maintenance_target_package_digest = $1
             WHERE singleton",
            &[&other.package_digest()],
        )
        .await
        .expect("administrator pins a failed maintenance target");
    let before = durable_snapshot(&database).await;
    let held = recorded_state(&database, &initial)
        .await
        .expect("the recorded state reads")
        .expect("a held database records its state");
    assert!(!held.ready, "a failed maintenance target is not ready");
    assert_eq!(durable_snapshot(&database).await, before);
    database.cleanup().await;
}

/// An unreachable database or a migration lock another session holds, before
/// maintenance begins, changes nothing, so it is never reported as a failed
/// migration that needs reconciliation. An unreachable database is reported
/// as unavailable and a held lock as held, never one as the other. This
/// holds for an activation and for reading the recorded registry state
/// alike, while the lock-free status read still answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_reports_an_unavailable_database_before_maintenance_as_unchanged() {
    let ActivePackageFixture {
        database,
        root: _root,
        initial,
        active: _,
    } = ActivePackageFixture::activate().await;
    let before = durable_snapshot(&database).await;

    let unreachable =
        database.migration_config_for_database(&format!("missing_{}", Uuid::new_v4().simple()));
    database.provision_policy_roles(initial.registry()).await;
    assert_value_free(
        apply_verified_package(ApplyVerifiedPackageRequest::new(
            &unreachable,
            &initial,
            deployment(),
            ApplyPrecondition::InitialActivation,
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            timeouts(),
            database.activation_audit(),
        ))
        .await
        .err(),
        MigrationError::DatabaseUnavailable,
    );
    assert_value_free(
        recorded_state_with(&unreachable, &database, &initial)
            .await
            .err(),
        MigrationError::DatabaseUnavailable,
    );

    let lock_key = registry_breg::postgres::RegistryLockKey::derive(&initial.manifest().package_id)
        .expect("package lock key derives");
    let (holder, holder_task) = database.connect_admin().await;
    holder
        .execute("SELECT pg_catalog.pg_advisory_lock($1)", &[&lock_key.get()])
        .await
        .expect("another session holds the apply lock");
    assert_value_free(
        apply(&database, &initial, ApplyPrecondition::InitialActivation)
            .await
            .err(),
        MigrationError::MigrationLockHeld,
    );
    assert_value_free(
        recorded_state(&database, &initial).await.err(),
        MigrationError::MigrationLockHeld,
    );
    read_activation_status(
        &database.migration_config,
        &database.migration_role,
        timeouts(),
    )
    .await
    .expect("the lock-free status read answers while the lock is held")
    .expect("the database records an activation");
    holder
        .execute(
            "SELECT pg_catalog.pg_advisory_unlock($1)",
            &[&lock_key.get()],
        )
        .await
        .expect("the other session releases the apply lock");
    holder_task.abort();

    assert_eq!(durable_snapshot(&database).await, before);
    database.cleanup().await;
}

/// A provisioned database that was never activated holds no registry state.
/// Reading it, which is what an apply without `--initial` does first, reports
/// no recorded state and creates none. It is never reported as a database
/// that is unavailable, because retrying cannot create the missing state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_reads_no_recorded_state_from_a_never_activated_database() {
    let PublishedInitialPackage {
        database,
        root: _root,
        initial,
    } = PublishedInitialPackage::publish().await;

    assert_eq!(
        recorded_state(&database, &initial)
            .await
            .expect("a never-activated database reads"),
        None
    );

    let (migration, task) = database.connect_migration().await;
    let state_table: Option<String> = migration
        .query_one(
            "SELECT pg_catalog.to_regclass('registry_internal.registry_state')::text",
            &[],
        )
        .await
        .expect("registry state lookup runs")
        .get(0);
    task.abort();
    assert_eq!(state_table, None, "the refusal created no registry state");
    database.cleanup().await;
}

/// One registry whose initial package is active.
struct ActivePackageFixture {
    database: TestDatabase,
    root: tempfile::TempDir,
    initial: VerifiedPackage,
    active: ExpectedRegistryIdentity,
}

impl ActivePackageFixture {
    async fn activate() -> Self {
        let PublishedInitialPackage {
            database,
            root,
            initial,
        } = PublishedInitialPackage::publish().await;
        let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
            .await
            .expect("initial package activates");
        Self {
            database,
            root,
            initial,
            active,
        }
    }
}

/// A provisioned database that has never been activated, with its initial
/// package published and loaded for activation.
struct PublishedInitialPackage {
    database: TestDatabase,
    root: tempfile::TempDir,
    initial: VerifiedPackage,
}

impl PublishedInitialPackage {
    async fn publish() -> Self {
        let database = TestDatabase::create(1).await;
        database
            .admin
            .batch_execute("CREATE EXTENSION btree_gist")
            .await
            .expect("administrator installs extension");
        let base = compile_variant(Variant::Base);
        let fingerprint = initial_fingerprint(&database, &base).await;
        let root = tempfile::Builder::new()
            .prefix("registry-active-package-")
            .tempdir_in(
                std::env::temp_dir()
                    .canonicalize()
                    .expect("canonical temporary root"),
            )
            .expect("package temporary directory creates");
        let package_root = root.path().join("package");
        prepare_package(build_request(
            Variant::Base,
            None,
            &fingerprint,
            PackageMigrationPlanInput::InitialCompiledDdl,
        ))
        .expect("initial package prepares")
        .publish_to_directory(&package_root)
        .expect("initial package publishes");
        let initial = load_package(&package_root, &local_context())
            .expect("initial package loads for activation");
        Self {
            database,
            root,
            initial,
        }
    }
}

async fn recorded_state(
    database: &TestDatabase,
    package: &VerifiedPackage,
) -> registry_breg::migration::Result<Option<RecordedRegistryState>> {
    recorded_state_with(&database.migration_config, database, package).await
}

async fn recorded_state_with(
    config: &registry_breg::postgres::ConnectionConfig,
    database: &TestDatabase,
    package: &VerifiedPackage,
) -> registry_breg::migration::Result<Option<RecordedRegistryState>> {
    read_recorded_registry_state(
        config,
        &package.manifest().package_id,
        &database.migration_role,
        timeouts(),
    )
    .await
}

/// A failed activation pins its target, and fixing forward is not always
/// available. Reconciliation must say which of the two packages the live
/// managed catalog actually is, execute only the transition that reading
/// proves safe, and refuse everything else without changing the database.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_reconciliation_completes_reverts_or_refuses_a_pinned_target() {
    reconciliation_completes_a_target_the_catalog_already_reached().await;
    reconciliation_reverts_a_target_that_reached_no_durable_step(false).await;
    reconciliation_assessment_writes_nothing().await;
}

/// The first activation after an upgrade also changes the delivery tables an
/// earlier release installed. When it fails, that change must not stand
/// between the operator and either way out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_reconciliation_reverts_a_failed_first_activation_after_an_upgrade() {
    reconciliation_reverts_a_target_that_reached_no_durable_step(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_reconciliation_completes_a_closed_first_activation_after_an_upgrade() {
    reconcile_completable_target(false, false, true).await;
}

/// A reviewed package states short limits for its own statements. The delivery
/// tables an upgrade changes are not its own, so they wait for a lock as long
/// as the operator allows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_reviewed_upgrade_waits_for_the_delivery_tables_as_long_as_the_operator_allows(
) {
    // What `backfill_source` declares.
    const PACKAGE_LOCK_LIMIT: Duration = Duration::from_millis(50);
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &fingerprint);
    let mut active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial package activates");
    seed_backfill_rows(&database, &base, 5).await;
    let required = compile_variant(Variant::RankRequired);
    let target_fingerprint = required_target_fingerprint(&database, &required).await;
    return_to_earlier_delivery_tables(&database, &base, &mut active).await;
    let source = backfill_source(BackfillSourceRequest {
        id: "short-package-limits",
        current: &active,
        prior: &base,
        candidate: &required,
        final_fingerprint: &target_fingerprint,
        pre: AssertionMode::True,
        post: AssertionMode::True,
        rehearsed_rows: 5,
    });
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        source,
    );

    // A backup reads the table until the activation has waited for it longer
    // than the package's limit.
    database
        .admin
        .batch_execute(
            "BEGIN; LOCK TABLE registry_internal.registry_webhook_delivery_state
               IN ACCESS SHARE MODE",
        )
        .await
        .expect("a reader holds the delivery table");
    let reader = async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline
            && !database
                .admin
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND relation =
                       'registry_internal.registry_webhook_delivery_state'::regclass)",
                    &[],
                )
                .await
                .expect("the reader sees who waits")
                .get::<_, bool>(0)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(PACKAGE_LOCK_LIMIT * 10).await;
        database
            .admin
            .batch_execute("COMMIT")
            .await
            .expect("the reader ends");
    };
    let operator_limits =
        ApplyTimeouts::new(Duration::from_secs(30), APPLY_STATEMENT_TIMEOUT).unwrap();
    let activation = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &package,
        deployment(),
        ApplyPrecondition::Successor { current: &active },
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        operator_limits,
        database.activation_audit(),
    ));
    let (activated, ()) = tokio::join!(activation, reader);
    let activated = activated.expect("the activation outlasts the reader");
    assert_ready_target(&database, &activated).await;
    database.cleanup().await;
}

/// Reconciliation executes a maintenance transition, so its request entry must
/// be accepted before that transition runs. A writer that refuses the request
/// entry leaves the pinned target, the ledger, and the journal as they were,
/// and a later writer can still revert the same target.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_reconciliation_changes_nothing_when_the_audit_writer_refuses_its_request_entry(
) {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("refusal scenario initial package activates");
    seed_backfill_rows(&database, &base, 5).await;
    let required = compile_variant(Variant::RankRequired);
    let target_fingerprint = required_target_fingerprint(&database, &required).await;
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        backfill_source(BackfillSourceRequest {
            id: "reconcile-refused-request",
            current: &active,
            prior: &base,
            candidate: &required,
            final_fingerprint: &target_fingerprint,
            pre: AssertionMode::False,
            post: AssertionMode::True,
            rehearsed_rows: 5,
        }),
    );
    let refused = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_value_free(refused.err(), MigrationError::ApplyFailed);

    let before = durable_snapshot(&database).await;
    database.audit_capture().fail_after(0);
    assert_eq!(
        reconcile(&database, &package, &active, &base, true)
            .await
            .expect_err("a refused request entry stops the revert"),
        ReconcileError::Unavailable
    );
    assert_eq!(durable_snapshot(&database).await, before);
    assert_non_ready_target(&database, &active, &package, "failed").await;

    database.audit_capture().restore();
    let reverted = reconcile(&database, &package, &active, &base, true)
        .await
        .expect("a later writer reverts the same target");
    assert!(reverted.executed);
    assert_ready_target(&database, &active).await;
    assert_reconcile_audit_is_minimized(&database, "reverted").await;
    database.cleanup().await;
}

/// Another session holding the exclusive migration lock is an apply in
/// progress, not an unreachable database. Assessment reports it as the
/// `in_progress` outcome, execution refuses with that outcome instead of
/// reporting success, and the lock-free read of the recorded activation still
/// answers while the lock is held. Nothing changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_reconciliation_reports_a_held_migration_lock_as_in_progress() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("in-progress scenario initial package activates");
    seed_backfill_rows(&database, &base, 5).await;
    let required = compile_variant(Variant::RankRequired);
    let target_fingerprint = required_target_fingerprint(&database, &required).await;
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        backfill_source(BackfillSourceRequest {
            id: "reconcile-in-progress",
            current: &active,
            prior: &base,
            candidate: &required,
            final_fingerprint: &target_fingerprint,
            pre: AssertionMode::False,
            post: AssertionMode::True,
            rehearsed_rows: 5,
        }),
    );
    let refused = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_value_free(refused.err(), MigrationError::ApplyFailed);
    let before = durable_snapshot(&database).await;

    let lock_key = registry_breg::postgres::RegistryLockKey::derive(&package.manifest().package_id)
        .expect("package lock key derives");
    let (holder, holder_task) = database.connect_admin().await;
    holder
        .execute("SELECT pg_catalog.pg_advisory_lock($1)", &[&lock_key.get()])
        .await
        .expect("another session holds the migration lock");

    let status = read_activation_status(
        &database.migration_config,
        &database.migration_role,
        timeouts(),
    )
    .await
    .expect("the lock-free read answers while the lock is held")
    .expect("the database records an activation");
    assert_eq!(status.identity, active);
    assert_eq!(status.maintenance_status, "failed");

    let assessed = reconcile(&database, &package, &active, &base, false)
        .await
        .expect("assessment reports the held lock as an outcome");
    assert_eq!(assessed.outcome, ReconcileOutcome::InProgress);
    assert!(!assessed.executed);
    assert_eq!(
        reconcile(&database, &package, &active, &base, true)
            .await
            .expect_err("execution refuses while another session holds the lock"),
        ReconcileError::NotExecutable(ReconcileOutcome::InProgress)
    );

    holder
        .execute(
            "SELECT pg_catalog.pg_advisory_unlock($1)",
            &[&lock_key.get()],
        )
        .await
        .expect("the other session releases the migration lock");
    holder_task.abort();
    assert_eq!(durable_snapshot(&database).await, before);
    assert_non_ready_target(&database, &active, &package, "failed").await;
    database.cleanup().await;
}

/// Reviewed migration checkpoints remain durable when final fingerprint
/// verification refuses. Reconciliation must retain that catalog finding
/// instead of misreporting the database as unavailable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reviewed_fingerprint_mismatch_keeps_checkpoints_and_reconcile_finding() {
    let (database, initial) = initial_package_database().await;
    let base = compile_variant(Variant::Base);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial package activates");
    seed_backfill_rows(&database, &base, 5).await;
    let required = compile_variant(Variant::RankRequired);
    let measured = required_target_fingerprint(&database, &required).await;
    let declared = digest(b"different declared target catalog");
    assert_ne!(declared, measured);
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &declared,
        backfill_source(BackfillSourceRequest {
            id: "reconcile-fingerprint-mismatch",
            current: &active,
            prior: &base,
            candidate: &required,
            final_fingerprint: &declared,
            pre: AssertionMode::True,
            post: AssertionMode::True,
            rehearsed_rows: 5,
        }),
    );
    assert_value_free(
        apply(
            &database,
            &package,
            ApplyPrecondition::Successor { current: &active },
        )
        .await
        .err(),
        MigrationError::SchemaFingerprintMismatchAfterMaintenance { declared, measured },
    );
    assert_non_ready_target(&database, &active, &package, "failed").await;
    assert_all_ranks(&database, &required, 1).await;
    assert_eq!(
        step_snapshot(&database, &package, "backfill-rank").await.0,
        "completed"
    );
    let before = plan_durable_state(&database).await;
    let assessed = reconcile(&database, &package, &active, &base, false)
        .await
        .expect("fingerprint mismatch remains an inspectable catalog finding");
    assert_eq!(assessed.outcome, ReconcileOutcome::Unresolvable);
    assert!(assessed
        .target_catalog_finding
        .is_some_and(|finding| finding.contains("fingerprint")));
    assert_eq!(assessed.durable_step_progress, Some(true));
    assert!(!assessed.executed);
    assert_eq!(plan_durable_state(&database).await, before);

    // An index nobody can use stops every catalog comparison. Reconciliation
    // names it and the statement that removes it.
    let table = &required
        .entities()
        .values()
        .next()
        .expect("the package declares a Record type")
        .physical_table;
    database
        .admin
        .batch_execute(&format!(
            "SET allow_system_table_mods = on;
             CREATE INDEX leftover_ccnew ON registry_data.\"{table}\" (record_id);
             UPDATE pg_catalog.pg_index SET indisvalid = false
              WHERE indexrelid = 'registry_data.leftover_ccnew'::regclass;"
        ))
        .await
        .unwrap_or_else(|error| panic!("leftover index installs: {error:?}"));
    let Err(ReconcileError::IndexInvalid { index, repair }) =
        reconcile(&database, &package, &active, &base, false).await
    else {
        panic!("reconciliation names the unusable index");
    };
    assert_eq!(index, "registry_data.leftover_ccnew");
    let (migration, migration_task) = database.connect_migration().await;
    migration
        .batch_execute(&repair)
        .await
        .expect("the named repair runs as the migration role");
    migration_task.abort();
    let repaired = reconcile(&database, &package, &active, &base, false)
        .await
        .expect("reconciliation answers again after the repair");
    assert_eq!(repaired.outcome, ReconcileOutcome::Unresolvable);
    database.cleanup().await;
}

/// A reviewed migration that v0.62.0 sealed runs over a register v0.62.0 left.
/// Interrupted between two steps, the next apply completes it. The table of
/// continued Action revisions stays out, as the package states.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reviewed_successor_sealed_before_the_continuation_table_activates_without_it() {
    const TABLE: &str = "registry_internal.registry_action_continuations";
    let (database, initial) = initial_package_database().await;
    let base = compile_variant(Variant::Base);
    let mut active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("initial package activates");
    seed_backfill_rows(&database, &base, 5).await;
    database
        .admin
        .batch_execute(&format!("DROP TABLE {TABLE}"))
        .await
        .expect("the register returns to the schema of v0.62.0");
    record_earlier_schema(&database, &base, &mut active).await;
    let required = compile_variant(Variant::RankRequired);
    let fingerprint = required_target_fingerprint(&database, &required).await;
    let package = prepare_and_load_reviewed_as(
        &active,
        &base,
        Variant::RankRequired,
        &fingerprint,
        backfill_source(BackfillSourceRequest {
            id: "backfill-of-v062",
            current: &active,
            prior: &base,
            candidate: &required,
            final_fingerprint: &fingerprint,
            pre: AssertionMode::True,
            post: AssertionMode::True,
            rehearsed_rows: 5,
        }),
        Some("0.62.0"),
    );
    let precondition = || ApplyPrecondition::Successor { current: &active };
    database.provision_policy_roles(package.registry()).await;
    apply_verified_package(
        request(&database, &package, precondition())
            .with_fault_for_test(ReviewedMigrationFaultPoint::AfterCommittedChunk(1)),
    )
    .await
    .expect_err("the migration is interrupted");
    let activated = apply(&database, &package, precondition())
        .await
        .expect("the next apply completes it");
    assert_eq!(activated.package_digest, package.package_digest());
    assert_all_ranks(&database, &required, 1).await;
    let table: Option<String> = database
        .admin
        .query_one("SELECT pg_catalog.to_regclass($1)::text", &[&TABLE])
        .await
        .expect("the catalog reads")
        .get(0);
    assert_eq!(table, None);
    database.cleanup().await;
}

/// A reviewed apply whose every durable step closed, failing only because an
/// administrator left an unmanaged object behind. While the object is there
/// the reconciliation is unresolvable and refuses to execute; once it is gone
/// the same reconciliation completes the activation exactly as an apply would.
async fn reconciliation_completes_a_target_the_catalog_already_reached() {
    reconcile_completable_target(false, false, false).await;
}

async fn reconcile_completable_target(check_mismatch: bool, legacy: bool, earlier_tables: bool) {
    use registry_platform_config::Posture::{Development, Production};
    let posture = if legacy { Production } else { Development };
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let initial = publish_and_load(
        prepare_package(build_request(
            Variant::Base,
            None,
            &fingerprint,
            PackageMigrationPlanInput::InitialCompiledDdl,
        ))
        .unwrap(),
        PackageLoadContext { posture },
    );
    let mut active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("reconciliation scenario initial package activates");
    seed_backfill_rows(&database, &base, 5).await;
    let required = compile_variant(Variant::RankRequired);
    let target_fingerprint = required_target_fingerprint(&database, &required).await;
    if earlier_tables {
        return_to_earlier_delivery_tables(&database, &base, &mut active).await;
    }
    let source = backfill_source(BackfillSourceRequest {
        id: "reconcile-completable",
        current: &active,
        prior: &base,
        candidate: &required,
        final_fingerprint: &target_fingerprint,
        pre: AssertionMode::True,
        post: AssertionMode::True,
        rehearsed_rows: 5,
    });
    let prepared = prepare_package(build_request(
        Variant::RankRequired,
        Some(&active.package_digest),
        &target_fingerprint,
        PackageMigrationPlanInput::ReviewedSuccessor {
            prior_registry: Box::new(base.clone()),
            prior_schema_fingerprint: active.schema_fingerprint.clone(),
            migrations: vec![source],
        },
    ))
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    let target_path = root.path().join("successor");
    prepared.publish_to_directory(&target_path).unwrap();
    let package = load_package(&target_path, &PackageLoadContext { posture }).unwrap();

    database
        .admin
        .batch_execute(
            "CREATE TABLE registry_data.reconcile_unmanaged_object (id integer PRIMARY KEY)",
        )
        .await
        .expect("administrator leaves an unmanaged object in a managed schema");
    let refused = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_value_free(refused.err(), MigrationError::ApplyFailed);
    assert_non_ready_target(&database, &active, &package, "failed").await;
    assert_eq!(
        step_snapshot(&database, &package, "backfill-rank").await.0,
        "completed"
    );

    let unresolvable = reconcile(&database, &package, &active, &base, false)
        .await
        .expect("an unresolvable catalog is reported, not refused");
    assert_eq!(unresolvable.outcome, ReconcileOutcome::Unresolvable);
    assert_eq!(
        unresolvable.unresolvable_reason,
        Some(UNRESOLVABLE_CATALOG_UNMATCHED)
    );
    assert!(unresolvable.target_catalog_finding.is_some());
    assert!(unresolvable.active_catalog_finding.is_some());
    assert!(!unresolvable.executed);
    let refused = reconcile(&database, &package, &active, &base, true)
        .await
        .expect_err("an unresolvable outcome is never executed");
    assert!(refused.to_string().contains(UNRESOLVABLE_CATALOG_UNMATCHED));
    assert_eq!(
        refused,
        ReconcileError::Unresolvable {
            reason: UNRESOLVABLE_CATALOG_UNMATCHED,
            target_catalog_finding: unresolvable.target_catalog_finding,
            active_catalog_finding: unresolvable.active_catalog_finding,
        }
    );
    assert_non_ready_target(&database, &active, &package, "failed").await;

    database
        .admin
        .batch_execute("DROP TABLE registry_data.reconcile_unmanaged_object")
        .await
        .expect("administrator removes the unmanaged object");
    let completable = reconcile(&database, &package, &active, &base, false)
        .await
        .expect("the catalog is now exactly the pinned target's");
    assert_eq!(completable.outcome, ReconcileOutcome::Completable);
    assert_eq!(completable.target_catalog_finding, None);
    assert_eq!(completable.reviewed_plan_closed, Some(true));
    assert!(!completable.executed);

    let before_refusal = durable_snapshot(&database).await;
    database.audit_capture().fail_after(0);
    assert_eq!(
        reconcile(&database, &package, &active, &base, true)
            .await
            .expect_err("a refused request entry stops the completion"),
        ReconcileError::Unavailable
    );
    assert_eq!(durable_snapshot(&database).await, before_refusal);
    database.audit_capture().restore();

    // A transition that fails after its request entry answers that entry
    // with a failed response under the same correlation.
    database
        .admin
        .batch_execute(
            "BEGIN; SELECT 1 FROM registry_internal.registry_state WHERE singleton FOR UPDATE",
        )
        .await
        .expect("administrator holds the Registry state row");
    let entries_before = database.audit_entries().len();
    reconcile(&database, &package, &active, &base, true)
        .await
        .expect_err("the activation cannot take the held Registry state row");
    database
        .admin
        .batch_execute("ROLLBACK")
        .await
        .expect("administrator releases the Registry state row");
    let failed = database.audit_entries().split_off(entries_before);
    assert_eq!(
        failed
            .iter()
            .map(|entry| (
                entry["phase"].as_str().expect("phase"),
                entry["record"]["outcome"].as_str().expect("outcome")
            ))
            .collect::<Vec<_>>(),
        [("request", "started"), ("response", "failed")],
        "{failed:?}"
    );
    assert_eq!(failed[0]["correlation"], failed[1]["correlation"]);
    assert!(!failed[1].to_string().contains(RECONCILE_OPERATOR_CANARY));

    if check_mismatch {
        let other = load_package(
            &target_path,
            &PackageLoadContext {
                posture: Production,
            },
        )
        .unwrap();
        let before = read_activation_status(
            &database.migration_config,
            &database.migration_role,
            timeouts(),
        )
        .await
        .unwrap();
        let error = reconcile(&database, &other, &active, &base, true)
            .await
            .expect_err("reconciliation refuses a different posture");
        assert_eq!(
            error,
            ReconcileError::PostureMismatch {
                recorded: Development,
                declared: Production,
            }
        );
        assert_eq!(
            before,
            read_activation_status(
                &database.migration_config,
                &database.migration_role,
                timeouts()
            )
            .await
            .unwrap()
        );
        assert_activation_posture(&database, Development.as_str()).await;
    }
    if legacy {
        database
            .admin
            .batch_execute(
                "ALTER TABLE registry_internal.registry_state DROP COLUMN posture;
             ALTER TABLE registry_internal.registry_migrations DROP COLUMN posture;",
            )
            .await
            .unwrap();
    }

    let completed = reconcile(&database, &package, &active, &base, true)
        .await
        .expect("the missing activation transition completes");
    assert_eq!(completed.outcome, ReconcileOutcome::Completable);
    assert!(completed.executed);
    let mut target = target_identity(&package);
    assert_reconciliation_transition(&completable, &completed, &active, &target, &package);
    target.activation_id = activation_at(&database, 2).await;
    assert_ready_target(&database, &target).await;
    assert_activation_posture(&database, posture.as_str()).await;
    assert_eq!(
        ledger_snapshot(&database)
            .await
            .iter()
            .filter(|entry| entry.2 == "applied")
            .count(),
        2
    );
    assert_all_ranks(&database, &required, 1).await;
    assert_reconcile_audit_is_minimized(&database, "completed").await;
    database.cleanup().await;
}

/// A reviewed apply refused by its own pre-assertion changes nothing durable.
/// Reconciliation must abandon that target so a different successor can be
/// applied, without moving the active identity.
async fn reconciliation_reverts_a_target_that_reached_no_durable_step(earlier_tables: bool) {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &fingerprint);
    let mut active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("revert scenario initial package activates");
    seed_backfill_rows(&database, &base, 5).await;
    let required = compile_variant(Variant::RankRequired);
    let target_fingerprint = required_target_fingerprint(&database, &required).await;
    if earlier_tables {
        return_to_earlier_delivery_tables(&database, &base, &mut active).await;
    }
    let abandoned = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        backfill_source(BackfillSourceRequest {
            id: "reconcile-abandoned",
            current: &active,
            prior: &base,
            candidate: &required,
            final_fingerprint: &target_fingerprint,
            pre: AssertionMode::False,
            post: AssertionMode::True,
            rehearsed_rows: 5,
        }),
    );
    let refused = apply(
        &database,
        &abandoned,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_value_free(refused.err(), MigrationError::ApplyFailed);
    assert_non_ready_target(&database, &active, &abandoned, "failed").await;

    let revertible = reconcile(&database, &abandoned, &active, &base, false)
        .await
        .expect("a target that reached no durable step is assessed");
    assert_eq!(revertible.outcome, ReconcileOutcome::Revertible);
    assert_eq!(revertible.active_catalog_finding, None);
    assert!(revertible.target_catalog_finding.is_some());
    assert_eq!(revertible.durable_step_progress, Some(false));
    assert!(!revertible.executed);

    let reverted = reconcile(&database, &abandoned, &active, &base, true)
        .await
        .expect("the pinned target is abandoned");
    assert!(reverted.executed);
    assert_reconciliation_transition(&revertible, &reverted, &active, &active, &abandoned);
    assert_ready_target(&database, &active).await;
    assert_eq!(
        ledger_snapshot(&database)
            .await
            .iter()
            .find(|entry| entry.0 == abandoned.package_digest())
            .map(|entry| entry.2.clone()),
        Some("reverted".to_owned()),
        "an abandoned target closes as reverted, freeing its digest"
    );
    assert_reconcile_audit_is_minimized(&database, "reverted").await;

    let successor = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        backfill_source(BackfillSourceRequest {
            id: "reconcile-successor",
            current: &active,
            prior: &base,
            candidate: &required,
            final_fingerprint: &target_fingerprint,
            pre: AssertionMode::True,
            post: AssertionMode::True,
            rehearsed_rows: 5,
        }),
    );
    let activated = apply(
        &database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("a different successor applies once the abandoned target is released");
    assert_ready_target(&database, &activated).await;
    assert_all_ranks(&database, &required, 1).await;
    database.cleanup().await;
}

/// Assessment is the default, and it must leave the maintenance state, the
/// migration ledger, and the audit journal exactly as it found them.
async fn reconciliation_assessment_writes_nothing() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("assessment scenario initial package activates");
    seed_backfill_rows(&database, &base, 5).await;
    let required = compile_variant(Variant::RankRequired);
    let target_fingerprint = required_target_fingerprint(&database, &required).await;
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        backfill_source(BackfillSourceRequest {
            id: "reconcile-assessment",
            current: &active,
            prior: &base,
            candidate: &required,
            final_fingerprint: &target_fingerprint,
            pre: AssertionMode::False,
            post: AssertionMode::True,
            rehearsed_rows: 5,
        }),
    );
    let refused = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_value_free(refused.err(), MigrationError::ApplyFailed);

    let before = durable_snapshot(&database).await;
    let assessed = reconcile(&database, &package, &active, &base, false)
        .await
        .expect("assessment reads the pinned target");
    assert_eq!(assessed.outcome, ReconcileOutcome::Revertible);
    assert!(!assessed.executed);
    assert_eq!(durable_snapshot(&database).await, before);

    // An extra pending step leaves every expected step and its progress intact.
    let extra_step = database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_migration_steps (
                 activation_id, migration_ordinal, step_ordinal, step_id,
                 step_kind, statement_checksum
             ) SELECT activation_id, 1000, 0, 'extra-step', step_kind, statement_checksum
                 FROM registry_internal.registry_migration_steps
                 WHERE activation_id = (SELECT activation_id
                     FROM registry_internal.registry_migrations WHERE apply_order = 2)
                 ORDER BY migration_ordinal, step_ordinal LIMIT 1",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(extra_step, 1);
    let inconsistent = durable_snapshot(&database).await;
    for execute in [false, true] {
        let refused = reconcile(&database, &package, &active, &base, execute)
            .await
            .expect("an inconsistent ledger is reported as unresolvable");
        assert_eq!(refused.outcome, ReconcileOutcome::Unresolvable);
        assert_eq!(
            refused.unresolvable_reason,
            Some(UNRESOLVABLE_LEDGER_DIFFERS)
        );
        assert!(refused.reviewed_plan_closed.is_none());
        assert!(!refused.executed);
    }
    assert_eq!(durable_snapshot(&database).await, inconsistent);
    database.cleanup().await;
}

/// A field added with `required: true` reaches an entity that already holds
/// rows. The compiled successor DDL must add the column without `NOT NULL`,
/// let the reviewed backfill populate it, and only then constrain it, so the
/// activation completes instead of entering durable failed maintenance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_added_required_field_backfills_before_the_column_is_constrained() {
    let database = TestDatabase::create(1).await;
    let _unused_harness_configs = (&database.runtime_config, &database.tls_runtime_config);
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");

    let base = compile_variant(Variant::Base);
    let initial_fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &initial_fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("added required field scenario activates its initial package");
    seed_backfill_rows(&database, &base, 5).await;

    let candidate = compile_variant(Variant::BatchAddedRequired);
    let change_set =
        compiled_registry_change_set(&base, &candidate, &active.package_digest).changes;
    assert!(
        change_set.iter().any(|change| {
            change.code == CompiledRegistryChangeCode::FieldAddedRequired
                && change.class == CompiledRegistryChangeClass::DataBackfillRequired
        }),
        "adding a required field stays a reviewable data backfill"
    );

    let target_fingerprint = added_required_target_fingerprint(&database, &candidate).await;
    let source = added_required_source(
        "add-required-batch",
        &active,
        &base,
        &candidate,
        &target_fingerprint,
        5,
    );
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::BatchAddedRequired,
        &target_fingerprint,
        source,
    );

    let activated = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the reviewed backfill runs before the added column is constrained");
    assert_ready_target(&database, &activated).await;
    assert_added_required_column(&database, &candidate, "reviewed-batch").await;
    assert_eq!(
        activated.schema_fingerprint, target_fingerprint,
        "the upgraded managed schema matches the measured target schema"
    );

    database.cleanup().await;
}

/// Every activation is one ledger row keyed by its own activation id, in the
/// database's apply order. The registry state names the active package digest
/// and the activation that made it active, and carries the physical claim the
/// initial activation recorded; no separate claim table exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_each_activation_is_one_ledger_row_in_apply_order() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");
    let base = compile_variant(Variant::Base);
    let initial_fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &initial_fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates");
    assert_eq!(active.package_digest, initial.package_digest());
    assert_activation_posture(&database, "development").await;
    let initial_activation =
        Uuid::parse_str(&active.activation_id).expect("the activation id is a UUID");

    let candidate = compile_variant(Variant::BatchAddedRequired);
    let target_fingerprint = added_required_target_fingerprint(&database, &candidate).await;
    let source = added_required_source(
        "add-required-ledger",
        &active,
        &base,
        &candidate,
        &target_fingerprint,
        0,
    );
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::BatchAddedRequired,
        &target_fingerprint,
        source,
    );
    let activated = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the successor activates");
    let successor_activation =
        Uuid::parse_str(&activated.activation_id).expect("the activation id is a UUID");
    assert_ne!(initial_activation, successor_activation);
    assert_activation_posture(&database, "development").await;

    let rows = database
        .admin
        .query(
            "SELECT activation_id, apply_order, package_digest, predecessor_package_digest,
                    registry_revision, plan_kind, migration_kind, outcome, role_mode,
                    runtime_role, operator_reference_hash, backup_references, applied_at IS NOT NULL
             FROM registry_internal.registry_migrations
             ORDER BY apply_order",
            &[],
        )
        .await
        .expect("the ledger reads");
    assert_eq!(rows.len(), 2);
    let expected = [
        (
            initial_activation,
            1_i64,
            initial.package_digest(),
            None,
            initial.registry().revision(),
            "initial",
            "compiled-additive",
        ),
        (
            successor_activation,
            2_i64,
            package.package_digest(),
            Some(initial.package_digest()),
            package.registry().revision(),
            "successor",
            "reviewed",
        ),
    ];
    for (row, expected) in rows.iter().zip(expected) {
        assert_eq!(row.get::<_, Uuid>(0), expected.0);
        assert_eq!(row.get::<_, i64>(1), expected.1);
        assert_eq!(row.get::<_, String>(2), expected.2);
        assert_eq!(row.get::<_, Option<String>>(3).as_deref(), expected.3);
        assert_eq!(row.get::<_, String>(4), expected.4);
        assert_eq!(row.get::<_, String>(5), expected.5);
        assert_eq!(row.get::<_, String>(6), expected.6);
        assert_eq!(row.get::<_, String>(7), "applied");
        assert_eq!(row.get::<_, String>(8), "split");
        assert_eq!(row.get::<_, String>(9), database.runtime_role.as_str());
        assert_eq!(row.get::<_, Option<String>>(10), None);
        assert_eq!(row.get::<_, serde_json::Value>(11), serde_json::json!([]));
        assert!(row.get::<_, bool>(12));
    }

    let state = database
        .admin
        .query_one(
            "SELECT active_package_digest, active_activation_id, schema_fingerprint,
                    maintenance_status, maintenance_target_package_digest,
                    database_oid IS NOT NULL, epoch
             FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("the registry state reads");
    assert_eq!(state.get::<_, String>(0), package.package_digest());
    assert_eq!(state.get::<_, Uuid>(1), successor_activation);
    assert_eq!(state.get::<_, String>(2), target_fingerprint);
    assert_eq!(state.get::<_, String>(3), "ready");
    assert_eq!(state.get::<_, Option<String>>(4), None);
    assert!(
        state.get::<_, bool>(5),
        "the initial activation records the claim"
    );
    assert_eq!(state.get::<_, i64>(6), 1);
    let claim_table: Option<String> = database
        .admin
        .query_one(
            "SELECT pg_catalog.to_regclass('registry_internal.registry_instance_claim')::text",
            &[],
        )
        .await
        .expect("the catalog reads")
        .get(0);
    assert_eq!(claim_table, None);

    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_activation_refuses_posture_changes_and_upgrades_legacy_columns() {
    use registry_breg::startup::{prepare_startup, StartupError};
    use registry_platform_config::Posture::{Development, Production};

    for (recorded, declared, message) in [
        (Production, Development, "this database is recorded as production; a development process never opens it"),
        (Development, Production, "this database was activated in the development posture; development data and settings are never promoted in place"),
    ] {
        let database = TestDatabase::create(1).await;
        database.admin.batch_execute("CREATE EXTENSION btree_gist").await.unwrap();
        let base = compile_variant(Variant::Base);
        let fingerprint = initial_fingerprint(&database, &base).await;
        let prepared = prepare_package(build_request(
            Variant::Base, None, &fingerprint, PackageMigrationPlanInput::InitialCompiledDdl,
        )).unwrap();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("package");
        prepared.publish_to_directory(&path).unwrap();
        let initial = load_package(&path, &PackageLoadContext { posture: recorded }).unwrap();
        let active = apply(&database, &initial, ApplyPrecondition::InitialActivation).await.unwrap();
        assert_activation_posture(&database, recorded.as_str()).await;

        let pool = database.runtime_config.build_pool().unwrap();
        let mut client = pool.get_for_test().await.unwrap();
        if recorded == Production {
            database.admin.batch_execute(
                "ALTER TABLE registry_internal.registry_state DROP COLUMN posture;
                 ALTER TABLE registry_internal.registry_migrations DROP COLUMN posture;"
            ).await.unwrap();
            let legacy = read_activation_status(&database.migration_config, &database.migration_role, timeouts())
                .await.unwrap().unwrap();
            assert_eq!(legacy.active_entry().unwrap().posture, Production);
            prepare_startup(&path, &PackageLoadContext { posture: Production }, DATABASE,
                &mut client, &database.migration_role, &database.runtime_role).await.unwrap();
        }

        let startup = prepare_startup(&path, &PackageLoadContext { posture: declared }, DATABASE,
            &mut client, &database.migration_role, &database.runtime_role).await.err().unwrap();
        assert_eq!(startup, StartupError::PostureMismatch { recorded, declared });
        assert_eq!(startup.to_string(), message);
        drop(client);

        let candidate = compile_variant(Variant::BatchAddedRequired);
        let target_fingerprint = added_required_target_fingerprint(&database, &candidate).await;
        let source = added_required_source("activation-posture", &active, &base, &candidate, &target_fingerprint, 0);
        let target = prepare_package(build_request(
            Variant::BatchAddedRequired, Some(&active.package_digest), &target_fingerprint,
            PackageMigrationPlanInput::ReviewedSuccessor {
                prior_registry: Box::new(base.clone()),
                prior_schema_fingerprint: active.schema_fingerprint.clone(),
                migrations: vec![source],
            },
        )).unwrap();
        let target_path = root.path().join("successor");
        target.publish_to_directory(&target_path).unwrap();
        let successor = load_package(&target_path, &PackageLoadContext { posture: declared }).unwrap();
        let precondition = || ApplyPrecondition::Successor { current: &active };
        let before = read_activation_status(&database.migration_config, &database.migration_role, timeouts()).await.unwrap();
        let planned = plan(&database, &successor, precondition(), false).await.unwrap_err();
        assert_eq!(planned, MigrationError::PostureMismatch { recorded, declared });
        assert_eq!(planned.to_string(), message);
        let applied = apply(&database, &successor, precondition()).await.unwrap_err();
        assert_eq!(applied, MigrationError::PostureMismatch { recorded, declared });
        assert_eq!(read_activation_status(&database.migration_config, &database.migration_role, timeouts()).await.unwrap(), before);

        let successor = load_package(&target_path, &PackageLoadContext { posture: recorded }).unwrap();
        apply(&database, &successor, precondition()).await.unwrap();
        assert_activation_posture(&database, recorded.as_str()).await;
        drop(pool);
        database.cleanup().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_reconcile_refuses_a_different_posture() {
    reconcile_completable_target(true, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_reconcile_upgrades_legacy_posture_columns() {
    reconcile_completable_target(false, true, false).await;
}

async fn assert_activation_posture(database: &TestDatabase, expected: &str) {
    let row = database
        .admin
        .query_one(
            "SELECT s.posture, m.posture FROM registry_internal.registry_state s
         JOIN registry_internal.registry_migrations m ON s.active_activation_id = m.activation_id
         WHERE s.singleton",
            &[],
        )
        .await
        .expect("the active state and ledger both record posture");
    assert_eq!(row.get::<_, String>(0), expected);
    assert_eq!(row.get::<_, String>(1), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_an_operator_reference_is_recorded_only_as_its_keyed_hash() {
    const REFERENCE: &str = "CHG-LEDGER.2026_12:ops/1#0123456789abcdef0123456789abcdef0123456";
    assert_eq!(
        REFERENCE.len(),
        registry_platform_audit::operator_reason::MAXIMUM_OPERATOR_REFERENCE_CHARS
    );
    let (database, initial) = initial_package_database().await;
    database.provision_policy_roles(initial.registry()).await;
    let active = apply_verified_package(
        request(&database, &initial, ApplyPrecondition::InitialActivation)
            .with_operator_reference(REFERENCE),
    )
    .await
    .expect("the initial package activates with an operator reference");

    let row = database
        .admin
        .query_one(
            "SELECT operator_reference_hash, row_to_json(migration)::text
             FROM registry_internal.registry_migrations AS migration
             WHERE activation_id = $1::text::uuid",
            &[&active.activation_id],
        )
        .await
        .expect("the activation's ledger row reads");
    let expected = AuditProfile::production_from_secret_bytes(vec![7; 32].into())
        .expect("the activation audit key is valid")
        .key_hasher()
        .audit_reference_hash(
            "breg-activation-operator-reference-v1",
            &active.activation_id,
            REFERENCE,
        )
        .expect("the reference hashes");
    assert_eq!(row.get::<_, Option<String>>(0), Some(expected));
    assert!(!row.get::<_, String>(1).contains(REFERENCE));
}

/// An operator who skips `bregctl provision` learns which command creates the
/// roles, and the database is as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_apply_without_the_policy_roles_names_the_command_and_changes_nothing() {
    let PublishedInitialPackage {
        database,
        root: _root,
        initial,
    } = PublishedInitialPackage::publish().await;
    let roles =
        registry_breg::postgres::list_derived_policy_roles(&database.admin, &database.runtime_role)
            .await
            .expect("the derived policy roles list");
    assert!(!roles.is_empty());
    for role in &roles {
        database
            .admin
            .batch_execute(&format!("DROP ROLE {}", quote(role)))
            .await
            .expect("an unused policy role drops");
    }

    let planned = plan_verified_package(ApplyVerifiedPackageRequest::plan(
        &database.migration_config,
        &initial,
        deployment(),
        ApplyPrecondition::InitialActivation,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        timeouts(),
    ))
    .await
    .expect_err("a plan needs the policy roles");
    let applied = apply_verified_package(request(
        &database,
        &initial,
        ApplyPrecondition::InitialActivation,
    ))
    .await
    .expect_err("an apply needs the policy roles");
    for refusal in [planned, applied] {
        assert!(
            matches!(
                &refusal,
                MigrationError::PolicyRoleRefused {
                    role,
                    fault: registry_breg::postgres::PolicyRoleFault::Missing,
                } if roles.contains(role)
            ),
            "{refusal}"
        );
        assert!(refusal
            .to_string()
            .contains("required policy role is missing; run bregctl provision with --package"));
    }
    assert_eq!(registry_state_table(&database).await, None);

    database.provision_policy_roles(initial.registry()).await;
    apply_verified_package(request(
        &database,
        &initial,
        ApplyPrecondition::InitialActivation,
    ))
    .await
    .expect("the same apply succeeds once the roles exist");
    database.cleanup().await;
}

/// A retry resumes the activation its first attempt recorded. The retry
/// must serve with the roles that activation records, or the ledger would
/// name roles the registry does not serve with; its operator reference is
/// the one the ledger keeps, as the audit of the attempt that applies it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_resumed_activation_keeps_its_roles_and_records_its_operator_reference() {
    const FIRST: &str = "CHG-INTERRUPTED.2026_12:attempt/1#a";
    const RESUMED: &str = "CHG-RESUMED.2026_12:attempt/2#b";
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    seed_backfill_rows(&database, &base, 5).await;
    let required = compile_variant(Variant::RankRequired);
    let target_fingerprint = required_target_fingerprint(&database, &required).await;
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        backfill_source(BackfillSourceRequest {
            id: "resumed-roles",
            current: &active,
            prior: &base,
            candidate: &required,
            final_fingerprint: &target_fingerprint,
            pre: AssertionMode::True,
            post: AssertionMode::True,
            rehearsed_rows: 5,
        }),
    );
    database.provision_policy_roles(package.registry()).await;
    let interrupted = apply_verified_package(
        request(
            &database,
            &package,
            ApplyPrecondition::Successor { current: &active },
        )
        .with_operator_reference(FIRST)
        .with_fault_for_test(ReviewedMigrationFaultPoint::AfterCommittedChunk(1)),
    )
    .await;
    assert_value_free(interrupted.err(), MigrationError::ApplyFailed);
    let interrupted_activation = activation_at(&database, 2).await;

    provision_policy_roles_for(&database, package.registry(), &database.migration_role).await;
    let other_roles = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &package,
        deployment(),
        ApplyPrecondition::Successor { current: &active },
        ApplyRoles::new(&database.migration_role, &database.migration_role),
        timeouts(),
        database.activation_audit(),
    ))
    .await
    .expect_err("a retry with other roles does not resume the activation");
    assert_eq!(
        other_roles,
        MigrationError::ResumeRolesDiffer {
            role_mode: "split".to_owned(),
            runtime_role: database.runtime_role.as_str().to_owned(),
        }
    );
    assert!(other_roles
        .to_string()
        .contains("rerun the apply with the database roles it started with"));

    let resumed = apply_verified_package(
        request(
            &database,
            &package,
            ApplyPrecondition::Successor { current: &active },
        )
        .with_operator_reference(RESUMED),
    )
    .await
    .expect("the retry with the recorded roles resumes the activation");
    assert_eq!(resumed.activation_id, interrupted_activation);
    let row = database
        .admin
        .query_one(
            "SELECT operator_reference_hash, role_mode, runtime_role
             FROM registry_internal.registry_migrations
             WHERE activation_id = $1::text::uuid AND outcome = 'applied'",
            &[&interrupted_activation],
        )
        .await
        .expect("the resumed activation's ledger row reads");
    let applied_audit = activation_audit_records(&database, &interrupted_activation);
    let applied_response = applied_audit
        .iter()
        .rev()
        .find(|(phase, record)| phase == "response" && record["outcome"] == "applied")
        .expect("the resumed attempt audits its applied response");
    let resumed_hash = AuditProfile::production_from_secret_bytes(vec![7; 32].into())
        .expect("the activation audit key is valid")
        .key_hasher()
        .audit_reference_hash(
            "breg-activation-operator-reference-v1",
            &interrupted_activation,
            RESUMED,
        )
        .expect("the reference hashes");
    assert_eq!(row.get::<_, Option<String>>(0), Some(resumed_hash.clone()));
    assert_eq!(applied_response.1["operatorReference"], resumed_hash);
    assert_eq!(row.get::<_, String>(1), "split");
    assert_eq!(row.get::<_, String>(2), database.runtime_role.as_str());
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exact_catalog_initial_retry_preserves_final_activation_refusal() {
    let PublishedInitialPackage {
        database,
        root: _root,
        initial,
    } = PublishedInitialPackage::publish().await;
    // The fault stands in for any final activation refusal after the
    // compiled catalog committed.
    database.provision_policy_roles(initial.registry()).await;
    let apply_refused_at_activation = || {
        apply_verified_package(
            request(&database, &initial, ApplyPrecondition::InitialActivation)
                .with_fault_for_test(ReviewedMigrationFaultPoint::BeforeActivation),
        )
    };
    assert_value_free(
        apply_refused_at_activation().await.err(),
        MigrationError::ApplyFailed,
    );
    let activation = activation_at(&database, 1).await;
    let target = ExpectedRegistryIdentity {
        activation_id: activation.clone(),
        ..target_identity(&initial)
    };
    assert_non_ready_target(&database, &target, &initial, "failed").await;
    let (migration, task) = database.connect_migration().await;
    assert_eq!(
        managed_schema_fingerprint(
            &migration,
            &database.runtime_role,
            &ExpectedManagedCatalog::compiled(initial.registry()),
        )
        .await
        .expect("initial DDL and runtime ACL have reached the exact target"),
        target.schema_fingerprint
    );
    task.abort();

    assert_value_free(
        apply_refused_at_activation().await.err(),
        MigrationError::ApplyFailed,
    );
    assert_non_ready_target(&database, &target, &initial, "failed").await;
    let resumed = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("the exact initial target resumes without replaying its compiler DDL");
    assert_eq!(resumed, target);
    assert_ready_target(&database, &resumed).await;
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exact_catalog_successor_retry_preserves_final_activation_refusal() {
    let (database, initial) = initial_package_database().await;
    let candidate = compile_variant(Variant::MembershipFields);
    let target_fingerprint = initial_fingerprint(&database, &candidate).await;
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates");
    let successor = publish_and_load(
        prepare_package(build_request(
            Variant::MembershipFields,
            Some(&active.package_digest),
            &target_fingerprint,
            PackageMigrationPlanInput::Successor {
                prior_registry: Box::new(compile_variant(Variant::Base)),
            },
        ))
        .expect("the additive successor prepares"),
        local_context(),
    );
    assert!(!successor.manifest().migration_plan.statements.is_empty());

    // The fault stands in for any final activation refusal after the
    // compiled catalog committed.
    database.provision_policy_roles(successor.registry()).await;
    let apply_refused_at_activation = || {
        apply_verified_package(
            request(
                &database,
                &successor,
                ApplyPrecondition::Successor { current: &active },
            )
            .with_fault_for_test(ReviewedMigrationFaultPoint::BeforeActivation),
        )
    };
    assert_value_free(
        apply_refused_at_activation().await.err(),
        MigrationError::ApplyFailed,
    );
    let activation = activation_at(&database, 2).await;
    let (migration, task) = database.connect_migration().await;
    assert_eq!(
        managed_schema_fingerprint(
            &migration,
            &database.runtime_role,
            &ExpectedManagedCatalog::compiled(&candidate),
        )
        .await
        .expect("compiler DDL and runtime ACL have reached the exact target"),
        target_fingerprint
    );
    task.abort();

    assert_value_free(
        apply_refused_at_activation().await.err(),
        MigrationError::ApplyFailed,
    );
    assert_non_ready_target(&database, &active, &successor, "failed").await;

    let resumed = apply(
        &database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the exact target resumes without replaying its compiler DDL");
    assert_eq!(resumed.activation_id, activation);
    assert_ready_target(&database, &resumed).await;
    database.cleanup().await;
}

fn invalid_operator_reference_cases(canary: &str) -> Vec<String> {
    use registry_platform_audit::operator_reason::MAXIMUM_OPERATOR_REFERENCE_CHARS;

    let over_max = format!(
        "A{canary}{}",
        "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS - canary.len())
    );
    assert_eq!(over_max.len(), MAXIMUM_OPERATOR_REFERENCE_CHARS + 1);
    vec![
        String::new(),
        over_max,
        "r".repeat(513),
        "line one\nline two".to_owned(),
        format!("change {canary}"),
        format!(" {canary}"),
        format!("-{canary}"),
        format!("{canary}-é"),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_refused_operator_reference_leaves_the_database_unactivated() {
    const CANARY: &str = "apply-op-canary-9f2a";
    let (database, initial) = initial_package_database().await;
    let invalid_cases = invalid_operator_reference_cases(CANARY);
    let mut attempts = invalid_cases
        .iter()
        .map(|value| (value.as_str(), database.activation_audit()))
        .collect::<Vec<_>>();
    attempts.push((
        "change-1",
        database
            .activation_audit_capture()
            .audit(AuditProfile::unkeyed_dev_only()),
    ));
    database.provision_policy_roles(initial.registry()).await;
    for (reference, audit) in attempts {
        let refused = apply_verified_package(
            ApplyVerifiedPackageRequest::new(
                &database.migration_config,
                &initial,
                deployment(),
                ApplyPrecondition::InitialActivation,
                ApplyRoles::new(&database.migration_role, &database.runtime_role),
                timeouts(),
                audit,
            )
            .with_operator_reference(reference),
        )
        .await
        .expect_err("the operator reference is refused");
        assert!(
            matches!(refused, MigrationError::OperatorReference),
            "{reference:?}: {refused:?}"
        );
        let rendered = format!("{refused:?} {refused}");
        assert!(!rendered.contains(CANARY), "{rendered}");
    }
    let ledger = database
        .admin
        .query_one(
            "SELECT to_regclass('registry_internal.registry_migrations') IS NULL",
            &[],
        )
        .await
        .expect("the catalog reads");
    assert!(
        ledger.get::<_, bool>(0),
        "no refused apply creates the ledger"
    );
    assert!(database.activation_audit_entries().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_reconciliation_refuses_invalid_operator_reference_before_database_work() {
    use registry_platform_audit::operator_reason::MAXIMUM_OPERATOR_REFERENCE_CHARS;

    const CANARY: &str = "reconcile-op-canary-4b1c";
    let (database, initial) = initial_package_database().await;
    let mut current = target_identity(&initial);
    current.package_digest = format!("sha256:{}", "0".repeat(64));
    let current_catalog = ExpectedManagedCatalog::compiled(initial.registry());
    let keyed_profile = AuditProfile::production_from_secret_bytes(vec![0x63; 32].into())
        .expect("test owns a keyed audit profile");
    let keyed_audit = database.audit(keyed_profile.clone());
    let unkeyed_profile = AuditProfile::unkeyed_dev_only();
    let unkeyed_audit = database.audit(unkeyed_profile.clone());
    let reconcile_timeouts = ReconcileTimeouts::new(Duration::from_secs(1), Duration::from_secs(5))
        .expect("test timeouts are bounded");

    let max_valid = format!(
        "A.b_c:d/e#f-{}",
        "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS - 12)
    );
    assert_eq!(max_valid.len(), MAXIMUM_OPERATOR_REFERENCE_CHARS);
    let invalid_cases = invalid_operator_reference_cases(CANARY);
    let keyed_audits = [
        ReconcileAudit::Assess(&keyed_profile),
        ReconcileAudit::Execute(&keyed_audit),
    ];
    let mut attempts = vec![
        (
            "change-1",
            ReconcileAudit::Assess(&unkeyed_profile),
            ReconcileError::InvalidInput,
        ),
        (
            "change-1",
            ReconcileAudit::Execute(&unkeyed_audit),
            ReconcileError::InvalidInput,
        ),
    ];
    for audit in keyed_audits {
        attempts.push((max_valid.as_str(), audit, ReconcileError::PackageBinding));
        for value in &invalid_cases {
            attempts.push((value.as_str(), audit, ReconcileError::InvalidInput));
        }
    }

    for (reference, audit, expected) in attempts {
        let error = reconcile_failed_migration(ReconcileRequest {
            events: registry_breg::proposal_events::ActivationEventCapture::new("reconcile-test"),
            config: &database.migration_config,
            target_package: &initial,
            current: &current,
            current_catalog: ReconcileActiveCatalog::Compiled(&current_catalog),
            migration_role: &database.migration_role,
            runtime_role: &database.runtime_role,
            timeouts: reconcile_timeouts,
            audit,
            operator_reference: reference,
        })
        .await
        .expect_err("reconcile stops at validation or successor binding");
        assert_eq!(error, expected, "{reference:?}");
        assert!(!format!("{error:?} {error}").contains(CANARY));
    }
    let ledger = database
        .admin
        .query_one(
            "SELECT to_regclass('registry_internal.registry_migrations') IS NULL",
            &[],
        )
        .await
        .expect("the catalog reads");
    assert!(
        ledger.get::<_, bool>(0),
        "no refused reconcile creates the ledger"
    );
    assert!(database.audit_entries().is_empty());
    database.cleanup().await;
}

/// Each activation records its request before the terminal work and its
/// applied response once the activation commits, both under its activation
/// id. The operator's reference appears only as its keyed hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_each_activation_audits_its_request_and_its_applied_response() {
    const REFERENCE: &str = "CHG-AUDIT.2026_12:ops/2#activation-canary";
    let (database, package) = initial_package_database().await;
    database.provision_policy_roles(package.registry()).await;
    let initial = apply_verified_package(
        request(&database, &package, ApplyPrecondition::InitialActivation)
            .with_operator_reference(REFERENCE),
    )
    .await
    .expect("the initial package activates with an operator reference");
    provision_policy_roles_for(&database, package.registry(), &database.migration_role).await;
    let single = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &package,
        deployment(),
        ApplyPrecondition::RoleChange { current: &initial },
        ApplyRoles::new(&database.migration_role, &database.migration_role),
        timeouts(),
        database.activation_audit(),
    ))
    .await
    .expect("serving with one role is its own activation");

    let reference_hash = AuditProfile::production_from_secret_bytes(vec![7; 32].into())
        .expect("the activation audit key is valid")
        .key_hasher()
        .audit_reference_hash(
            "breg-activation-operator-reference-v1",
            &initial.activation_id,
            REFERENCE,
        )
        .expect("the reference hashes");
    let initial_record = serde_json::json!({
        "operationId": "breg.activation",
        "activationId": initial.activation_id,
        "priorActivationId": null,
        "packageDigest": package.package_digest(),
        "predecessorPackageDigest": null,
        "registryRevision": package.registry().revision(),
        "planKind": "initial",
        "databaseId": DATABASE,
        "environment": ENVIRONMENT,
        "posture": "development",
        "instanceId": INSTANCE,
        "roleMode": "split",
        "acceptedBlocks": 0,
        "operatorReference": reference_hash,
    });
    assert_eq!(
        activation_audit_records(&database, &initial.activation_id),
        vec![
            (
                "request".to_owned(),
                with_outcome(&initial_record, "attempt", "started")
            ),
            (
                "response".to_owned(),
                with_blocked_nothing(with_outcome(&initial_record, "terminal", "applied"))
            ),
        ]
    );
    let single_record = serde_json::json!({
        "operationId": "breg.activation",
        "activationId": single.activation_id,
        "priorActivationId": initial.activation_id,
        "packageDigest": package.package_digest(),
        "predecessorPackageDigest": package.package_digest(),
        "registryRevision": package.registry().revision(),
        "planKind": "successor",
        "databaseId": DATABASE,
        "environment": ENVIRONMENT,
        "posture": "development",
        "instanceId": INSTANCE,
        "roleMode": "single",
        "acceptedBlocks": 0,
        "operatorReference": null,
    });
    assert_eq!(
        activation_audit_records(&database, &single.activation_id),
        vec![
            (
                "request".to_owned(),
                with_outcome(&single_record, "attempt", "started")
            ),
            (
                "response".to_owned(),
                with_blocked_nothing(with_outcome(&single_record, "terminal", "applied"))
            ),
        ]
    );
    let journal = serde_json::to_string(&database.activation_audit_entries())
        .expect("the journal serializes");
    assert!(!journal.contains(REFERENCE));
    database.cleanup().await;
}

/// An activation that fails after its request was recorded answers it with
/// the failed outcome once the durable state shows the target failed, and
/// one interrupted mid-plan leaves it unfinished.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_failed_activation_audits_its_failed_response() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates");
    seed_backfill_rows(&database, &base, 5).await;
    let required = compile_variant(Variant::RankRequired);
    let target_fingerprint = required_target_fingerprint(&database, &required).await;
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        backfill_source(BackfillSourceRequest {
            id: "audited-failure",
            current: &active,
            prior: &base,
            candidate: &required,
            final_fingerprint: &target_fingerprint,
            pre: AssertionMode::False,
            post: AssertionMode::True,
            rehearsed_rows: 5,
        }),
    );
    let refused = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_value_free(refused.err(), MigrationError::ApplyFailed);
    assert_non_ready_target(&database, &active, &package, "failed").await;

    let failed = activation_at(&database, 2).await;
    let records = activation_audit_records(&database, &failed);
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(records[0].0, "request");
    assert_eq!(records[0].1["outcome"], "started");
    assert_eq!(records[0].1["priorActivationId"], active.activation_id);
    assert_eq!(records[0].1["packageDigest"], package.package_digest());
    assert_eq!(
        records[0].1["predecessorPackageDigest"],
        active.package_digest
    );
    assert_eq!(records[1].0, "response");
    assert_eq!(
        records[1].1,
        with_outcome(&records[0].1, "terminal", "failed")
    );
    database.cleanup().await;
}

/// The request entry is written before any activation state: an audit that
/// refuses it leaves the database exactly as the apply found it and names
/// the refusal, not a failed activation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_refused_activation_request_entry_changes_nothing() {
    let (database, package) = initial_package_database().await;
    database.activation_audit_capture().fail_after(0);
    let refused = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect_err("the refused request entry stops the initial activation");
    assert_eq!(refused, MigrationError::ActivationAuditUnavailable);
    let ledger = database
        .admin
        .query_one(
            "SELECT to_regclass('registry_internal.registry_state') IS NULL",
            &[],
        )
        .await
        .expect("the catalog reads");
    assert!(ledger.get::<_, bool>(0), "no registry state was created");
    assert!(database.activation_audit_entries().is_empty());

    database.activation_audit_capture().restore();
    let active = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("a later writer activates the same package");
    let before = durable_snapshot(&database).await;
    database.activation_audit_capture().fail_after(0);
    provision_policy_roles_for(&database, package.registry(), &database.migration_role).await;
    let refused = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &package,
        deployment(),
        ApplyPrecondition::RoleChange { current: &active },
        ApplyRoles::new(&database.migration_role, &database.migration_role),
        timeouts(),
        database.activation_audit(),
    ))
    .await
    .expect_err("the refused request entry stops the role change");
    assert_eq!(refused, MigrationError::ActivationAuditUnavailable);
    assert_eq!(durable_snapshot(&database).await, before);
    assert_ready_target(&database, &active).await;
    database.cleanup().await;
}

/// The activation audit entries recorded under one activation id, oldest
/// first, as their envelope phase and record.
fn activation_audit_records(
    database: &TestDatabase,
    activation_id: &str,
) -> Vec<(String, serde_json::Value)> {
    database
        .activation_audit_entries()
        .into_iter()
        .filter(|entry| {
            entry["schema"] == "breg-activation-audit/v1" && entry["correlation"] == activation_id
        })
        .map(|mut entry| {
            let phase = entry["phase"]
                .as_str()
                .expect("an entry has a phase")
                .to_owned();
            (phase, entry["record"].take())
        })
        .collect()
}

fn with_outcome(record: &serde_json::Value, phase: &str, outcome: &str) -> serde_json::Value {
    let mut record = record.clone();
    record["phase"] = phase.into();
    record["outcome"] = outcome.into();
    record
}

/// The applied response of an activation that ended no open work.
fn with_blocked_nothing(mut record: serde_json::Value) -> serde_json::Value {
    record["blockedOpenWork"] = serde_json::json!({"importRuns": 0, "proposals": {}});
    record
}

/// A role change whose activation fails keeps serving with the role the
/// ledger still names: the runtime grants it reconciles and the retirement
/// of the old runtime role commit with the activation or not at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_failed_role_change_activation_keeps_the_serving_runtime_grants() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let runtime = database.runtime_role.as_str();
    let granted = retired_role_privileges(&database, runtime).await;
    assert!(granted > 0, "the split runtime role holds its grants");
    assert_split_hook_acl(&database, runtime).await;
    let table = first_model_table(&database).await;
    // The closed catalog check the activation runs refuses a trigger no
    // compiled migration creates, after the grants are reconciled.
    database
        .admin
        .batch_execute(&format!(
            "CREATE FUNCTION public.refuse_activation() RETURNS trigger LANGUAGE plpgsql \
             AS 'BEGIN RETURN NEW; END'; \
             CREATE TRIGGER refuse_activation BEFORE INSERT ON {table} \
             FOR EACH ROW EXECUTE FUNCTION public.refuse_activation()"
        ))
        .await
        .expect("the administrator adds a foreign trigger");

    provision_policy_roles_for(&database, package.registry(), &database.migration_role).await;
    let refused = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &package,
        deployment(),
        ApplyPrecondition::RoleChange { current: &initial },
        ApplyRoles::new(&database.migration_role, &database.migration_role),
        timeouts(),
        database.activation_audit(),
    ))
    .await
    .expect_err("the activation refuses the foreign trigger");
    assert_eq!(refused, MigrationError::ApplyFailed);

    assert_eq!(
        retired_role_privileges(&database, runtime).await,
        granted,
        "the runtime role the ledger still names keeps every grant"
    );
    assert_split_hook_acl(&database, runtime).await;
    let applied = ledger_roles(&database)
        .await
        .into_iter()
        .filter(|row| row.0 == initial.activation_id)
        .collect::<Vec<_>>();
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0].5, runtime);

    // Once what refused it is gone, the same command finishes the change.
    let state = "SELECT maintenance_status, active_activation_id::text
                   FROM registry_internal.registry_state WHERE singleton";
    let stopped = database.admin.query_one(state, &[]).await.unwrap();
    assert_eq!(stopped.get::<_, String>(0), "failed");
    assert_eq!(stopped.get::<_, String>(1), initial.activation_id);
    database
        .admin
        .batch_execute(&format!(
            "DROP TRIGGER refuse_activation ON {table}; DROP FUNCTION public.refuse_activation()"
        ))
        .await
        .expect("the administrator removes the foreign trigger");
    let changed = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &package,
        deployment(),
        ApplyPrecondition::RoleChange { current: &initial },
        ApplyRoles::new(&database.migration_role, &database.migration_role),
        timeouts(),
        database.activation_audit(),
    ))
    .await
    .expect("running apply again finishes the role change");
    assert_eq!(changed.package_digest, initial.package_digest);
    assert_ne!(changed.activation_id, initial.activation_id);
    let finished = database.admin.query_one(state, &[]).await.unwrap();
    assert_eq!(finished.get::<_, String>(0), "ready");
    assert_eq!(finished.get::<_, String>(1), changed.activation_id);
    assert_eq!(
        retired_role_privileges(&database, runtime).await,
        0,
        "the runtime role it stops serving with holds no grant"
    );
    database.cleanup().await;
}

async fn assert_split_hook_acl(database: &TestDatabase, runtime_role: &str) {
    let row = database
        .admin
        .query_one(
            "SELECT
                 ARRAY(
                     SELECT privilege_type::text
                     FROM information_schema.role_table_grants
                     WHERE table_schema = 'registry_internal'
                       AND table_name = 'registry_outbox'
                       AND grantee = $1
                     ORDER BY privilege_type
                 ),
                 ARRAY(
                     SELECT column_name::text
                     FROM information_schema.role_column_grants
                     WHERE table_schema = 'registry_internal'
                       AND table_name = 'registry_outbox'
                       AND grantee = $1
                       AND privilege_type = 'UPDATE'
                     ORDER BY column_name
                 ),
                 ARRAY(
                     SELECT privilege_type::text
                     FROM information_schema.role_table_grants
                     WHERE table_schema = 'registry_internal'
                       AND table_name = 'registry_webhook_deliveries'
                       AND grantee = $1
                     ORDER BY privilege_type
                 ),
                 ARRAY(
                     SELECT privilege_type::text
                     FROM information_schema.role_table_grants
                     WHERE table_schema = 'registry_internal'
                       AND table_name = 'registry_webhook_delivery_state'
                       AND grantee = $1
                     ORDER BY privilege_type
                 ),
                 pg_catalog.to_regprocedure(
                     'registry_internal.prune_terminal_hook_deliveries(integer, integer)'
                 ) IS NOT NULL,
                 COALESCE(
                     pg_catalog.has_function_privilege(
                         $1,
                         pg_catalog.to_regprocedure(
                             'registry_internal.prune_terminal_hook_deliveries(integer, integer)'
                         )::oid,
                         'EXECUTE'
                     ),
                     false
                 ),
                 COALESCE(
                     pg_catalog.has_function_privilege(
                         'public',
                         pg_catalog.to_regprocedure(
                             'registry_internal.prune_terminal_hook_deliveries(integer, integer)'
                         )::oid,
                         'EXECUTE'
                     ),
                     false
                 )",
            &[&runtime_role],
        )
        .await
        .expect("administrator can inspect split hook ACL");
    assert_eq!(row.get::<_, Vec<String>>(0), ["INSERT", "SELECT"]);
    assert_eq!(row.get::<_, Vec<String>>(1), ["payload"]);
    assert_eq!(row.get::<_, Vec<String>>(2), ["INSERT", "SELECT"]);
    assert_eq!(row.get::<_, Vec<String>>(3), ["INSERT", "SELECT", "UPDATE"]);
    assert!(
        row.get::<_, bool>(4),
        "hook retention function must exist in split state"
    );
    assert!(
        row.get::<_, bool>(5),
        "split runtime role must hold EXECUTE on hook retention function"
    );
    assert!(
        !row.get::<_, bool>(6),
        "PUBLIC must not hold EXECUTE on hook retention function"
    );
}

/// A role change refused before it enters maintenance leaves the runtime
/// role it would have served with no grant, so the registry keeps the exact
/// catalog its serving roles verify.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_role_change_refused_before_maintenance_grants_the_new_runtime_role_nothing(
) {
    let (database, package) = initial_package_database().await;
    provision_policy_roles_for(&database, package.registry(), &database.migration_role).await;
    let single = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &package,
        deployment(),
        ApplyPrecondition::InitialActivation,
        ApplyRoles::new(&database.migration_role, &database.migration_role),
        timeouts(),
        database.activation_audit(),
    ))
    .await
    .expect("the initial package activates with one role");
    let runtime = database.runtime_role.as_str();
    assert_eq!(retired_role_privileges(&database, runtime).await, 0);
    // The successor begin refuses an unready history coverage before its
    // first write.
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_commit_head
                SET coverage_ready = false
              WHERE singleton",
            &[],
        )
        .await
        .expect("administrator marks history coverage unready");

    let refused = apply(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &single },
    )
    .await
    .expect_err("the role change refuses the unready coverage");
    assert_eq!(refused, MigrationError::HistoryCoverage);

    assert_eq!(
        retired_role_privileges(&database, runtime).await,
        0,
        "the runtime role the refused activation would have served with holds nothing"
    );
    let applied = ledger_roles(&database)
        .await
        .into_iter()
        .filter(|row| row.0 == single.activation_id)
        .collect::<Vec<_>>();
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0].4, "single");
    database.cleanup().await;
}

/// A role change still activates when the runtime role the ledger names no
/// longer exists under that name, as after an administrator renames it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_role_change_activates_when_the_recorded_runtime_role_is_gone() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let recorded = database.runtime_role.as_str();
    let renamed = registry_breg::postgres::SqlIdentifier::parse(&format!("{recorded}_renamed"))
        .expect("the renamed runtime role is an identifier");
    database
        .admin
        .batch_execute(&format!(
            "ALTER ROLE \"{recorded}\" RENAME TO \"{}\"",
            renamed.as_str()
        ))
        .await
        .expect("administrator renames the runtime role");

    provision_policy_roles_for(&database, package.registry(), &renamed).await;
    let changed = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &package,
        deployment(),
        ApplyPrecondition::RoleChange { current: &initial },
        ApplyRoles::new(&database.migration_role, &renamed),
        timeouts(),
        database.activation_audit(),
    ))
    .await;

    database
        .admin
        .batch_execute(&format!(
            "ALTER ROLE \"{}\" RENAME TO \"{recorded}\"",
            renamed.as_str()
        ))
        .await
        .expect("administrator restores the runtime role name");
    let changed = changed.expect("the role change activates under the renamed role");
    assert_ne!(changed.activation_id, initial.activation_id);
    let rows = ledger_roles(&database).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].5, renamed.as_str());
    assert_policy_role_grants_moved(&database, package.registry(), &renamed).await;
    // Both sets of policy roles belong to the login under its recorded name.
    drop_policy_roles(&database, package.registry(), &renamed).await;
    database.cleanup().await;
}

/// A dropped runtime role leaves its policy roles behind with every privilege
/// and no member. A role change finds them by those privileges. The next
/// runtime role here is so long that its policy roles do not carry its name,
/// and it keeps the privileges the activation gave them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_role_change_retires_the_policy_roles_of_a_dropped_runtime_role() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let recorded = quote(database.runtime_role.as_str());
    let next = registry_breg::postgres::SqlIdentifier::parse(&format!(
        "{:_<60}",
        database.runtime_role.as_str()
    ))
    .expect("the next runtime role is an identifier");
    database
        .admin
        .batch_execute(&format!(
            "DROP OWNED BY {recorded}; DROP ROLE {recorded}; \
             CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS",
            quote(next.as_str())
        ))
        .await
        .expect("administrator replaces the runtime role");
    provision_policy_roles_for(&database, package.registry(), &next).await;
    assert!(
        registry_breg::postgres::required_policy_roles(package.registry(), &next)
            .values()
            .all(|role| role.as_str().starts_with("breg_p_"))
    );

    let changed = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &package,
        deployment(),
        ApplyPrecondition::RoleChange { current: &initial },
        ApplyRoles::new(&database.migration_role, &next),
        timeouts(),
        database.activation_audit(),
    ))
    .await
    .expect("the role change activates without the recorded runtime role");
    assert_ne!(changed.activation_id, initial.activation_id);
    assert_policy_role_grants_moved(&database, package.registry(), &next).await;

    drop_policy_roles(&database, package.registry(), &database.runtime_role).await;
    drop_policy_roles(&database, package.registry(), &next).await;
    database
        .admin
        .batch_execute(&format!(
            "DROP OWNED BY {next}; DROP ROLE {next}; CREATE ROLE {recorded} NOLOGIN",
            next = quote(next.as_str())
        ))
        .await
        .expect("administrator restores the roles the fixture removes");
    database.cleanup().await;
}

/// After a role change from the fixture's runtime role to `serving`, only the
/// policy roles of `serving` hold privileges on the registry.
async fn assert_policy_role_grants_moved(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    serving: &registry_breg::postgres::SqlIdentifier,
) {
    for (runtime, holds) in [(&database.runtime_role, false), (serving, true)] {
        let roles = registry_breg::postgres::required_policy_roles(registry, runtime);
        assert!(!roles.is_empty());
        for role in roles.values() {
            assert_eq!(
                retired_role_privileges(database, role.as_str()).await > 0,
                holds,
                "{}",
                role.as_str()
            );
        }
    }
}

async fn drop_policy_roles(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    runtime: &registry_breg::postgres::SqlIdentifier,
) {
    for role in registry_breg::postgres::required_policy_roles(registry, runtime).values() {
        let role = quote(role.as_str());
        database
            .admin
            .batch_execute(&format!("DROP OWNED BY {role}; DROP ROLE {role}"))
            .await
            .expect("test cleanup removes a policy role");
    }
}

/// A successor serves with the roles the active activation records. Only a
/// role change retires a recorded runtime role, so a successor configured
/// with other roles is refused before maintenance, and the registry stays
/// active for the same successor applied with the recorded roles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_successor_with_other_roles_is_refused_before_maintenance() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");
    let base = compile_variant(Variant::Base);
    let base_fingerprint = initial_fingerprint(&database, &base).await;
    let added = compile_variant(Variant::PatternAdded);
    let added_fingerprint = initial_fingerprint(&database, &added).await;
    let active = apply(
        &database,
        &prepare_and_load_initial(&base, &base_fingerprint),
        ApplyPrecondition::InitialActivation,
    )
    .await
    .expect("the initial package activates in split mode");
    let successor = publish_and_load(
        prepare_package(build_request(
            Variant::PatternAdded,
            Some(&active.package_digest),
            &added_fingerprint,
            PackageMigrationPlanInput::Successor {
                prior_registry: Box::new(base.clone()),
            },
        ))
        .expect("successor package prepares"),
        local_context(),
    );

    provision_policy_roles_for(&database, successor.registry(), &database.migration_role).await;
    let refused = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &successor,
        deployment(),
        ApplyPrecondition::Successor { current: &active },
        ApplyRoles::new(&database.migration_role, &database.migration_role),
        timeouts(),
        database.activation_audit(),
    ))
    .await
    .expect_err("a successor with other roles is refused");
    assert_eq!(
        refused,
        MigrationError::SuccessorRolesDiffer {
            role_mode: "split".to_owned(),
            runtime_role: database.runtime_role.as_str().to_owned(),
        }
    );
    assert!(refused
        .to_string()
        .contains("apply the active package with the new roles first"));
    let activations: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_migrations",
            &[],
        )
        .await
        .expect("administrator reads the ledger")
        .get(0);
    assert_eq!(activations, 1, "the refusal records no activation");

    apply(
        &database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the successor with the recorded roles activates");
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_role_change_reapply_of_the_active_package_is_its_own_activation() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");

    let unchanged = apply(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &initial },
    )
    .await
    .expect("the same roles leave nothing to activate");
    assert_eq!(unchanged, initial);
    assert_eq!(ledger_roles(&database).await.len(), 1);

    provision_policy_roles_for(&database, package.registry(), &database.migration_role).await;
    let single = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &package,
        deployment(),
        ApplyPrecondition::RoleChange { current: &initial },
        ApplyRoles::new(&database.migration_role, &database.migration_role),
        timeouts(),
        database.activation_audit(),
    ))
    .await
    .expect("serving with one role is its own activation");
    assert_eq!(single.package_digest, initial.package_digest);
    assert_ne!(single.activation_id, initial.activation_id);
    assert_eq!(
        retired_role_privileges(&database, database.runtime_role.as_str()).await,
        0,
        "the runtime role the activation retired keeps no privilege"
    );

    let split = apply(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &single },
    )
    .await
    .expect("serving with a separate runtime role again is its own activation");
    assert_ne!(split.activation_id, single.activation_id);

    let digest = package.package_digest().to_owned();
    assert_eq!(
        ledger_roles(&database).await,
        vec![
            (
                initial.activation_id.clone(),
                "initial".to_owned(),
                "compiled-additive".to_owned(),
                None,
                "split".to_owned(),
                database.runtime_role.as_str().to_owned(),
            ),
            (
                single.activation_id.clone(),
                "successor".to_owned(),
                "metadata-only".to_owned(),
                Some(digest.clone()),
                "single".to_owned(),
                database.migration_role.as_str().to_owned(),
            ),
            (
                split.activation_id.clone(),
                "successor".to_owned(),
                "metadata-only".to_owned(),
                Some(digest),
                "split".to_owned(),
                database.runtime_role.as_str().to_owned(),
            ),
        ]
    );
    let state = read_recorded_registry_state(
        &database.migration_config,
        &package.manifest().package_id,
        &database.migration_role,
        timeouts(),
    )
    .await
    .expect("the recorded state reads")
    .expect("the database is activated");
    assert_eq!(state.identity, split);
}

/// The same request as [`request`], accepted only while the database is
/// already at the target.
async fn apply_only_unchanged(
    database: &TestDatabase,
    package: &VerifiedPackage,
    current: &ExpectedRegistryIdentity,
    runtime_role: &registry_breg::postgres::SqlIdentifier,
) -> registry_breg::migration::Result<ApplyOutcome> {
    provision_policy_roles_for(database, package.registry(), runtime_role).await;
    apply_verified_package_with_report(
        ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            package,
            deployment(),
            ApplyPrecondition::RoleChange { current },
            ApplyRoles::new(&database.migration_role, runtime_role),
            timeouts(),
            database.activation_audit(),
        )
        .only_unchanged(),
    )
    .await
}

/// A repair of lost grants that stopped part way is finished by the same
/// apply, also when an administrator gave the grants back meanwhile: the
/// open activation is resumed under its own id and maintenance ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_repeated_apply_finishes_the_open_activation_of_the_active_package() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let runtime = database.runtime_role.as_str();
    let table = first_model_table(&database).await;
    let policy = outdate_a_row_policy(&database, &package).await;
    database
        .admin
        .batch_execute(&format!(
            "REVOKE SELECT ON {table} FROM {runtime};
             CREATE FUNCTION public.refuse_ddl_in_maintenance() RETURNS event_trigger
                 LANGUAGE plpgsql AS $$
             BEGIN
                 IF (SELECT maintenance_status <> 'ready' FROM registry_internal.registry_state)
                 THEN
                     RAISE EXCEPTION 'refused' USING ERRCODE = 'P0001';
                 END IF;
             END
             $$;
             CREATE EVENT TRIGGER refuse_ddl_in_maintenance ON ddl_command_end
                 WHEN TAG IN ('CREATE POLICY')
                 EXECUTE FUNCTION public.refuse_ddl_in_maintenance()"
        ))
        .await
        .expect("the administrator takes a grant away, and the activation cannot finish");
    let role_change = ApplyPrecondition::RoleChange { current: &initial };
    apply(&database, &package, role_change)
        .await
        .expect_err("the activation stops after it began");
    database
        .admin
        .batch_execute(&format!(
            "DROP EVENT TRIGGER refuse_ddl_in_maintenance;
             GRANT SELECT ON {table} TO {runtime}"
        ))
        .await
        .expect("the administrator lets it finish and gives the grant back");
    let status = || async {
        read_activation_status(
            &database.migration_config,
            &database.migration_role,
            timeouts(),
        )
        .await
        .expect("status answers")
        .expect("the database records an activation")
    };
    let stopped = status().await;
    assert_eq!(stopped.maintenance_status, "failed");
    assert_eq!(stopped.identity, initial);
    let open = stopped
        .ledger
        .iter()
        .find(|entry| entry.outcome == "failed")
        .expect("the stopped activation stays open")
        .activation_id
        .clone();

    let planned = plan(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &initial },
        false,
    )
    .await
    .expect("the open activation plans");
    assert_eq!(planned.activation, PlannedActivation::RoleChange);
    assert_eq!(planned.resumes_activation_id, Some(open.clone()));
    let before = plan_durable_state(&database).await;
    assert_eq!(
        apply_only_unchanged(&database, &package, &initial, &database.runtime_role)
            .await
            .expect_err("an open activation is not an unchanged database"),
        MigrationError::NotAtTarget
    );
    // Nor is it the state of a plan that resumes nothing.
    let mut resumes_nothing = planned.clone();
    resumes_nothing.resumes_activation_id = None;
    assert_eq!(
        apply_verified_package_with_report(
            request(
                &database,
                &package,
                ApplyPrecondition::RoleChange { current: &initial }
            )
            .with_expected_plan(&resumes_nothing),
        )
        .await
        .expect_err("the plan did not name the open activation"),
        MigrationError::PlanOutdated
    );
    assert_eq!(plan_durable_state(&database).await, before);

    let finished = apply(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &initial },
    )
    .await
    .expect("running apply again finishes the open activation");
    assert_eq!(finished.activation_id, open);
    let entries = database.activation_audit_entries();
    assert_eq!(
        entries.last().expect("the activation is audited")["record"]["repairedRowPolicies"],
        serde_json::json!([policy]),
        "a finished activation names the policies too"
    );
    let ready = status().await;
    assert_eq!(ready.maintenance_status, "ready");
    assert_eq!(ready.maintenance_target_package_digest, None);
    assert_eq!(ready.identity, finished);
    assert_eq!(ready.ledger.len(), 2);
    database.cleanup().await;
}

/// Threat: an apply of the active package answers that nothing changed over a
/// database this release would not serve from, and an update goes on over it.
/// Enforcement: under the apply lock, the answer needs a ready database, a
/// claim that names it, a runtime role with the attributes startup accepts,
/// the closed catalog and this release's row policies. Every other state is
/// refused by name, plan reports the same finding, and neither writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_repeated_apply_is_unchanged_only_over_a_database_this_release_serves() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let runtime = database.runtime_role.as_str();
    let table = first_model_table(&database).await;
    let name: String = database
        .admin
        .query_one("SELECT current_database()", &[])
        .await
        .expect("the database name reads")
        .get(0);
    let other = format!("sha256:{}", "0".repeat(64));
    let ready = "UPDATE registry_internal.registry_state SET maintenance_status = 'ready', \
                 maintenance_target_package_digest = NULL WHERE singleton";
    let live = live_database_oid(&database).await;
    let claim = format!(
        "UPDATE registry_internal.registry_state SET database_oid = {live} WHERE singleton"
    );
    let cases = [
        (
            format!(
                "UPDATE registry_internal.registry_state SET maintenance_status = 'failed', \
                 maintenance_target_package_digest = '{other}' WHERE singleton"
            ),
            ready.to_owned(),
            format!("`bregctl migration reconcile` with the package {other}"),
        ),
        (
            format!(
                "UPDATE registry_internal.registry_state SET maintenance_status = 'failed', \
                 maintenance_target_package_digest = '{}' WHERE singleton",
                package.package_digest()
            ),
            ready.to_owned(),
            "`bregctl status`".to_owned(),
        ),
        (
            "UPDATE registry_internal.registry_state SET database_oid = 1 WHERE singleton"
                .to_owned(),
            claim,
            ADOPT_A_COPY.to_owned(),
        ),
        (
            "ALTER TABLE registry_internal.registry_state ALTER COLUMN system_identifier TYPE text"
                .to_owned(),
            "ALTER TABLE registry_internal.registry_state ALTER COLUMN system_identifier \
             TYPE bigint USING system_identifier::bigint"
                .to_owned(),
            "the instance claim could not be read. Run `bregctl doctor`".to_owned(),
        ),
        (
            format!("ALTER ROLE {runtime} BYPASSRLS"),
            format!("ALTER ROLE {runtime} NOBYPASSRLS"),
            format!("`ALTER ROLE {runtime} NOBYPASSRLS`"),
        ),
        (
            format!("ALTER ROLE {runtime} CREATEDB"),
            format!("ALTER ROLE {runtime} NOCREATEDB"),
            format!("`ALTER ROLE {runtime} NOCREATEDB`"),
        ),
        (
            format!("ALTER ROLE {runtime} CREATEROLE"),
            format!("ALTER ROLE {runtime} NOCREATEROLE"),
            format!("`ALTER ROLE {runtime} NOCREATEROLE`"),
        ),
        (
            format!("GRANT CREATE ON DATABASE {name} TO {runtime}"),
            format!("REVOKE CREATE ON DATABASE {name} FROM {runtime}"),
            format!("CREATE on the database {name}"),
        ),
        (
            format!("ALTER TABLE {table} ADD COLUMN foreign_column integer"),
            format!("ALTER TABLE {table} DROP COLUMN foreign_column"),
            "find out who changed the database".to_owned(),
        ),
    ];
    for (change, restore, expected) in cases {
        database
            .admin
            .batch_execute(&change)
            .await
            .unwrap_or_else(|error| panic!("the administrator runs {change}: {error}"));
        let before = plan_durable_state(&database).await;
        let planned = plan(
            &database,
            &package,
            ApplyPrecondition::RoleChange { current: &initial },
            false,
        )
        .await
        .unwrap_or_else(|error| panic!("the active package plans after {change}: {error}"));
        assert_eq!(planned.activation, PlannedActivation::AlreadyActive);
        let finding = planned
            .active_catalog_finding
            .unwrap_or_else(|| panic!("the plan names the finding of {change}"));
        assert!(finding.contains(&expected), "{finding}");
        assert_eq!(
            apply(
                &database,
                &package,
                ApplyPrecondition::RoleChange { current: &initial },
            )
            .await
            .expect_err("a database this release does not serve is refused"),
            MigrationError::ActivePackageNotServable(finding)
        );
        assert_eq!(plan_durable_state(&database).await, before, "{change}");
        database
            .admin
            .batch_execute(&restore)
            .await
            .unwrap_or_else(|error| panic!("the administrator runs {restore}: {error}"));
    }

    let before = plan_durable_state(&database).await;
    let applied_at = read_activation_status(
        &database.migration_config,
        &database.migration_role,
        timeouts(),
    )
    .await
    .expect("status answers")
    .expect("the database records an activation")
    .active_entry()
    .expect("the active activation is in the ledger")
    .applied_at
    .clone()
    .expect("the active activation was applied");
    let ApplyOutcome::Unchanged(unchanged) =
        apply_only_unchanged(&database, &package, &initial, &database.runtime_role)
            .await
            .expect("the restored database is at the target")
    else {
        panic!("nothing is left to activate");
    };
    assert_eq!(unchanged.identity, initial);
    assert_eq!(unchanged.activated_at, applied_at);
    let after = plan_durable_state(&database).await;
    assert_eq!(
        (&after.0, &after.1, &after.2),
        (&before.0, &before.1, &before.2)
    );

    // A runtime role that is gone is no member of the policy roles, which are
    // checked before anything else.
    database
        .admin
        .batch_execute(&format!("ALTER ROLE {runtime} RENAME TO {runtime}_gone"))
        .await
        .expect("the administrator renames the runtime role");
    let refusals = [
        plan_verified_package(ApplyVerifiedPackageRequest::plan(
            &database.migration_config,
            &package,
            deployment(),
            ApplyPrecondition::RoleChange { current: &initial },
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            timeouts(),
        ))
        .await
        .expect_err("a plan without the runtime role is refused"),
        apply_verified_package(request(
            &database,
            &package,
            ApplyPrecondition::RoleChange { current: &initial },
        ))
        .await
        .expect_err("an apply without the runtime role is refused"),
    ];
    for refusal in refusals {
        assert!(
            matches!(
                refusal,
                MigrationError::PolicyRoleRefused {
                    fault: registry_breg::postgres::PolicyRoleFault::Membership,
                    ..
                }
            ),
            "{refusal:?}"
        );
    }
    database
        .admin
        .batch_execute(&format!("ALTER ROLE {runtime}_gone RENAME TO {runtime}"))
        .await
        .expect("the administrator names the runtime role again");
    assert_eq!(plan_durable_state(&database).await, after);

    // The answer has an audit request and response of its own, which name the
    // active activation and claim no other.
    let entries = database.activation_audit_entries();
    let repeated = &entries[before.3..];
    assert_eq!(repeated.len(), 2, "{repeated:?}");
    assert_eq!(repeated[0]["correlation"], repeated[1]["correlation"]);
    assert_ne!(repeated[0]["correlation"], initial.activation_id.as_str());
    let record = serde_json::json!({
        "operationId": "breg.activation",
        "activeActivationId": initial.activation_id,
        "packageDigest": package.package_digest(),
        "registryRevision": package.registry().revision(),
        "databaseId": DATABASE,
        "environment": ENVIRONMENT,
        "posture": "development",
        "instanceId": INSTANCE,
        "roleMode": "split",
        "operatorReference": null,
    });
    assert_eq!(
        repeated[0]["record"],
        with_outcome(&record, "attempt", "started")
    );
    assert_eq!(
        repeated[1]["record"],
        with_outcome(&record, "terminal", "unchanged")
    );

    // A lost grant and other roles are activations, which a request for an
    // unchanged database does not start.
    let refused = apply_only_unchanged(&database, &package, &initial, &database.migration_role)
        .await
        .expect_err("other roles are an activation");
    assert_eq!(refused, MigrationError::NotAtTarget);
    database
        .admin
        .batch_execute(&format!("REVOKE SELECT ON {table} FROM {runtime}"))
        .await
        .expect("the administrator takes a grant away");
    let before = plan_durable_state(&database).await;
    let refused = apply_only_unchanged(&database, &package, &initial, &database.runtime_role)
        .await
        .expect_err("a lost grant is an activation");
    assert_eq!(refused, MigrationError::NotAtTarget);
    assert_eq!(plan_durable_state(&database).await, before);
    database.cleanup().await;
}

/// An apply that expects the state of one plan refuses every other state it
/// finds under its lock and writes nothing, whichever way the state changed.
/// Over the state of the plan it activates, and at the target it answers
/// that nothing changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_an_apply_over_another_state_than_its_plan_is_refused() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let runtime = database.runtime_role.as_str();
    let table = first_model_table(&database).await;
    let role_change = || ApplyPrecondition::RoleChange { current: &initial };
    let planned = || async {
        plan(&database, &package, role_change(), false)
            .await
            .expect("the active package plans")
    };
    let apply_expecting = |plan| {
        apply_verified_package_with_report(
            request(&database, &package, role_change()).with_expected_plan(plan),
        )
    };
    let revoke = format!("REVOKE SELECT ON {table} FROM {runtime}");
    let grant = format!("GRANT SELECT ON {table} TO {runtime}");

    let nothing_pending = planned().await;
    assert_eq!(nothing_pending.activation, PlannedActivation::AlreadyActive);
    let policy = outdate_a_row_policy(&database, &package).await;
    let only_policies = planned().await;
    assert!(only_policies.only_row_policies);
    let refused = |plan, change: &'static str| {
        let (database, applied) = (&database, apply_expecting(plan));
        async move {
            let before = plan_durable_state(database).await;
            let audited = database.activation_audit_entries().len();
            assert_eq!(
                applied.await.expect_err(change),
                MigrationError::PlanOutdated,
                "{change}"
            );
            assert_eq!(plan_durable_state(database).await, before, "{change}");
            assert_eq!(database.activation_audit_entries().len(), audited);
        }
    };
    refused(
        &nothing_pending,
        "a row policy is outdated since a plan with nothing pending",
    )
    .await;
    database
        .admin
        .batch_execute(&revoke)
        .await
        .expect("the administrator takes a grant away");
    refused(
        &only_policies,
        "a grant is lost since a plan with only row policies",
    )
    .await;
    database
        .admin
        .batch_execute(&grant)
        .await
        .expect("the administrator gives the grant back");

    let ApplyOutcome::Activated(applied) = apply_expecting(&only_policies)
        .await
        .expect("the state of the plan is activated")
    else {
        panic!("installing row policies is an activation");
    };
    assert_eq!(applied.repaired_row_policies, [policy]);
    let repaired = ApplyPrecondition::RoleChange {
        current: &applied.identity,
    };
    let repeated = apply_verified_package_with_report(
        request(&database, &package, repaired).with_expected_plan(&only_policies),
    )
    .await
    .expect("a database at the target is answered");
    assert!(matches!(repeated, ApplyOutcome::Unchanged(_)));
    database.cleanup().await;
}

/// The plan of a successor names what differs from the active package's
/// database, because the activation would start over it: a lost runtime grant
/// comes back without a word, and a foreign claim stays. An apply that expects a
/// plan refuses a difference that came after it. An apply with no expected plan
/// is a person's, and activates over a lost grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_successor_over_a_changed_database_is_named_before_it_begins() {
    let SuccessorOfOwnRelease {
        database,
        predecessor,
        active,
        successor,
        ..
    } = successor_of_own_release(&counted_project(), &counted_project_with_a_note()).await;
    database.provision_policy_roles(successor.registry()).await;
    let precondition = || ApplyPrecondition::Successor { current: &active };
    let planned = || async {
        plan_verified_package(
            ApplyVerifiedPackageRequest::plan(
                &database.migration_config,
                &successor,
                deployment(),
                precondition(),
                ApplyRoles::new(&database.migration_role, &database.runtime_role),
                timeouts(),
            )
            .with_verified_predecessor(&predecessor),
        )
        .await
        .expect("the successor plans")
    };
    let applying =
        || request(&database, &successor, precondition()).with_verified_predecessor(&predecessor);
    let reasons = |plan: &ActivationPlan| -> Vec<&'static str> {
        unattended_reasons(plan, &successor, Some(&predecessor))
            .iter()
            .map(|reason| reason.code)
            .collect()
    };

    let ordinary = planned().await;
    assert_eq!(ordinary.activation, PlannedActivation::Successor);
    assert_eq!(ordinary.active_catalog_finding, None);
    assert!(reasons(&ordinary).is_empty(), "{:?}", reasons(&ordinary));
    // The listed change explains what the engine does.
    assert_eq!(ordinary.trial, SuccessorTrial::NotTried);

    let runtime = database.runtime_role.as_str();
    let table = first_model_table(&database).await;
    let live = live_database_oid(&database).await;
    let claim = "UPDATE registry_internal.registry_state SET database_oid =";
    let revoke = format!("REVOKE SELECT ON {table} FROM {runtime}");
    let index = "UPDATE pg_catalog.pg_index SET indisvalid =";
    let timer_index = "WHERE indexrelid = 'registry_internal.registry_record_timer_generations_due_idx'::pg_catalog.regclass";
    for (change, restore, expected) in [
        (
            revoke.clone(),
            format!("GRANT SELECT ON {table} TO {runtime}"),
            "run `bregctl apply` with the active package, which gives it back",
        ),
        (
            format!("{claim} 1 WHERE singleton"),
            format!("{claim} {live} WHERE singleton"),
            ADOPT_A_COPY,
        ),
        (
            format!("ALTER ROLE {runtime} BYPASSRLS"),
            format!("ALTER ROLE {runtime} NOBYPASSRLS"),
            "NOBYPASSRLS",
        ),
        (
            format!("ALTER TABLE {table} ADD COLUMN foreign_column integer"),
            format!("ALTER TABLE {table} DROP COLUMN foreign_column"),
            "find out who changed the database",
        ),
        (
            format!("{index} false {timer_index}"),
            format!("{index} true {timer_index}"),
            "When pg_stat_progress_create_index shows no build of it",
        ),
    ] {
        database
            .admin
            .batch_execute(&change)
            .await
            .unwrap_or_else(|error| panic!("the administrator runs {change}: {error}"));
        let before = plan_durable_state(&database).await;
        let audited = database.activation_audit_entries().len();
        let named = planned().await;
        assert_eq!(named.activation, PlannedActivation::Successor);
        assert_eq!(
            reasons(&named),
            ["breg.unattended.package-not-servable"],
            "{change}"
        );
        assert_eq!(named.trial, SuccessorTrial::NotTried, "{change}");
        let finding = named.active_catalog_finding.expect("the plan names it");
        assert!(finding.contains(expected), "{finding}");
        assert_eq!(
            apply_verified_package_with_report(applying().with_expected_plan(&ordinary))
                .await
                .expect_err("the plan was made before the change"),
            MigrationError::PlanOutdated,
            "{change}"
        );
        assert_eq!(plan_durable_state(&database).await, before, "{change}");
        assert_eq!(database.activation_audit_entries().len(), audited);
        database
            .admin
            .batch_execute(&restore)
            .await
            .unwrap_or_else(|error| panic!("the administrator runs {restore}: {error}"));
    }
    assert_eq!(planned().await, ordinary);

    database
        .admin
        .batch_execute(&revoke)
        .await
        .expect("the administrator takes a grant away");
    let ApplyOutcome::Activated(applied) = apply_verified_package_with_report(applying())
        .await
        .expect("a person's apply activates")
    else {
        panic!("a successor is an activation");
    };
    assert_eq!(applied.identity.package_digest, successor.package_digest());
    let granted: bool = database
        .admin
        .query_one(
            "SELECT pg_catalog.has_table_privilege($1, $2, 'SELECT')",
            &[&runtime, &table],
        )
        .await
        .expect("the grant reads")
        .get(0);
    assert!(granted, "the activation gives the grant back");
    database.cleanup().await;
}

/// Makes `statement` a part of the engine installation, right after the
/// command `command` on `object`.
async fn also_install(database: &TestDatabase, command: &str, object: &str, statement: &str) {
    database
        .admin
        .batch_execute(&format!(
            "CREATE FUNCTION public.also_install() RETURNS event_trigger
                 LANGUAGE plpgsql SECURITY DEFINER AS $also$
             BEGIN
                 IF EXISTS (
                     SELECT 1 FROM pg_catalog.pg_event_trigger_ddl_commands()
                      WHERE command_tag = '{command}' AND object_identity = '{object}'
                 ) THEN
                     {statement};
                 END IF;
             END $also$;
             CREATE EVENT TRIGGER also_install ON ddl_command_end
                 EXECUTE FUNCTION public.also_install();"
        ))
        .await
        .unwrap_or_else(|error| panic!("{statement}: {error}"));
}

/// The last function every engine installation creates again.
const EVERY_INSTALLATION: (&str, &str) = (
    "CREATE FUNCTION",
    "registry_internal.expire_subject_access_log()",
);
/// Ends the session at the first installation after the begin of an activation.
/// A trial begins in the transaction that it rolls back, so it goes on.
const END_AFTER_THE_BEGIN: &str =
    "PERFORM pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid())
        FROM registry_internal.registry_state AS state
       WHERE state.maintenance_status = 'applying'
         AND pg_catalog.pg_xact_status(state.xmin::text::xid8) = 'committed'";
const NOTHING_ELSE_INSTALLED: &str =
    "DROP EVENT TRIGGER also_install; DROP FUNCTION public.also_install()";

/// The digest of the program that a job runs.
const PROGRAM: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

/// Plans, and applies with the plan a job read, a successor over one active
/// package.
struct Unattended<'a> {
    database: &'a TestDatabase,
    predecessor: &'a VerifiedPredecessorPackage,
    active: &'a ExpectedRegistryIdentity,
    successor: &'a VerifiedPackage,
}

impl Unattended<'_> {
    /// The plan without the time of its trial, which is another one each time.
    async fn plan(&self) -> ActivationPlan {
        let mut plan = plan_verified_package(
            ApplyVerifiedPackageRequest::plan(
                &self.database.migration_config,
                self.successor,
                deployment(),
                ApplyPrecondition::Successor {
                    current: self.active,
                },
                ApplyRoles::new(&self.database.migration_role, &self.database.runtime_role),
                timeouts(),
            )
            .with_verified_predecessor(self.predecessor),
        )
        .await
        .expect("the successor plans");
        let time = plan.trial_time.take();
        if matches!(
            plan.trial,
            SuccessorTrial::Passed | SuccessorTrial::NotFinished(_)
        ) {
            assert!(time.expect("a trial has a time") > Duration::ZERO);
        }
        plan
    }

    fn codes(&self, plan: &ActivationPlan) -> BTreeSet<&'static str> {
        unattended_reasons(plan, self.successor, Some(self.predecessor))
            .iter()
            .map(|reason| reason.code)
            .collect()
    }

    async fn apply(&self, expected: &ActivationPlan) -> Result<ApplyOutcome, MigrationError> {
        let precondition = ApplyPrecondition::Successor {
            current: self.active,
        };
        apply_verified_package_with_report(
            request(self.database, self.successor, precondition)
                .with_verified_predecessor(self.predecessor)
                .with_expected_plan(expected)
                .with_unattended_program(PROGRAM),
        )
        .await
    }

    /// What the audit entries of the activation `id` say about the person who
    /// was not there, oldest entry first.
    fn recorded(&self, id: &str) -> Vec<serde_json::Value> {
        activation_audit_records(self.database, id)
            .into_iter()
            .map(|(_, record)| record["unattended"].clone())
            .collect()
    }

    /// The refusal of an apply that starts no activation, changes nothing and
    /// writes no audit entry. The registry serves on.
    async fn refused(&self, expected: &ActivationPlan, change: &str) -> MigrationError {
        let before = plan_durable_state(self.database).await;
        let refusal = self.apply(expected).await.expect_err(change);
        assert_eq!(plan_durable_state(self.database).await, before, "{change}");
        assert_eq!(
            registry_state(self.database).await.0,
            "ready",
            "{change} leaves the registry ready"
        );
        refusal
    }

    async fn administer(&self, statements: &str) {
        self.database
            .admin
            .batch_execute(statements)
            .await
            .unwrap_or_else(|error| panic!("the administrator runs {statements}: {error}"));
    }

    /// A change of the database that a trial or a check before it finds. The
    /// plan names it, and an apply that expects `ordinary` is refused.
    async fn assert_named(&self, ordinary: &ActivationPlan, code: &str, named: &str) {
        let before = plan_durable_state(self.database).await;
        let plan = self.plan().await;
        assert_eq!(plan_durable_state(self.database).await, before, "{named}");
        let SuccessorTrial::Failed(found) = &plan.trial else {
            panic!("{named}: {:?}", plan.trial);
        };
        assert!(
            found
                .iter()
                .any(|reason| reason.code == code && reason.message.contains(named)),
            "{named}: {found:?}"
        );
        let codes = self.codes(&plan);
        assert!(codes.contains(code), "{named}: {codes:?}");
        assert_eq!(
            self.refused(ordinary, named).await,
            MigrationError::PlanOutdated
        );
    }

    /// Something that ends a trial early. The plan is complete and says so, and
    /// an apply that expects `ordinary` tries again and is refused.
    async fn assert_not_finished(&self, ordinary: &ActivationPlan, why: &str) {
        let plan = self.plan().await;
        let SuccessorTrial::NotFinished(reason) = &plan.trial else {
            panic!("{why}: {:?}", plan.trial);
        };
        assert!(reason.message.contains(why), "{reason:?}");
        assert!(self
            .codes(&plan)
            .contains("breg.unattended.trial-not-finished"));
        let refusal = self.refused(ordinary, why).await;
        assert_eq!(
            refusal,
            MigrationError::TrialNotFinished(reason.message.clone())
        );
        assert_eq!(
            ActivationPlan {
                trial: ordinary.trial.clone(),
                ..plan
            },
            *ordinary,
            "the rest of the plan is complete"
        );
    }
}

/// The version that the server compares collations and statistics with.
async fn postgres_major(database: &TestDatabase) -> i32 {
    database
        .admin
        .query_one(
            "SELECT current_setting('server_version_num')::integer / 10000",
            &[],
        )
        .await
        .expect("the server version reads")
        .get(0)
}

/// The rebuild after a release that lacks one engine table adds that table and
/// nothing else, which the stand-in release step names. The plan proves it with
/// a trial installation, names whatever else this database would change, and
/// the apply tries again before it activates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_rebuild_with_a_stand_in_step_applies_unattended_after_its_trial() {
    let Rebuild {
        database,
        predecessor,
        active,
        successor,
    } = rebuild_with_a_stand_in_step().await;
    let unattended = Unattended {
        database: &database,
        predecessor: &predecessor,
        active: &active,
        successor: &successor,
    };
    let before = plan_durable_state(&database).await;
    let ordinary = unattended.plan().await;
    assert_eq!(plan_durable_state(&database).await, before);
    if postgres_major(&database).await != 17 {
        // No rehearsed run had this server, so a person looks and no trial
        // holds the locks of the registry.
        assert_eq!(ordinary.trial, SuccessorTrial::NotTried);
        assert_eq!(
            unattended.codes(&ordinary),
            [
                "breg.unattended.engine-schema-change",
                "breg.unattended.release-not-proven",
            ]
            .into()
        );
        database.cleanup().await;
        return;
    }
    assert_eq!(ordinary.trial, SuccessorTrial::Passed);
    assert_eq!(unattended.codes(&ordinary), BTreeSet::new());

    let engine_schema = "breg.unattended.engine-schema-change";
    let engine_grants = "breg.unattended.engine-grants-changed";
    let intruder = database.intruder_role.as_str();
    let revision = "UPDATE registry_internal.registry_migrations SET registry_revision =";
    let (function, expire) = EVERY_INSTALLATION;
    for (command, object, statement, code, named) in [
        (
            function,
            expire,
            format!("GRANT CREATE ON SCHEMA public TO \"{intruder}\""),
            engine_grants,
            "grant of `schema public`",
        ),
        (
            "CREATE TABLE",
            CONTINUATIONS,
            format!("ALTER TABLE {CONTINUATIONS} ADD COLUMN extra text"),
            engine_schema,
            "adds the engine table `registry_internal.registry_action_continuations` with other",
        ),
        (
            function,
            expire,
            "CREATE TABLE public.extra (id integer)".to_owned(),
            engine_schema,
            "relation of `table public.extra`",
        ),
    ] {
        also_install(&database, command, object, &statement).await;
        unattended.assert_named(&ordinary, code, named).await;
        unattended.administer(NOTHING_ELSE_INSTALLED).await;
    }
    unattended
        .administer(
            "UPDATE pg_catalog.pg_database SET datcollversion = 'older'
              WHERE datname = pg_catalog.current_database()",
        )
        .await;
    unattended
        .assert_named(
            &ordinary,
            "breg.unattended.text-sorting-changed",
            "database default",
        )
        .await;
    // The way out that the reason names.
    let name: String = database
        .admin
        .query_one("SELECT pg_catalog.current_database()::text", &[])
        .await
        .expect("the database names itself")
        .get(0);
    unattended
        .administer(&format!(
            "ALTER DATABASE \"{name}\" REFRESH COLLATION VERSION"
        ))
        .await;
    unattended
        .administer(&format!("{revision} '{PROGRAM}'"))
        .await;
    unattended
        .assert_named(
            &ordinary,
            "breg.unattended.package-file-changed",
            "`generated/action-contracts.json`",
        )
        .await;
    unattended
        .administer(&format!("{revision} '{}'", successor.registry().revision()))
        .await;

    let elsewhere = ActivationPlan {
        active_activation_id: Some(Uuid::from_u128(1).to_string()),
        ..ordinary.clone()
    };
    assert_eq!(
        unattended
            .refused(&elsewhere, "another activation serves")
            .await,
        MigrationError::PlanOutdated
    );
    assert_eq!(unattended.plan().await, ordinary);

    let ApplyOutcome::Activated(applied) = unattended
        .apply(&ordinary)
        .await
        .expect("the rebuild applies with the plan of its trial")
    else {
        panic!("a successor is an activation");
    };
    assert_eq!(applied.identity.package_digest, successor.package_digest());
    assert_eq!(
        applied.identity.schema_fingerprint,
        successor.manifest().schema_fingerprint
    );
    // The table and its indexes came, and no other relation, owner or grant
    // changed. The trial said the same.
    let after = plan_durable_state(&database).await;
    let added: Vec<_> = after
        .2
        .iter()
        .filter(|relation| !before.2.contains(relation))
        .collect();
    assert!(!added.is_empty());
    assert!(
        added
            .iter()
            .all(|relation| relation.starts_with(CONTINUATIONS)),
        "{added:?}"
    );
    assert_eq!(after.2.len(), before.2.len() + added.len());
    // Both packages have one register revision, so no prepared call needs a
    // continuation.
    let rows: i64 = database
        .admin
        .query_one(&format!("SELECT count(*) FROM {CONTINUATIONS}"), &[])
        .await
        .expect("the continuations read")
        .get(0);
    assert_eq!(rows, 0);
    // The journal says why no person was needed, before and after.
    let recorded = serde_json::json!({
        "activeRelease": STAND_IN,
        "release": env!("CARGO_PKG_VERSION"),
        "programDigest": PROGRAM,
        "packageFiles": "equal",
        "differences": ["table-action-continuations"],
        "trialInstallation": "passed",
        "releaseStep": "rehearsed",
        "featuresWithoutRequest": 0,
    });
    assert_eq!(
        unattended.recorded(&applied.identity.activation_id),
        [recorded.clone(), recorded]
    );
    database.cleanup().await;
}

/// A job that loses its session after the begin leaves its activation open.
/// The next job is refused and changes nothing. A person finishes the same
/// activation, and every Record stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_rebuild_that_stopped_after_its_begin_waits_for_a_person() {
    let Rebuild {
        database,
        predecessor,
        active,
        successor,
    } = rebuild_without_a_step().await;
    let unattended = Unattended {
        database: &database,
        predecessor: &predecessor,
        active: &active,
        successor: &successor,
    };
    let asset = &successor.registry().entities()["asset"];
    let table = format!("registry_data.{}", quote(&asset.physical_table));
    let column = |field: &str| quote(&asset.fields[field].physical_name);
    unattended
        .administer(&format!(
            "INSERT INTO {table} (record_id, active_package_revision, {}, {})
             SELECT pg_catalog.gen_random_uuid(), '{}', n % 2 = 0, DATE '2026-01-01' + n
               FROM pg_catalog.generate_series(1, 25) AS n",
            column("active"),
            column("event-date"),
            active.activation_id
        ))
        .await;
    let records = || async {
        database
            .admin
            .query(
                &format!(
                    "SELECT pg_catalog.to_jsonb(record) FROM {table} AS record ORDER BY record_id"
                ),
                &[],
            )
            .await
            .expect("the Records read")
            .iter()
            .map(|row| row.get::<_, serde_json::Value>(0))
            .collect::<Vec<_>>()
    };
    let before = records().await;
    assert_eq!(before.len(), 25);
    let ordinary = unattended.plan().await;
    assert_eq!(unattended.codes(&ordinary), BTreeSet::new());

    let (function, expire) = EVERY_INSTALLATION;
    also_install(&database, function, expire, END_AFTER_THE_BEGIN).await;
    assert_eq!(
        unattended
            .apply(&ordinary)
            .await
            .expect_err("the session ends after the begin"),
        MigrationError::ApplyFailed
    );
    unattended.administer(NOTHING_ELSE_INSTALLED).await;
    assert_eq!(
        registry_state(&database).await,
        ("applying".to_owned(), active.package_digest.clone())
    );

    let stopped = unattended.plan().await;
    let open = stopped
        .resumes_activation_id
        .clone()
        .expect("the activation is open");
    assert_eq!(
        unattended.recorded(&open)[0]["trialInstallation"],
        "passed",
        "the open activation began after its trial"
    );
    assert_eq!(
        unattended.codes(&stopped),
        ["breg.unattended.interrupted-activation"].into()
    );
    assert_eq!(stopped.trial, SuccessorTrial::NotTried);
    let durable = plan_durable_state(&database).await;
    assert_eq!(
        unattended
            .apply(&ordinary)
            .await
            .expect_err("a job with the earlier answer resumes nothing"),
        MigrationError::PlanOutdated
    );
    assert_eq!(plan_durable_state(&database).await, durable);

    let ApplyOutcome::Activated(finished) = apply_verified_package_with_report(
        request(
            &database,
            &successor,
            ApplyPrecondition::Successor { current: &active },
        )
        .with_verified_predecessor(&predecessor),
    )
    .await
    .expect("a person finishes the activation") else {
        panic!("a successor is an activation");
    };
    assert_eq!(finished.identity.activation_id, open);
    assert_eq!(
        registry_state(&database).await,
        ("ready".to_owned(), successor.package_digest().to_owned())
    );
    assert_eq!(records().await, before);
    // Its entries name no missing person.
    assert_eq!(
        unattended.recorded(&open).last(),
        Some(&serde_json::Value::Null)
    );
    database.cleanup().await;
}

/// A trial that ends before its last check is no answer. The plan says so and
/// stays complete, and an apply with an earlier answer starts no activation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_trial_that_does_not_finish_never_lets_a_successor_apply() {
    let Rebuild {
        database,
        predecessor,
        active,
        successor,
    } = rebuild_without_a_step().await;
    let unattended = Unattended {
        database: &database,
        predecessor: &predecessor,
        active: &active,
        successor: &successor,
    };
    // Nothing differs, so the trial runs on every server.
    let ordinary = unattended.plan().await;
    assert_eq!(unattended.codes(&ordinary), BTreeSet::new());
    assert_eq!(ordinary.trial, SuccessorTrial::Passed);

    let again = "Run the same command again at a quiet time";
    let (reader, reader_task) = database.connect_admin().await;
    let tables: String = reader
        .query_one(
            "SELECT string_agg(format('%I.%I', schemaname, tablename), ', ')
               FROM pg_catalog.pg_tables WHERE schemaname LIKE 'registry\\_%'",
            &[],
        )
        .await
        .expect("the registry has tables")
        .get(0);
    reader
        .batch_execute(&format!("BEGIN; LOCK TABLE {tables} IN ACCESS SHARE MODE"))
        .await
        .expect("a running backup reads every table");
    unattended
        .assert_not_finished(&ordinary, "another session held a lock")
        .await;
    reader
        .batch_execute("ROLLBACK")
        .await
        .expect("the backup ends");
    reader_task.abort();
    let (function, expire) = EVERY_INSTALLATION;
    for (statement, why) in [
        (
            "PERFORM pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid())",
            "its database session ended",
        ),
        (
            "PERFORM pg_catalog.pg_sleep(60)",
            "it took longer than it may",
        ),
        (
            "PERFORM pg_catalog.set_config('track_counts', 'off', false)",
            "`track_counts`",
        ),
    ] {
        also_install(&database, function, expire, statement).await;
        unattended.assert_not_finished(&ordinary, why).await;
        unattended.administer(NOTHING_ELSE_INSTALLED).await;
    }
    let SuccessorTrial::NotFinished(reason) = ({
        also_install(
            &database,
            function,
            expire,
            "PERFORM pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid())",
        )
        .await;
        unattended.plan().await.trial
    }) else {
        panic!("the session ended");
    };
    assert!(reason.message.contains(again), "{reason:?}");
    unattended.administer(NOTHING_ELSE_INSTALLED).await;
    assert_eq!(unattended.plan().await, ordinary);

    // Nobody gets the registry lock between the second trial and the end of
    // the activation it lets begin.
    also_install(
        &database,
        function,
        expire,
        "PERFORM pg_catalog.pg_sleep(2)",
    )
    .await;
    let next = async {
        while database
            .admin
            .query_opt(
                "SELECT 1 FROM pg_catalog.pg_stat_activity
                  WHERE datname = pg_catalog.current_database() AND wait_event = 'PgSleep'",
                &[],
            )
            .await
            .expect("the server names its sessions")
            .is_none()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let state = registry_state(&database).await;
        assert_eq!(state.1, active.package_digest, "the trial runs first");
        let lock = DedicatedApplyConnection::acquire(
            &database.migration_config,
            RegistryLockKey::derive(&successor.manifest().package_id).expect("the lock derives"),
            Duration::from_secs(60),
        )
        .await
        .expect("the lock comes after the activation");
        let state = registry_state(&database).await;
        lock.release().await.expect("the lock goes back");
        state
    };
    let (applied, state) = tokio::join!(unattended.apply(&ordinary), next);
    assert!(matches!(
        applied.expect("the successor applies"),
        ApplyOutcome::Activated(_)
    ));
    assert_eq!(
        state,
        ("ready".to_owned(), successor.package_digest().to_owned())
    );
    database.cleanup().await;
}

/// The maintenance status and the active package of the registry.
async fn registry_state(database: &TestDatabase) -> (String, String) {
    let row = database
        .admin
        .query_one(
            "SELECT maintenance_status, active_package_digest FROM registry_internal.registry_state",
            &[],
        )
        .await
        .expect("the state row reads");
    (row.get(0), row.get(1))
}

/// The begin compares no catalog for a successor that another release built. Its
/// plan still names a lost grant that every release gives alike, and an apply
/// that expects a plan refuses one that came after it. Restoring grants on the
/// v0.62.0 schema requires the release that sealed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_the_plan_of_another_releases_successor_names_a_lost_engine_state_grant() {
    let SuccessorOfOwnRelease {
        database,
        initial,
        predecessor,
        active,
        successor,
    } = successor_of_v062(&counted_project(), &counted_project_with_a_note()).await;
    database.provision_policy_roles(successor.registry()).await;
    let precondition = || ApplyPrecondition::Successor { current: &active };
    let planned = || async {
        plan_verified_package(
            ApplyVerifiedPackageRequest::plan(
                &database.migration_config,
                &successor,
                deployment(),
                precondition(),
                ApplyRoles::new(&database.migration_role, &database.runtime_role),
                timeouts(),
            )
            .with_verified_predecessor(&predecessor),
        )
        .await
        .expect("the successor plans")
    };
    let ordinary = planned().await;
    assert_eq!(ordinary.activation, PlannedActivation::Successor);
    assert_eq!(ordinary.active_catalog_finding, None);

    let runtime = database.runtime_role.as_str();
    for lost in std::iter::once("USAGE ON SCHEMA registry_internal".to_owned())
        .chain(ENGINE_STATE_TABLES.map(|table| format!("SELECT ON {table}")))
    {
        database
            .admin
            .batch_execute(&format!("REVOKE {lost} FROM {runtime}"))
            .await
            .expect("the administrator takes the grant away");
        let before = plan_durable_state(&database).await;

        let named = planned().await;
        assert!(
            unattended_reasons(&named, &successor, Some(&predecessor))
                .iter()
                .any(|reason| reason.code == "breg.unattended.package-not-servable"),
            "{lost}"
        );
        let finding = named.active_catalog_finding.expect("the plan names it");
        assert!(
            finding.contains("run `bregctl apply` with the active package, which gives it back"),
            "{finding}"
        );
        assert_eq!(
            apply_verified_package_with_report(
                request(&database, &successor, precondition())
                    .with_verified_predecessor(&predecessor)
                    .with_expected_plan(&ordinary)
            )
            .await
            .expect_err("the plan was made before the change"),
            MigrationError::PlanOutdated,
            "{lost}"
        );
        assert_eq!(plan_durable_state(&database).await, before, "{lost}");

        database
            .admin
            .batch_execute(&format!("GRANT {lost} TO {runtime}"))
            .await
            .expect("the administrator gives the grant back");
    }
    assert_eq!(planned().await, ordinary);

    // Reinstalling this release's mutation schema would add document_type,
    // changing the fingerprint sealed by the active package.
    revoke_runtime_grants(&database).await;
    let before = plan_durable_state(&database).await;
    let refused = apply(
        &database,
        &initial,
        ApplyPrecondition::RoleChange { current: &active },
    )
    .await
    .expect_err("restoring grants cannot change the active schema");
    let MigrationError::ActivePackageNotServable(finding) = refused else {
        panic!("unexpected refusal: {refused:?}");
    };
    assert!(
        finding.contains("run `bregctl apply` with the release that built this package"),
        "{finding}"
    );
    assert_eq!(plan_durable_state(&database).await, before);
    assert!(runtime_grants(&database).await.is_empty());
    database.cleanup().await;
}

/// Reapplying an active package this release built gives every grant back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_the_active_package_gives_back_every_lost_runtime_grant() {
    let (database, initial) = initial_package_database().await;
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let held = revoke_runtime_grants(&database).await;
    apply(
        &database,
        &initial,
        ApplyPrecondition::RoleChange { current: &active },
    )
    .await
    .expect("the active package activates again");
    assert_eq!(runtime_grants(&database).await, held);
    database.cleanup().await;
}

/// The tables that only the begin of an activation or its initial DDL creates.
const ENGINE_STATE_TABLES: [&str; 4] = [
    "registry_internal.registry_state",
    "registry_internal.registry_field_encryption_keys",
    "registry_internal.registry_field_encryption_flips",
    "registry_internal.registry_history_schemas",
];

/// Every privilege the runtime role holds itself on the managed schemas and
/// what is in them, each as one line.
async fn runtime_grants(database: &TestDatabase) -> BTreeSet<String> {
    database
        .admin
        .query(
            "WITH managed AS (
                 SELECT oid, nspname, nspacl FROM pg_catalog.pg_namespace
                  WHERE nspname = ANY ($2::text[])
             ), acl AS (
                 SELECT nspname::text AS object, nspacl AS items FROM managed
                 UNION ALL
                 SELECT c.oid::pg_catalog.regclass::text, c.relacl
                   FROM pg_catalog.pg_class c JOIN managed ON managed.oid = c.relnamespace
                 UNION ALL
                 SELECT c.oid::pg_catalog.regclass::text || '.' || a.attname, a.attacl
                   FROM pg_catalog.pg_attribute a
                   JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                   JOIN managed ON managed.oid = c.relnamespace
                 UNION ALL
                 SELECT p.oid::pg_catalog.regprocedure::text, p.proacl
                   FROM pg_catalog.pg_proc p JOIN managed ON managed.oid = p.pronamespace
             )
             SELECT item.privilege_type || ' ON ' || acl.object
               FROM acl CROSS JOIN LATERAL pg_catalog.aclexplode(acl.items) AS item
              WHERE item.grantee = $1::text::pg_catalog.regrole",
            &[&database.runtime_role.as_str(), &MANAGED_SCHEMAS],
        )
        .await
        .expect("the grants read")
        .iter()
        .map(|row| row.get(0))
        .collect()
}

/// Takes every grant of [`runtime_grants`] away, and returns what it was.
async fn revoke_runtime_grants(database: &TestDatabase) -> BTreeSet<String> {
    let held = runtime_grants(database).await;
    assert!(held.contains("USAGE ON registry_internal"), "{held:?}");
    for table in ENGINE_STATE_TABLES {
        assert!(held.contains(&format!("SELECT ON {table}")), "{held:?}");
    }
    let runtime = database.runtime_role.as_str();
    for schema in MANAGED_SCHEMAS {
        database
            .admin
            .batch_execute(&format!(
                "REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM {runtime};
                 REVOKE ALL ON ALL SEQUENCES IN SCHEMA {schema} FROM {runtime};
                 REVOKE ALL ON ALL ROUTINES IN SCHEMA {schema} FROM {runtime};
                 REVOKE ALL ON SCHEMA {schema} FROM {runtime}"
            ))
            .await
            .expect("the administrator takes the grants away");
    }
    assert_eq!(runtime_grants(database).await, BTreeSet::new());
    held
}

/// A person's apply of a successor gives back every grant the runtime role
/// lost, `USAGE` on `registry_internal` and `SELECT` on the four tables of
/// [`ENGINE_STATE_TABLES`] included, so a lost one does not stop it in
/// maintenance. That holds for a successor of this release and for one that
/// another release sealed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_successor_gives_back_every_lost_runtime_grant() {
    for sealed_by in [None, Some("999.0.0")] {
        let SuccessorOfOwnRelease {
            database,
            active,
            successor,
            ..
        } = successor_sealed_by(
            &counted_project(),
            &counted_project_with_a_note(),
            sealed_by,
        )
        .await;
        let held = revoke_runtime_grants(&database).await;

        let applied = apply(
            &database,
            &successor,
            ApplyPrecondition::Successor { current: &active },
        )
        .await
        .unwrap_or_else(|error| panic!("sealed by {sealed_by:?}: {error}"));

        assert_eq!(applied.package_digest, successor.package_digest());
        let missing = &held - &runtime_grants(&database).await;
        assert_eq!(missing, BTreeSet::new(), "sealed by {sealed_by:?}");
        assert_eq!(
            apply(
                &database,
                &successor,
                ApplyPrecondition::RoleChange { current: &applied },
            )
            .await
            .expect("this release serves the database"),
            applied
        );
        database.cleanup().await;
    }
}

/// A successor that stopped in maintenance finishes over lost runtime grants
/// when the same apply runs again, whether its compiled DDL rolled back or
/// committed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_stopped_successor_finishes_over_every_lost_runtime_grant() {
    for ddl_committed in [false, true] {
        let SuccessorOfOwnRelease {
            database,
            active,
            successor,
            ..
        } = successor_of_own_release(&counted_project(), &counted_project_with_a_note()).await;
        database.provision_policy_roles(successor.registry()).await;
        let applying = || {
            request(
                &database,
                &successor,
                ApplyPrecondition::Successor { current: &active },
            )
        };
        let table = first_model_table(&database).await;
        if ddl_committed {
            // The fault stands in for any refusal after the DDL committed.
            let stopped = apply_verified_package(
                applying().with_fault_for_test(ReviewedMigrationFaultPoint::BeforeActivation),
            )
            .await;
            assert_value_free(stopped.err(), MigrationError::ApplyFailed);
        } else {
            database
                .admin
                .batch_execute(&format!(
                    "ALTER TABLE {table} ADD COLUMN foreign_column integer"
                ))
                .await
                .expect("the administrator adds a column");
            let stopped = apply_verified_package(applying()).await;
            database
                .admin
                .batch_execute(&format!("ALTER TABLE {table} DROP COLUMN foreign_column"))
                .await
                .expect("the administrator drops it again");
            let stopped = stopped.err();
            assert!(
                matches!(
                    stopped,
                    Some(MigrationError::SchemaFingerprintMismatchAfterMaintenance { .. })
                ),
                "{stopped:?}"
            );
        }
        assert_non_ready_target(&database, &active, &successor, "failed").await;
        let held = revoke_runtime_grants(&database).await;

        let resumed = apply_verified_package(applying())
            .await
            .unwrap_or_else(|error| panic!("ddl_committed {ddl_committed}: {error}"));

        assert_eq!(resumed.package_digest, successor.package_digest());
        let missing = &held - &runtime_grants(&database).await;
        assert_eq!(missing, BTreeSet::new(), "ddl_committed {ddl_committed}");
        database.cleanup().await;
    }
}

/// A table of [`ENGINE_STATE_TABLES`] is not created again when it is gone,
/// because an empty one would hide the loss. The activation stops instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_successor_does_not_replace_a_missing_engine_state_table() {
    for table in ENGINE_STATE_TABLES {
        let SuccessorOfOwnRelease {
            database,
            active,
            successor,
            ..
        } = successor_of_own_release(&counted_project(), &counted_project_with_a_note()).await;
        database
            .admin
            .batch_execute(&format!("DROP TABLE {table}"))
            .await
            .expect("the administrator drops the table");

        let stopped = apply(
            &database,
            &successor,
            ApplyPrecondition::Successor { current: &active },
        )
        .await
        .err();
        // The apply reads the state table before it begins an activation.
        let expected = if table == "registry_internal.registry_state" {
            MigrationError::DatabaseUnavailable
        } else {
            MigrationError::ApplyFailed
        };
        assert_eq!(stopped, Some(expected), "{table}");

        assert!(!table_exists(&database, table).await, "{table}");
        database.cleanup().await;
    }
}

/// A missing table of [`ENGINE_STATE_TABLES`] is a changed catalog and no lost
/// grant, also when a grant is lost beside it. An apply of the active package
/// is refused before it begins, with the roles it serves with and with others,
/// and creates nothing in the table's place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_the_active_package_does_not_replace_a_missing_engine_state_table() {
    let SuccessorOfOwnRelease {
        database,
        initial,
        active,
        successor,
        predecessor,
    } = successor_of_own_release(&counted_project(), &counted_project_with_a_note()).await;
    let runtime = database.runtime_role.as_str();
    let record_table = first_model_table(&database).await;
    // Only the state table tells which package is active, so a database
    // without it holds none.
    for table in &ENGINE_STATE_TABLES[1..] {
        for grant_lost in [false, true] {
            let (_, name) = table.split_once('.').expect("a qualified name");
            let mut change =
                format!("CREATE SCHEMA set_aside; ALTER TABLE {table} SET SCHEMA set_aside;");
            if grant_lost {
                change.push_str(&format!("REVOKE SELECT ON {record_table} FROM {runtime};"));
            }
            database
                .admin
                .batch_execute(&change)
                .await
                .expect("the administrator takes the table away");
            let (ledger, state, catalog, audited) = plan_durable_state(&database).await;
            let role_change = || ApplyPrecondition::RoleChange { current: &active };

            let planned = plan(&database, &initial, role_change(), false)
                .await
                .expect("the active package plans");
            assert_eq!(
                planned.activation,
                PlannedActivation::AlreadyActive,
                "{table}"
            );
            let finding = planned.active_catalog_finding.expect("the plan names it");
            assert!(finding.contains("changed the database"), "{finding}");
            assert_eq!(finding.contains("lost a grant"), grant_lost, "{finding}");
            assert_eq!(
                apply(&database, &initial, role_change()).await,
                Err(MigrationError::ActivePackageNotServable(finding)),
                "{table}"
            );

            let refused = "managed object ownership differs from the closed catalog";
            assert_eq!(
                plan(&database, &initial, role_change(), true).await.err(),
                Some(MigrationError::CatalogRefused(refused)),
                "{table}"
            );
            assert_eq!(
                apply_verified_package(ApplyVerifiedPackageRequest::new(
                    &database.migration_config,
                    &initial,
                    deployment(),
                    role_change(),
                    ApplyRoles::new(&database.migration_role, &database.migration_role),
                    timeouts(),
                    database.activation_audit(),
                ))
                .await,
                Err(MigrationError::CatalogRefused(refused)),
                "{table}"
            );

            if !grant_lost {
                let planned = plan_verified_package(
                    ApplyVerifiedPackageRequest::plan(
                        &database.migration_config,
                        &successor,
                        deployment(),
                        ApplyPrecondition::Successor { current: &active },
                        ApplyRoles::new(&database.migration_role, &database.runtime_role),
                        timeouts(),
                    )
                    .with_verified_predecessor(&predecessor),
                )
                .await
                .expect("the successor plans");
                let finding = planned.active_catalog_finding.expect("the plan names it");
                assert!(finding.contains("changed the database"), "{finding}");
            }

            // Only the refused begin leaves something: its two audit entries.
            assert_eq!(
                plan_durable_state(&database).await,
                (ledger, state, catalog, audited + 2),
                "{table}"
            );
            assert!(!table_exists(&database, table).await, "{table}");
            database
                .admin
                .batch_execute(&format!(
                    "ALTER TABLE set_aside.{name} SET SCHEMA registry_internal;
                     DROP SCHEMA set_aside;
                     GRANT SELECT ON {record_table} TO {runtime}"
                ))
                .await
                .expect("the administrator puts the table back");
        }
    }
    assert_eq!(
        apply(
            &database,
            &initial,
            ApplyPrecondition::RoleChange { current: &active },
        )
        .await
        .expect("the database is at the target"),
        active
    );
    database.cleanup().await;
}

async fn table_exists(database: &TestDatabase, table: &str) -> bool {
    database
        .admin
        .query_one("SELECT pg_catalog.to_regclass($1) IS NOT NULL", &[&table])
        .await
        .expect("the catalog reads")
        .get(0)
}

/// The first statistical dataset on a Record type gives its readers grants the
/// active package never had. The plan of the successor compares the database
/// with the grants of the active package, so it finds nothing changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_successor_with_a_first_dataset_finds_no_changed_database() {
    let mut counted = counted_project();
    counted["accessProfiles"]["reader"]["permissions"]["datasets"] =
        serde_json::json!([{"dataset": "assets-by-month", "operations": ["read-live"]}]);
    counted["statisticalDatasets"] = serde_json::json!({"assets-by-month": {
        "recordType": "asset",
        "population": {"field": "active", "equals": true},
        "period": {
            "type": "flow", "field": "event-date", "granularity": "month",
            "firstPeriod": "2025-01"
        },
        "dimensions": ["active"],
        "disclosure": {
            "type": "minimum-count-and-rounding", "minimumCount": 5, "roundingBase": 5,
            "contributor": {"type": "each-record"}
        }
    }});
    let SuccessorOfOwnRelease {
        database,
        predecessor,
        active,
        successor,
        ..
    } = successor_of_own_release(&counted_project(), &counted).await;
    let own = ExpectedManagedCatalog::compiled(&compile_standalone(&counted_project()));
    assert_ne!(ExpectedManagedCatalog::compiled(successor.registry()), own);
    assert_eq!(
        ExpectedManagedCatalog::compiled(
            &successor
                .registry()
                .with_migration_baseline_schema(predecessor.migration_baseline())
        ),
        own
    );

    database.provision_policy_roles(successor.registry()).await;
    let planned = plan_verified_package(
        ApplyVerifiedPackageRequest::plan(
            &database.migration_config,
            &successor,
            deployment(),
            ApplyPrecondition::Successor { current: &active },
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            timeouts(),
        )
        .with_verified_predecessor(&predecessor),
    )
    .await
    .expect("the successor plans");
    assert_eq!(planned.activation, PlannedActivation::Successor);
    assert_eq!(planned.active_catalog_finding, None);
    let reasons = unattended_reasons(&planned, &successor, Some(&predecessor));
    assert!(!reasons.is_empty(), "a dataset is a person's decision");
    assert!(
        reasons
            .iter()
            .all(|reason| reason.code != "breg.unattended.package-not-servable"),
        "{reasons:?}"
    );
    apply_verified_package_with_report(
        request(
            &database,
            &successor,
            ApplyPrecondition::Successor { current: &active },
        )
        .with_verified_predecessor(&predecessor)
        .with_expected_plan(&planned),
    )
    .await
    .expect("the state of the plan is activated");
    database.cleanup().await;
}

/// One Record type its reader counts, in a project without modules.
fn counted_project() -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "migration-registry", "version": "1", "defaultLanguage": "en",
            "canonicalBaseIri": "https://migration.example.test", "timezone": "UTC"
        },
        "package": {"sourceRevision": SOURCE_REVISION},
        "datasets": {"migration-registry": {}},
        "recordTypes": {"asset": {
            "primaryDataset": "migration-registry", "route": "assets", "mutationMode": "mutable",
            "fields": [
                {"id": "active", "type": "boolean", "required": true, "classification": "internal"},
                {"id": "event-date", "type": "date", "required": true, "classification": "internal"}
            ]
        }},
        "accessProfiles": {"reader": {
            "principalClaim": "principal", "requiredScopes": ["records:read"],
            "permissions": {"records": [{
                "recordType": "asset", "operations": ["list"],
                "readableFields": ["active", "event-date"],
                "filterableFields": ["active", "event-date"],
                "allowCount": true, "rowBoundaries": "unrestricted"
            }]}
        }}
    })
}

/// The same project with one more optional field.
fn counted_project_with_a_note() -> serde_json::Value {
    let mut project = counted_project();
    project["recordTypes"]["asset"]["fields"]
        .as_array_mut()
        .expect("the Record type lists its fields")
        .push(serde_json::json!({
            "id": "note", "type": "string", "maximumLength": 16, "classification": "internal"
        }));
    project
}

fn compile_standalone(project: &serde_json::Value) -> CompiledRegistry {
    let bytes = serde_json::to_vec(project).expect("the project encodes");
    let project = parse_project_yaml(&bytes).expect("the project parses");
    compile_project(&project, &[], CompileProfile::Production).expect("the project compiles")
}

/// The release that the stand-in step of the library starts at. It was never
/// published, and only a test build knows the step.
const STAND_IN: &str = "0.62.9999";

/// A register that another release activated, and the package this release
/// builds from the same source.
struct Rebuild {
    database: TestDatabase,
    predecessor: VerifiedPredecessorPackage,
    active: ExpectedRegistryIdentity,
    successor: VerifiedPackage,
}

/// Two packages of this release, the first one recorded as the stand-in release
/// over a database without the table that the step names. The features of this
/// project all have a request in the upgrade rehearsal.
async fn rebuild_with_a_stand_in_step() -> Rebuild {
    let project = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/breg/acceptance/release-rebuild-mandates/registry.yaml"
    ));
    let journeys = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/breg/acceptance/release-rebuild-mandates/tests/journeys.yaml"
    ));
    rebuild_of(
        STAND_IN,
        "release-rebuild-mandates-0.1.0",
        project,
        journeys,
    )
    .await
}

/// The release before this one, with a patch that no release step names, and
/// the engine of this release.
async fn rebuild_without_a_step() -> Rebuild {
    let mut parts = env!("CARGO_PKG_VERSION")
        .split('.')
        .map(|part| part.parse::<u64>().expect("a release has three numbers"));
    let mut next = || parts.next().expect("a release has three numbers");
    let release = match (next(), next(), next()) {
        (major, minor, 0) => format!("{major}.{}.1", minor - 1),
        (major, minor, patch) => format!("{major}.{minor}.{}", patch - 1),
    };
    let project = serde_json::to_vec(&counted_project()).expect("the project encodes");
    rebuild_of(&release, SOURCE_REVISION, &project, FIXTURE_JOURNEYS).await
}

async fn rebuild_of(
    release: &str,
    source_revision: &str,
    project: &[u8],
    journeys: &[u8],
) -> Rebuild {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");
    let parsed = parse_project_yaml(project).expect("the project parses");
    let registry =
        compile_project(&parsed, &[], CompileProfile::Production).expect("the project compiles");
    let build = |prior: Option<&str>, fingerprint: &str, plan| {
        let mut request = build_request(Variant::Base, prior, fingerprint, plan);
        request.compiler_source_revision = source_revision.to_owned();
        request.project.bytes = project.to_vec();
        request.modules.clear();
        request.fixture_journeys.bytes = journeys.to_vec();
        prepare_package(request).expect("the package prepares")
    };
    let lacks_the_table = release == STAND_IN;
    let fingerprint = initial_fingerprint(&database, &registry).await;
    let earlier_fingerprint =
        fingerprint_named_by(lacks_the_table.then_some(release), &database, &registry).await;
    // `record_activation` records this posture.
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let published = publish_as(
        build(
            None,
            &earlier_fingerprint,
            PackageMigrationPlanInput::InitialCompiledDdl,
        ),
        Some(release),
    );
    let root = published.path().join("package");
    let initial = load_package(&root, &context).expect("the active package loads");
    let predecessor = load_predecessor_package(&root, &context).expect("it loads as a predecessor");
    let active = if lacks_the_table {
        let (migration, task) = database.connect_migration().await;
        install_compiled_schema(&migration, &registry, &database.runtime_role)
            .await
            .expect("the stand-in schema installs");
        restore_stand_in_schema(&migration).await;
        let active = record_activation(
            &migration,
            &database.runtime_role,
            DATABASE,
            &registry,
            initial.package_digest(),
            registry.revision(),
        )
        .await;
        task.abort();
        assert_eq!(active.schema_fingerprint, earlier_fingerprint);
        active
    } else {
        apply(&database, &initial, ApplyPrecondition::InitialActivation)
            .await
            .expect("the initial package activates")
    };
    let successor = publish_and_load(
        build(
            Some(&active.package_digest),
            &fingerprint,
            PackageMigrationPlanInput::SuccessorFromBaseline {
                prior_baseline: Box::new(predecessor.migration_baseline().clone()),
            },
        ),
        context,
    );
    Rebuild {
        database,
        predecessor,
        active,
        successor,
    }
}

/// An active package and a successor of it, both built by this release.
struct SuccessorOfOwnRelease {
    database: TestDatabase,
    initial: VerifiedPackage,
    predecessor: VerifiedPredecessorPackage,
    active: ExpectedRegistryIdentity,
    successor: VerifiedPackage,
}

/// Activates the project `from` in split mode and packages `to` after it.
async fn successor_of_own_release(
    from: &serde_json::Value,
    to: &serde_json::Value,
) -> SuccessorOfOwnRelease {
    successor_named_by(None, None, from, to).await
}

/// [`successor_of_own_release`] with a successor that `release` sealed, if not
/// this release.
async fn successor_sealed_by(
    from: &serde_json::Value,
    to: &serde_json::Value,
    release: Option<&str>,
) -> SuccessorOfOwnRelease {
    successor_named_by(None, release, from, to).await
}

/// The same with two packages that name v0.62.0, over a database of that release.
async fn successor_of_v062(
    from: &serde_json::Value,
    to: &serde_json::Value,
) -> SuccessorOfOwnRelease {
    successor_named_by(Some("0.62.0"), Some("0.62.0"), from, to).await
}

/// `active_release` sealed the active package and left the database, and
/// `successor_release` sealed the successor. `None` is this release.
async fn successor_named_by(
    active_release: Option<&str>,
    successor_release: Option<&str>,
    from: &serde_json::Value,
    to: &serde_json::Value,
) -> SuccessorOfOwnRelease {
    // The state that `activate_as_v062` leaves is in the production posture.
    let context = || match active_release {
        Some(_) => PackageLoadContext {
            posture: registry_platform_config::Posture::Production,
        },
        None => local_context(),
    };
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");
    let fingerprint =
        fingerprint_named_by(active_release, &database, &compile_standalone(from)).await;
    let target_fingerprint =
        fingerprint_named_by(active_release, &database, &compile_standalone(to)).await;
    let build = |project: &serde_json::Value, prior: Option<&str>, fingerprint: &str, plan| {
        let mut request = build_request(Variant::Base, prior, fingerprint, plan);
        request.project.bytes = serde_json::to_vec(project).expect("the project encodes");
        request.modules.clear();
        prepare_package(request).expect("the package prepares")
    };
    let published = publish_as(
        build(
            from,
            None,
            &fingerprint,
            PackageMigrationPlanInput::InitialCompiledDdl,
        ),
        active_release,
    );
    let published = published.path().join("package");
    let package = load_package(&published, &context()).expect("initial package loads");
    let predecessor =
        load_predecessor_package(&published, &context()).expect("it loads as a predecessor");
    let active = if active_release.is_none() {
        apply(&database, &package, ApplyPrecondition::InitialActivation)
            .await
            .expect("the initial package activates in split mode")
    } else {
        database.provision_policy_roles(package.registry()).await;
        let (migration, task) = database.connect_migration().await;
        let active = activate_as_v062(
            &migration,
            &database.runtime_role,
            DATABASE,
            package.registry(),
            package.package_digest(),
            package.registry().revision(),
        )
        .await;
        task.abort();
        assert_eq!(active.schema_fingerprint, fingerprint);
        active
    };
    let successor = publish_and_load_as(
        build(
            to,
            Some(&active.package_digest),
            &target_fingerprint,
            PackageMigrationPlanInput::SuccessorFromBaseline {
                prior_baseline: Box::new(predecessor.migration_baseline().clone()),
            },
        ),
        context(),
        successor_release,
    );
    SuccessorOfOwnRelease {
        database,
        initial: package,
        predecessor,
        active,
        successor,
    }
}

/// Gives the first compiled row policy another marker, and returns the policy
/// as a report names it.
async fn outdate_a_row_policy(database: &TestDatabase, package: &VerifiedPackage) -> String {
    let (table, policy) = package
        .registry()
        .ddl()
        .tables
        .iter()
        .find_map(|table| Some((&table.physical_name, &table.policies.first()?.name)))
        .expect("the package has a row policy");
    database
        .admin
        .batch_execute(&format!(
            "COMMENT ON POLICY \"{policy}\" ON registry_data.\"{table}\" IS 'breg/policy/v1/other'"
        ))
        .await
        .expect("the administrator changes the marker");
    format!("registry_data.{table}.{policy}")
}

/// An activation of the active package gives back a lost runtime grant. What
/// startup refuses the database for beside that grant stays, so the plan and
/// the report name it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_an_apply_that_gives_back_a_grant_names_what_it_does_not_change() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let runtime = database.runtime_role.as_str();
    let table = first_model_table(&database).await;
    let planned = || async {
        plan_verified_package(ApplyVerifiedPackageRequest::plan(
            &database.migration_config,
            &package,
            deployment(),
            ApplyPrecondition::RoleChange { current: &initial },
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            timeouts(),
        ))
        .await
        .expect("a lost grant plans as an activation")
    };
    database
        .admin
        .batch_execute(&format!("REVOKE SELECT ON {table} FROM {runtime}"))
        .await
        .expect("the administrator takes a grant away");
    let alone = planned().await;
    assert_eq!(alone.activation, PlannedActivation::RoleChange);
    assert_eq!(alone.active_catalog_finding, None);

    let live = live_database_oid(&database).await;
    let foreign_claim =
        "UPDATE registry_internal.registry_state SET database_oid = 1 WHERE singleton";
    let role = format!("`ALTER ROLE {runtime} NOBYPASSRLS`");
    let adopt = ADOPT_A_COPY.to_owned();
    for (change, restore, expected) in [
        (
            format!("ALTER ROLE {runtime} BYPASSRLS"),
            String::new(),
            vec![role.clone()],
        ),
        (
            foreign_claim.to_owned(),
            format!("ALTER ROLE {runtime} NOBYPASSRLS"),
            vec![adopt.clone(), role],
        ),
    ] {
        database
            .admin
            .batch_execute(&change)
            .await
            .unwrap_or_else(|error| panic!("the administrator runs {change}: {error}"));
        let before = plan_durable_state(&database).await;
        let planned = planned().await;
        assert_eq!(planned.activation, PlannedActivation::RoleChange);
        let finding = planned
            .active_catalog_finding
            .unwrap_or_else(|| panic!("the plan names the finding of {change}"));
        for expected in expected {
            assert!(finding.contains(&expected), "{finding}");
        }
        assert_eq!(plan_durable_state(&database).await, before, "{change}");
        database
            .admin
            .batch_execute(&restore)
            .await
            .unwrap_or_else(|error| panic!("the administrator runs {restore}: {error}"));
    }

    // The claim still names another database. A changed catalog beside it is
    // refused before the activation begins, and plan names all of it.
    let column = format!("ALTER TABLE {table} ADD COLUMN foreign_column integer");
    database
        .admin
        .batch_execute(&column)
        .await
        .expect("the administrator adds a column");
    let before = plan_durable_state(&database).await;
    let audited = database.activation_audit_entries().len();
    let named = planned().await;
    assert_eq!(named.activation, PlannedActivation::AlreadyActive);
    let named = named.active_catalog_finding.expect("the plan names them");
    for expected in ["find out who changed the database", "lost a grant", &adopt] {
        assert!(named.contains(expected), "{named}");
    }
    assert_eq!(
        apply(
            &database,
            &package,
            ApplyPrecondition::RoleChange { current: &initial },
        )
        .await
        .expect_err("the activation could not finish over this catalog"),
        MigrationError::ActivePackageNotServable(named)
    );
    assert_eq!(plan_durable_state(&database).await, before);
    assert_eq!(database.activation_audit_entries().len(), audited);
    database
        .admin
        .batch_execute(&format!("ALTER TABLE {table} DROP COLUMN foreign_column"))
        .await
        .expect("the administrator drops the column");

    let ApplyOutcome::Activated(applied) = apply_verified_package_with_report(request(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &initial },
    ))
    .await
    .expect("the activation gives the grant back") else {
        panic!("giving a grant back is an activation");
    };
    let finding = applied.finding.expect("the report names the claim");
    assert!(finding.contains(ADOPT_A_COPY), "{finding}");
    assert_eq!(
        apply(
            &database,
            &package,
            ApplyPrecondition::RoleChange {
                current: &applied.identity
            },
        )
        .await
        .expect_err("the grants are back and the claim is not"),
        MigrationError::ActivePackageNotServable(finding)
    );
    database
        .admin
        .batch_execute(&format!(
            "UPDATE registry_internal.registry_state SET database_oid = {live} WHERE singleton"
        ))
        .await
        .expect("the administrator corrects the claim");
    assert_eq!(
        apply(
            &database,
            &package,
            ApplyPrecondition::RoleChange {
                current: &applied.identity
            },
        )
        .await
        .expect("the database is at the target"),
        applied.identity
    );
    database.cleanup().await;
}

/// An activation that gives a grant back installs the engine's own objects
/// again and records a claim the database never had. So neither the plan nor
/// the report asks a person to repair such an object or to adopt the database.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_the_report_of_an_activation_names_no_step_the_activation_took() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let runtime = database.runtime_role.as_str();
    let table = first_model_table(&database).await;
    database
        .admin
        .batch_execute(&format!(
            "REVOKE SELECT ON {table} FROM {runtime};
             DROP TABLE registry_internal.registry_record_timer_control;
             UPDATE registry_internal.registry_state
                SET system_identifier = NULL, database_oid = NULL,
                    claimed_at = NULL, epoch = 0
              WHERE singleton"
        ))
        .await
        .expect("the administrator takes a grant, an engine table and the claim away");
    let planned = plan(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &initial },
        false,
    )
    .await
    .expect("the active package plans");
    assert_eq!(planned.activation, PlannedActivation::RoleChange);
    assert_eq!(planned.active_catalog_finding, None);
    let ApplyOutcome::Activated(applied) = apply_verified_package_with_report(request(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &initial },
    ))
    .await
    .expect("the activation installs all of it") else {
        panic!("giving a grant back is an activation");
    };
    assert_eq!(applied.finding, None);
    assert_eq!(
        apply(
            &database,
            &package,
            ApplyPrecondition::RoleChange {
                current: &applied.identity
            },
        )
        .await
        .expect("the database is at the target"),
        applied.identity
    );
    database.cleanup().await;
}

/// The release that built the active package gives its lost grant back. A
/// successor package of this release needs that grant first, so a finding
/// that asks for one names that step before it. A changed definition beside
/// the lost grant asks who changed the database.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_lost_grant_of_another_releases_package_names_that_release() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let prepared = prepare_package(build_request(
        Variant::Base,
        None,
        &fingerprint,
        PackageMigrationPlanInput::InitialCompiledDdl,
    ))
    .expect("initial package prepares");
    let package = publish_and_load_as(prepared, local_context(), Some("0.0.1"));
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let runtime = database.runtime_role.as_str();
    let table = first_model_table(&database).await;
    database
        .admin
        .batch_execute(&format!("REVOKE SELECT ON {table} FROM {runtime}"))
        .await
        .expect("the administrator takes a grant away");
    let column = format!("ALTER TABLE {table} ADD COLUMN foreign_column integer");
    let without = format!("ALTER TABLE {table} DROP COLUMN foreign_column");
    for (change, restore, last) in [
        (column, without, "find out who changed the database"),
        (String::new(), String::new(), "successor package"),
    ] {
        database
            .admin
            .batch_execute(&change)
            .await
            .expect("the administrator changes the catalog");
        if change.is_empty() {
            outdate_a_row_policy(&database, &package).await;
        }
        let role_change = ApplyPrecondition::RoleChange { current: &initial };
        let planned = plan(&database, &package, role_change, false)
            .await
            .expect("the active package plans");
        assert_eq!(planned.activation, PlannedActivation::AlreadyActive);
        let finding = planned.active_catalog_finding.expect("the plan names it");
        let steps = [
            "undo that first",
            "run `bregctl apply` with the release that built this package",
            last,
        ]
        .map(|step| finding.find(step).unwrap_or_else(|| panic!("{finding}")));
        assert!(steps.is_sorted(), "{finding}");
        database
            .admin
            .batch_execute(&restore)
            .await
            .expect("the administrator restores the catalog");
    }
    database.cleanup().await;
}

/// While the grants are given back for the comparison, another session's lock
/// is a wait that ran out and no finding about the database. A missing object
/// is a finding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_lock_held_while_the_grants_are_compared_is_no_finding() {
    let (mut database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let runtime = database.runtime_role.as_str().to_owned();
    // Installing this policy again needs the table for itself.
    let policy = outdate_a_row_policy(&database, &package).await;
    let (table, _) = policy.rsplit_once('.').expect("a qualified name");
    database
        .admin
        .batch_execute(&format!("REVOKE SELECT ON {table} FROM {runtime}"))
        .await
        .expect("the administrator takes a grant away");
    let lock = database.admin.transaction().await.expect("a transaction");
    lock.batch_execute(&format!("LOCK TABLE {table} IN ACCESS SHARE MODE"))
        .await
        .expect("another session reads the table");
    let migration_config = database.migration_config.clone();
    let refused = plan_verified_package(ApplyVerifiedPackageRequest::plan(
        &migration_config,
        &package,
        deployment(),
        ApplyPrecondition::RoleChange { current: &initial },
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        timeouts(),
    ))
    .await;
    lock.rollback().await.expect("the other session ends");
    assert_eq!(refused, Err(MigrationError::DatabaseUnavailable));

    database
        .admin
        .batch_execute(&format!("DROP TABLE {table} CASCADE"))
        .await
        .expect("the administrator drops a table");
    let role_change = ApplyPrecondition::RoleChange { current: &initial };
    let planned = plan(&database, &package, role_change, false)
        .await
        .expect("the active package plans");
    assert_eq!(planned.activation, PlannedActivation::AlreadyActive);
    let finding = planned.active_catalog_finding.expect("the table is gone");
    assert!(finding.contains("changed the database"), "{finding}");
    database.cleanup().await;
}

/// Every activation of the active package names the outdated row policies it
/// installs, in the plan, the report and the audit entries, also when they are
/// not all that differs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_an_activation_for_another_reason_names_the_row_policies_it_installs() {
    let (database, package) = initial_package_database().await;
    let mut current = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let runtime = database.runtime_role.as_str();
    let table = first_model_table(&database).await;
    for (change, single_role) in [
        (format!("REVOKE SELECT ON {table} FROM {runtime}"), false),
        (String::new(), true),
    ] {
        let policy = outdate_a_row_policy(&database, &package).await;
        database
            .admin
            .batch_execute(&change)
            .await
            .expect("the administrator takes a grant away");
        let precondition = ApplyPrecondition::RoleChange { current: &current };
        let planned = plan(&database, &package, precondition, single_role)
            .await
            .expect("the active package plans");
        assert_eq!(planned.activation, PlannedActivation::RoleChange);
        assert_eq!(planned.repaired_row_policies, std::slice::from_ref(&policy));
        assert!(!planned.only_row_policies);
        let role = if single_role {
            &database.migration_role
        } else {
            &database.runtime_role
        };
        let before = database.activation_audit_entries().len();
        let ApplyOutcome::Activated(applied) =
            apply_verified_package_with_report(ApplyVerifiedPackageRequest::new(
                &database.migration_config,
                &package,
                deployment(),
                ApplyPrecondition::RoleChange { current: &current },
                ApplyRoles::new(&database.migration_role, role),
                timeouts(),
                database.activation_audit(),
            ))
            .await
            .expect("the active package activates again")
        else {
            panic!("a lost grant and other roles are activations");
        };
        assert_eq!(applied.repaired_row_policies, std::slice::from_ref(&policy));
        assert!(!applied.only_row_policies);
        assert_eq!(applied.finding, None);
        let entries = database.activation_audit_entries();
        assert_eq!(entries.len(), before + 2);
        for entry in &entries[before..] {
            assert_eq!(
                entry["record"]["repairedRowPolicies"],
                serde_json::json!([policy])
            );
        }
        current = applied.identity;
    }
    database.cleanup().await;
}

/// Threat: a split-role runtime role that owns a registry table can add a
/// deferred constraint trigger that runs as the migration role when an apply
/// commits and writes the activation ledger. Enforcement: split apply refuses
/// that ownership before the registry enters maintenance, naming one
/// ownership change for each registry object the runtime role owns, so the
/// fix leaves the runtime role's objects outside the registry schemas alone,
/// and then the apply that reissues the runtime grants the change strips.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_split_apply_refuses_a_runtime_role_that_owns_a_model_table() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let table = first_model_table(&database).await;
    let runtime = database.runtime_role.as_str();
    let migration = database.migration_role.as_str();
    database
        .admin
        .batch_execute(&format!(
            "ALTER TABLE {table} OWNER TO {runtime};
             CREATE SCHEMA neighbour AUTHORIZATION {runtime};
             CREATE TABLE neighbour.rows (id integer);
             CREATE FUNCTION neighbour.helper() RETURNS integer LANGUAGE sql AS 'SELECT 1';
             ALTER TABLE neighbour.rows OWNER TO {runtime};
             ALTER FUNCTION neighbour.helper() OWNER TO {runtime}"
        ))
        .await
        .expect("the administrator hands registry and neighbouring objects to the runtime role");
    let before = split_refusal_state(&database).await;

    let refusal = apply(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &initial },
    )
    .await
    .expect_err("a runtime role that owns a model table is refused");
    let MigrationError::RuntimeWriteAuthority(finding) = refusal else {
        panic!("ownership is named as runtime write authority: {refusal:?}");
    };
    let message = finding.to_string();
    let statements = named_ownership_changes(&message);
    assert_eq!(
        statements,
        [format!("ALTER TABLE {table} OWNER TO {migration}")],
        "{message}"
    );
    assert!(!message.contains("REASSIGN"), "{message}");
    assert!(
        message.ends_with("then `bregctl apply --package DIR` to reissue the runtime grants"),
        "{message}"
    );
    assert_eq!(split_refusal_state(&database).await, before);

    for statement in &statements {
        database
            .admin
            .batch_execute(statement)
            .await
            .unwrap_or_else(|error| panic!("the administrator runs {statement}: {error}"));
    }
    let neighbours: Vec<(String, String)> = database
        .admin
        .query(
            "SELECT 'SCHEMA neighbour', pg_catalog.pg_get_userbyid(n.nspowner)::text
               FROM pg_catalog.pg_namespace n WHERE n.nspname = 'neighbour'
             UNION ALL
             SELECT 'TABLE neighbour.rows', pg_catalog.pg_get_userbyid(c.relowner)::text
               FROM pg_catalog.pg_class c WHERE c.oid = 'neighbour.rows'::regclass
             UNION ALL
             SELECT 'FUNCTION neighbour.helper()', pg_catalog.pg_get_userbyid(p.proowner)::text
               FROM pg_catalog.pg_proc p WHERE p.oid = 'neighbour.helper()'::regprocedure
             ORDER BY 1",
            &[],
        )
        .await
        .expect("the neighbouring owners read")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        neighbours,
        [
            ("FUNCTION neighbour.helper()".to_owned(), runtime.to_owned()),
            ("SCHEMA neighbour".to_owned(), runtime.to_owned()),
            ("TABLE neighbour.rows".to_owned(), runtime.to_owned()),
        ],
        "the named fix leaves objects outside the registry schemas with their owner"
    );
    let reissued = apply(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &initial },
    )
    .await
    .expect("the apply after the ownership changes reissues the runtime grants");
    assert_ne!(reissued.activation_id, initial.activation_id);
    assert_eq!(
        apply(
            &database,
            &package,
            ApplyPrecondition::RoleChange { current: &reissued },
        )
        .await
        .expect("the reissued grants leave nothing to activate"),
        reissued
    );
    database.cleanup().await;
}

/// Threat: a split-role runtime role that owns any kind of registry object
/// keeps write authority until every one of them moves to the migration role.
/// Enforcement: the refusal names, in an order an administrator can run as
/// written, the ownership change PostgreSQL accepts for each kind, with each
/// overload named by its identity arguments.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_split_apply_names_an_ownership_change_for_every_kind_of_owned_object() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let runtime = database.runtime_role.as_str();
    let migration = database.migration_role.as_str();
    database
        .admin
        .batch_execute(&format!(
            "CREATE FUNCTION registry_data.foreign_helper() RETURNS integer
                 LANGUAGE sql AS 'SELECT 1';
             CREATE FUNCTION registry_data.foreign_helper(amount integer) RETURNS integer
                 LANGUAGE sql AS 'SELECT amount';
             CREATE PROCEDURE registry_data.foreign_procedure(amount integer)
                 LANGUAGE sql AS 'SELECT amount';
             CREATE AGGREGATE registry_data.foreign_count(*)
                 (SFUNC = int8inc, STYPE = int8, INITCOND = '0');
             CREATE AGGREGATE registry_data.foreign_percentile(
                     double precision ORDER BY anyelement)
                 (SFUNC = ordered_set_transition, STYPE = internal,
                  FINALFUNC = percentile_disc_final, FINALFUNC_EXTRA);
             CREATE TABLE registry_data.foreign_rows (id integer GENERATED ALWAYS AS IDENTITY);
             CREATE VIEW registry_data.foreign_view AS SELECT 1 AS id;
             CREATE MATERIALIZED VIEW registry_data.foreign_snapshot AS SELECT 1 AS id;
             CREATE SEQUENCE registry_data.foreign_counter;
             CREATE TYPE registry_data.foreign_pair AS (left_value integer, right_value integer);
             CREATE FOREIGN DATA WRAPPER foreign_wrapper;
             CREATE SERVER foreign_server FOREIGN DATA WRAPPER foreign_wrapper;
             CREATE FOREIGN TABLE registry_data.foreign_remote (id integer)
                 SERVER foreign_server;
             ALTER FUNCTION registry_data.foreign_helper() OWNER TO {runtime};
             ALTER FUNCTION registry_data.foreign_helper(integer) OWNER TO {runtime};
             ALTER PROCEDURE registry_data.foreign_procedure(integer) OWNER TO {runtime};
             ALTER AGGREGATE registry_data.foreign_count(*) OWNER TO {runtime};
             ALTER AGGREGATE registry_data.foreign_percentile(
                 double precision ORDER BY anyelement) OWNER TO {runtime};
             ALTER TABLE registry_data.foreign_rows OWNER TO {runtime};
             ALTER VIEW registry_data.foreign_view OWNER TO {runtime};
             ALTER MATERIALIZED VIEW registry_data.foreign_snapshot OWNER TO {runtime};
             ALTER SEQUENCE registry_data.foreign_counter OWNER TO {runtime};
             ALTER TYPE registry_data.foreign_pair OWNER TO {runtime};
             ALTER FOREIGN TABLE registry_data.foreign_remote OWNER TO {runtime}"
        ))
        .await
        .expect("the administrator hands one object of every kind to the runtime role");
    let before = split_refusal_state(&database).await;

    let refusal = apply(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &initial },
    )
    .await
    .expect_err("a runtime role that owns registry objects is refused");
    let MigrationError::RuntimeWriteAuthority(finding) = refusal else {
        panic!("ownership is named as runtime write authority: {refusal:?}");
    };
    let message = finding.to_string();
    let statements = named_ownership_changes(&message);
    let expected = [
        "TYPE registry_data.foreign_pair",
        "FOREIGN TABLE registry_data.foreign_remote",
        "TABLE registry_data.foreign_rows",
        "MATERIALIZED VIEW registry_data.foreign_snapshot",
        "VIEW registry_data.foreign_view",
        "SEQUENCE registry_data.foreign_counter",
        // The identity sequence follows its table, so its own statement
        // changes nothing once the table's has run.
        "SEQUENCE registry_data.foreign_rows_id_seq",
        "AGGREGATE registry_data.foreign_count(*)",
        "ROUTINE registry_data.foreign_helper()",
        "ROUTINE registry_data.foreign_helper(amount integer)",
        "AGGREGATE registry_data.foreign_percentile(double precision ORDER BY anyelement)",
        "ROUTINE registry_data.foreign_procedure(IN amount integer)",
    ]
    .map(|object| format!("ALTER {object} OWNER TO {migration}"));
    assert_eq!(statements, expected, "{message}");
    assert_eq!(split_refusal_state(&database).await, before);

    // Apply refuses a managed schema the migration role does not own before
    // it reads runtime write authority, so the finding startup reads for an
    // owned schema is read directly: the schema comes ahead of its objects.
    database
        .admin
        .batch_execute(&format!("ALTER SCHEMA registry_data OWNER TO {runtime}"))
        .await
        .expect("the administrator hands the registry schema to the runtime role");
    let statements: Vec<String> =
        std::iter::once(format!("ALTER SCHEMA registry_data OWNER TO {migration}"))
            .chain(expected)
            .collect();
    assert_eq!(
        find_runtime_write_authority_for_test(
            &database.admin,
            &database.migration_role,
            &database.runtime_role,
        )
        .await
        .expect("the runtime write authority reads"),
        Some(RuntimeWriteAuthority::Owner {
            runtime: runtime.to_owned(),
            statements: statements.clone(),
        })
    );

    for statement in &statements {
        database
            .admin
            .batch_execute(statement)
            .await
            .unwrap_or_else(|error| panic!("the administrator runs {statement}: {error}"));
    }
    assert_eq!(
        find_runtime_write_authority_for_test(
            &database.admin,
            &database.migration_role,
            &database.runtime_role,
        )
        .await
        .expect("the runtime write authority reads"),
        None,
        "the named statements remove every ownership"
    );
    database
        .admin
        .batch_execute(
            "DROP AGGREGATE registry_data.foreign_count(*);
             DROP AGGREGATE registry_data.foreign_percentile(
                 double precision ORDER BY anyelement);
             DROP FUNCTION registry_data.foreign_helper();
             DROP FUNCTION registry_data.foreign_helper(integer);
             DROP PROCEDURE registry_data.foreign_procedure(integer);
             DROP TABLE registry_data.foreign_rows;
             DROP VIEW registry_data.foreign_view;
             DROP MATERIALIZED VIEW registry_data.foreign_snapshot;
             DROP SEQUENCE registry_data.foreign_counter;
             DROP TYPE registry_data.foreign_pair;
             DROP FOREIGN TABLE registry_data.foreign_remote;
             DROP SERVER foreign_server;
             DROP FOREIGN DATA WRAPPER foreign_wrapper",
        )
        .await
        .expect("the administrator drops the foreign objects");
    let reissued = apply(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &initial },
    )
    .await
    .expect("the apply after the ownership changes reissues the runtime grants");
    assert_ne!(reissued.activation_id, initial.activation_id);
    assert_eq!(
        apply(
            &database,
            &package,
            ApplyPrecondition::RoleChange { current: &reissued },
        )
        .await
        .expect("the reissued grants leave nothing to activate"),
        reissued
    );
    database.cleanup().await;
}

/// Threat: a split-role runtime role that may create objects in a registry
/// schema can add objects apply then runs beside. Enforcement: split apply
/// refuses CREATE on a registry schema whether the runtime role or PUBLIC
/// holds it, naming the exact revoke.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_split_apply_refuses_a_runtime_role_that_holds_schema_create() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let runtime = database.runtime_role.as_str();
    let before = split_refusal_state(&database).await;

    for (grantee, fix) in [
        (
            runtime.to_owned(),
            format!("`REVOKE CREATE ON SCHEMA registry_data FROM {runtime}`"),
        ),
        (
            "PUBLIC".to_owned(),
            "`REVOKE CREATE ON SCHEMA registry_data FROM PUBLIC`".to_owned(),
        ),
    ] {
        database
            .admin
            .batch_execute(&format!(
                "GRANT CREATE ON SCHEMA registry_data TO {grantee}"
            ))
            .await
            .expect("the administrator grants schema CREATE");
        let refusal = apply(
            &database,
            &package,
            ApplyPrecondition::RoleChange { current: &initial },
        )
        .await
        .expect_err("schema CREATE is refused");
        let MigrationError::RuntimeWriteAuthority(finding) = refusal else {
            panic!("schema CREATE is named as runtime write authority: {refusal:?}");
        };
        let message = finding.to_string();
        assert!(message.contains(&fix), "{message}");
        assert!(
            message.ends_with("then rerun the refused command"),
            "{message}"
        );
        assert_eq!(split_refusal_state(&database).await, before);
        database
            .admin
            .batch_execute(&format!(
                "REVOKE CREATE ON SCHEMA registry_data FROM {grantee}"
            ))
            .await
            .expect("the administrator runs the named revoke");
    }
    assert_eq!(
        apply(
            &database,
            &package,
            ApplyPrecondition::RoleChange { current: &initial },
        )
        .await
        .expect("the named revokes leave nothing to activate"),
        initial
    );
    database.cleanup().await;
}

/// Each remaining way a split-role runtime role could write the activation
/// ledger or the registry state is refused by split apply before maintenance,
/// naming the one statement that removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_split_apply_names_the_fix_for_every_runtime_write_authority() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let table = first_model_table(&database).await;
    let runtime = database.runtime_role.as_str();
    let migration = database.migration_role.as_str();
    let intruder = database.intruder_role.as_str();
    let before = split_refusal_state(&database).await;

    let cases = [
        (
            format!("ALTER ROLE {runtime} SUPERUSER"),
            format!("ALTER ROLE {runtime} NOSUPERUSER"),
            format!("`ALTER ROLE {runtime} NOSUPERUSER`, then rerun the refused command"),
        ),
        (
            format!("GRANT {migration} TO {runtime}"),
            format!("REVOKE {migration} FROM {runtime}"),
            format!("`REVOKE {migration} FROM {runtime}`, then rerun the refused command"),
        ),
        (
            format!("ALTER ROLE {intruder} SUPERUSER; GRANT {intruder} TO {runtime}"),
            format!("REVOKE {intruder} FROM {runtime}; ALTER ROLE {intruder} NOSUPERUSER"),
            format!("`REVOKE {intruder} FROM {runtime}`, then rerun the refused command"),
        ),
        (
            format!("GRANT pg_write_all_data TO {runtime}"),
            format!("REVOKE pg_write_all_data FROM {runtime}"),
            format!("`REVOKE pg_write_all_data FROM {runtime}`, then rerun the refused command"),
        ),
        (
            format!(
                "CREATE FUNCTION registry_data.foreign_helper() RETURNS integer \
                 LANGUAGE sql AS 'SELECT 1'; \
                 ALTER FUNCTION registry_data.foreign_helper() OWNER TO {runtime}"
            ),
            format!(
                "ALTER ROUTINE registry_data.foreign_helper() OWNER TO {migration}; \
                 DROP FUNCTION registry_data.foreign_helper()"
            ),
            format!(
                "run `ALTER ROUTINE registry_data.foreign_helper() OWNER TO {migration}` as a \
                 database administrator, then `bregctl apply --package DIR` to reissue the \
                 runtime grants"
            ),
        ),
        (
            format!("ALTER TABLE {table} OWNER TO {intruder}; GRANT {intruder} TO {runtime}"),
            format!("REVOKE {intruder} FROM {runtime}; ALTER TABLE {table} OWNER TO {migration}"),
            format!("`REVOKE {intruder} FROM {runtime}`, then rerun the refused command"),
        ),
        (
            format!("GRANT INSERT ON registry_internal.registry_migrations TO {runtime}"),
            format!("REVOKE INSERT ON registry_internal.registry_migrations FROM {runtime}"),
            format!(
                "`REVOKE INSERT ON TABLE registry_internal.registry_migrations FROM {runtime}`, \
                 then rerun the refused command"
            ),
        ),
        (
            "GRANT UPDATE ON registry_internal.registry_state TO PUBLIC".to_owned(),
            "REVOKE UPDATE ON registry_internal.registry_state FROM PUBLIC".to_owned(),
            "`REVOKE UPDATE ON TABLE registry_internal.registry_state FROM PUBLIC`, then rerun \
             the refused command"
                .to_owned(),
        ),
        (
            format!(
                "GRANT UPDATE (maintenance_status) ON registry_internal.registry_state TO {runtime}"
            ),
            format!(
                "REVOKE UPDATE (maintenance_status) ON registry_internal.registry_state \
                 FROM {runtime}"
            ),
            format!(
                "`REVOKE UPDATE (maintenance_status) ON TABLE registry_internal.registry_state \
                 FROM {runtime}`, then rerun the refused command"
            ),
        ),
        (
            format!("GRANT TRIGGER ON {table} TO {runtime}"),
            format!("REVOKE TRIGGER ON {table} FROM {runtime}"),
            format!(
                "`REVOKE TRIGGER ON TABLE {table} FROM {runtime}`, then rerun the refused command"
            ),
        ),
        (
            format!(
                "CREATE TABLE registry_data.foreign_partitioned (id integer) \
                 PARTITION BY RANGE (id); \
                 GRANT TRIGGER ON registry_data.foreign_partitioned TO {runtime}"
            ),
            "DROP TABLE registry_data.foreign_partitioned".to_owned(),
            format!(
                "`REVOKE TRIGGER ON TABLE registry_data.foreign_partitioned FROM {runtime}`, \
                 then rerun the refused command"
            ),
        ),
        (
            format!(
                "CREATE FOREIGN DATA WRAPPER foreign_wrapper; \
                 CREATE SERVER foreign_server FOREIGN DATA WRAPPER foreign_wrapper; \
                 CREATE FOREIGN TABLE registry_data.foreign_rows (id integer) \
                 SERVER foreign_server; \
                 GRANT TRIGGER ON registry_data.foreign_rows TO {runtime}"
            ),
            "DROP FOREIGN TABLE registry_data.foreign_rows; \
             DROP SERVER foreign_server; DROP FOREIGN DATA WRAPPER foreign_wrapper"
                .to_owned(),
            format!(
                "`REVOKE TRIGGER ON TABLE registry_data.foreign_rows FROM {runtime}`, \
                 then rerun the refused command"
            ),
        ),
        (
            format!(
                "CREATE FUNCTION public.foreign_trigger() RETURNS trigger LANGUAGE plpgsql \
                 AS 'BEGIN RETURN NEW; END'; \
                 CREATE TRIGGER foreign_trigger BEFORE INSERT ON {table} \
                 FOR EACH ROW EXECUTE FUNCTION public.foreign_trigger()"
            ),
            format!(
                "DROP TRIGGER foreign_trigger ON {table}; DROP FUNCTION public.foreign_trigger()"
            ),
            format!("`DROP TRIGGER foreign_trigger ON {table}`, then rerun the refused command"),
        ),
    ];
    for (grant, undo, fix) in cases {
        database
            .admin
            .batch_execute(&grant)
            .await
            .unwrap_or_else(|error| panic!("the administrator runs {grant}: {error}"));
        let refusal = apply(
            &database,
            &package,
            ApplyPrecondition::RoleChange { current: &initial },
        )
        .await
        .expect_err("runtime write authority is refused");
        let MigrationError::RuntimeWriteAuthority(finding) = refusal else {
            panic!("{grant} is named as runtime write authority: {refusal:?}");
        };
        let message = finding.to_string();
        assert!(message.ends_with(&fix), "{grant}: {message}");
        assert_eq!(split_refusal_state(&database).await, before, "{grant}");
        database
            .admin
            .batch_execute(&undo)
            .await
            .unwrap_or_else(|error| panic!("the administrator runs {undo}: {error}"));
    }
    database.cleanup().await;
}

/// The ownership changes an owned-object refusal names, in the order it names
/// them.
fn named_ownership_changes(message: &str) -> Vec<String> {
    let (_, named) = message
        .split_once("run `")
        .unwrap_or_else(|| panic!("the refusal names statements: {message}"));
    let (statements, _) = named
        .split_once("` as a database administrator")
        .unwrap_or_else(|| panic!("the refusal names who runs them: {message}"));
    statements.split("; ").map(str::to_owned).collect()
}

/// One registry model table, schema-qualified as a fix names it.
async fn first_model_table(database: &TestDatabase) -> String {
    database
        .admin
        .query_one(
            "SELECT format('%I.%I', schemaname, tablename)
             FROM pg_catalog.pg_tables
             WHERE schemaname = 'registry_data'
             ORDER BY tablename
             LIMIT 1",
            &[],
        )
        .await
        .expect("the registry has a model table")
        .get(0)
}

/// What a refused split apply must leave as it was: the ledger rows and the
/// maintenance state.
async fn split_refusal_state(database: &TestDatabase) -> (i64, String) {
    let row = database
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM registry_internal.registry_migrations),
                    (SELECT maintenance_status FROM registry_internal.registry_state
                      WHERE singleton)",
            &[],
        )
        .await
        .expect("the ledger and state read");
    (row.get(0), row.get(1))
}

/// A registry whose state row records no claim, as one upgraded from a release
/// before the claim does, is claimed by its next activation, so an in-place
/// upgrade starts without an operator adopting the database.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_an_activation_records_the_claim_a_database_has_never_recorded() {
    let (database, active, _, package) = successor_over_an_open_import_authority().await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
                SET system_identifier = NULL, database_oid = NULL,
                    claimed_at = NULL, epoch = 0
              WHERE singleton",
            &[],
        )
        .await
        .expect("the administrator removes the claim");
    apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the successor activates");
    assert_eq!(
        recorded_claim(&database).await,
        (Some(live_database_oid(&database).await), 1),
        "the activation records the database it ran in as the claim"
    );
}

/// A claim that names another database is kept by every activation: a
/// restored copy stays a copy until an operator adopts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_an_activation_keeps_a_claim_that_names_another_database() {
    let (database, active, _, package) = successor_over_an_open_import_authority().await;
    let claimed = read_activation_status(
        &database.migration_config,
        &database.migration_role,
        timeouts(),
    )
    .await
    .expect("status answers")
    .expect("the database records an activation");
    assert!(
        claimed.instance_claim_matches,
        "the claim names the database status reached"
    );
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
                SET database_oid = 1, epoch = 3
              WHERE singleton",
            &[],
        )
        .await
        .expect("the administrator points the claim at another database");
    let successor = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the successor activates");
    assert_eq!(
        recorded_claim(&database).await,
        (Some(1), 3),
        "the activation leaves the recorded claim in place"
    );
    // The deployment operator reads this status from a restored copy before
    // it adopts the copy, so the report answers whatever the claim names and
    // says that the copy must be adopted before it serves.
    let status = read_activation_status(
        &database.migration_config,
        &database.migration_role,
        timeouts(),
    )
    .await
    .expect("status answers while the claim names another database")
    .expect("the database records an activation");
    assert_eq!(status.identity, successor);
    assert_eq!(status.maintenance_status, "ready");
    assert!(
        !status.instance_claim_matches,
        "status reports that the claim names another database"
    );
}

/// Threat: a database whose registry state this release does not recognise,
/// such as one a release before the activation ledger installed, could be
/// served, applied over, planned, or read as though the ledger recorded it.
/// Enforcement: the kernel state-shape check refuses it before any read,
/// plan, or apply touches it, with one generic refusal, and nothing changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_an_unrecognised_registry_state_is_refused_and_changes_nothing() {
    let (database, package) = initial_package_database().await;
    let current = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates");
    downgrade_to_pre_ledger_kernel(&database).await;
    let tables = model_table_oids(&database).await;
    let audit = database.activation_audit_entries().len();

    assert_eq!(
        recorded_state(&database, &package)
            .await
            .expect_err("the recorded state is refused"),
        MigrationError::UnrecognizedDatabase
    );
    assert_eq!(
        read_activation_status(
            &database.migration_config,
            &database.migration_role,
            timeouts()
        )
        .await
        .expect_err("status is refused"),
        MigrationError::UnrecognizedDatabase
    );
    assert_eq!(
        plan(
            &database,
            &package,
            ApplyPrecondition::InitialActivation,
            false
        )
        .await
        .expect_err("a plan is refused"),
        MigrationError::UnrecognizedDatabase
    );
    assert_eq!(
        apply(&database, &package, ApplyPrecondition::InitialActivation)
            .await
            .expect_err("an initial activation is refused"),
        MigrationError::UnrecognizedDatabase
    );
    let role_change = ApplyPrecondition::RoleChange { current: &current };
    assert_eq!(
        plan(&database, &package, role_change, true)
            .await
            .expect_err("a role change is refused"),
        MigrationError::UnrecognizedDatabase
    );

    assert_pre_ledger_kernel(&database).await;
    assert_eq!(model_table_oids(&database).await, tables);
    assert_eq!(database.activation_audit_entries().len(), audit);
    database.cleanup().await;
}

/// Threat: an operator previewing an activation could change the database
/// the preview describes, or be told an activation would pass that apply
/// refuses. Enforcement: a plan runs apply's own checks inside transactions
/// it rolls back and never opens the activation audit, so every activation
/// kind reports what apply would do and the ledger, the maintenance state,
/// the catalog, and the audit are unchanged afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_plan_reports_each_pending_activation_and_writes_nothing() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");
    let base = compile_variant(Variant::Base);
    let initial_fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &initial_fingerprint);

    let first = plan(
        &database,
        &initial,
        ApplyPrecondition::InitialActivation,
        false,
    )
    .await
    .expect("the first package plans");
    assert_eq!(first.activation, PlannedActivation::Initial);
    assert!(first.activation.is_pending());
    assert_eq!(first.role_mode, "split");
    assert_eq!(first.resumes_activation_id, None);
    assert!(first.checks.contains(&"uninitialized-database"));
    assert_eq!(
        registry_state_table(&database).await,
        None,
        "planning the first package installs nothing"
    );
    assert!(database.activation_audit_entries().is_empty());

    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("the planned first package activates");
    let before = plan_durable_state(&database).await;

    let unchanged = plan(
        &database,
        &initial,
        ApplyPrecondition::RoleChange { current: &active },
        false,
    )
    .await
    .expect("the active package plans");
    assert_eq!(unchanged.activation, PlannedActivation::AlreadyActive);
    assert!(!unchanged.activation.is_pending());
    assert_eq!(unchanged.active_catalog_finding, None);

    // An apply that stopped part way leaves the database in maintenance,
    // which startup refuses to serve. The plan of the active package says so
    // instead of reporting nothing to do.
    database
        .admin
        .batch_execute(
            "UPDATE registry_internal.registry_state SET maintenance_status = 'failed', \
             maintenance_target_package_digest = 'sha256:0000000000000000000000000000000000000000000000000000000000000000' \
             WHERE singleton",
        )
        .await
        .expect("the test leaves the database in maintenance");
    let in_maintenance = plan(
        &database,
        &initial,
        ApplyPrecondition::RoleChange { current: &active },
        false,
    )
    .await
    .expect("the active package plans while the database is in maintenance");
    assert_eq!(in_maintenance.activation, PlannedActivation::AlreadyActive);
    assert!(
        in_maintenance
            .active_catalog_finding
            .as_deref()
            .is_some_and(|finding| finding.contains("maintenance")
                && finding.contains(
                    "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                )
                && finding.contains("bregctl migration reconcile")),
        "{:?}",
        in_maintenance.active_catalog_finding
    );
    database
        .admin
        .batch_execute(
            "UPDATE registry_internal.registry_state SET maintenance_status = 'ready', \
             maintenance_target_package_digest = NULL WHERE singleton",
        )
        .await
        .expect("the test restores the ready state");

    // An apply of the active package that stopped part way leaves its ledger
    // row open and the database in maintenance. The plan reports the
    // activation it would resume, which needs a person.
    let resumed: uuid::Uuid = database
        .admin
        .query_one(
            "WITH open AS (
                 INSERT INTO registry_internal.registry_migrations
                 SELECT (jsonb_populate_record(m, jsonb_build_object(
                     'activation_id', gen_random_uuid(),
                     'apply_order', (SELECT max(apply_order) + 1 FROM registry_internal.registry_migrations),
                     'predecessor_package_digest', package_digest,
                     'plan_kind', 'successor', 'migration_kind', 'metadata-only',
                     'statement_checksums', '[]'::jsonb,
                     'outcome', 'failed', 'applied_at', null))).*
                 FROM registry_internal.registry_migrations m
                 WHERE package_digest = $1 AND outcome = 'applied'
                 RETURNING activation_id)
             SELECT activation_id FROM open",
            &[&initial.package_digest()],
        )
        .await
        .expect("the test leaves an open activation of the active package")
        .get(0);
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state SET maintenance_status = 'failed', \
             maintenance_target_package_digest = $1 WHERE singleton",
            &[&initial.package_digest()],
        )
        .await
        .expect("the test pins the active package in maintenance");
    let resuming = plan(
        &database,
        &initial,
        ApplyPrecondition::RoleChange { current: &active },
        false,
    )
    .await
    .expect("the active package plans with an open activation");
    assert_eq!(resuming.activation, PlannedActivation::RoleChange);
    assert_eq!(
        resuming.resumes_activation_id,
        Some(resumed.hyphenated().to_string())
    );
    database
        .admin
        .execute(
            "DELETE FROM registry_internal.registry_migrations WHERE activation_id = $1",
            &[&resumed],
        )
        .await
        .expect("the test removes the open activation");
    database
        .admin
        .batch_execute(
            "UPDATE registry_internal.registry_state SET maintenance_status = 'ready', \
             maintenance_target_package_digest = NULL WHERE singleton",
        )
        .await
        .expect("the test restores the ready state");

    let single = plan(
        &database,
        &initial,
        ApplyPrecondition::RoleChange { current: &active },
        true,
    )
    .await
    .expect("serving with one role plans");
    assert_eq!(single.activation, PlannedActivation::RoleChange);
    assert_eq!(single.role_mode, "single");

    let candidate = compile_variant(Variant::BatchAddedRequired);
    let target_fingerprint = added_required_target_fingerprint(&database, &candidate).await;
    let source = added_required_source(
        "add-required-plan",
        &active,
        &base,
        &candidate,
        &target_fingerprint,
        0,
    );
    let successor = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::BatchAddedRequired,
        &target_fingerprint,
        source,
    );
    let planned = plan(
        &database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
        false,
    )
    .await
    .expect("the successor plans");
    assert_eq!(planned.activation, PlannedActivation::Successor);
    assert!(planned.checks.contains(&"history-coverage"));
    assert_eq!(
        plan_durable_state(&database).await,
        before,
        "no plan changed the ledger, the state, the catalog, or the audit"
    );

    let activated = apply(
        &database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the planned successor activates");
    assert_eq!(activated.package_digest, successor.package_digest());
    database.cleanup().await;
}

/// A plan refuses what apply refuses, with the same value-free error, and
/// leaves the database as it found it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_plan_refuses_what_apply_refuses_and_changes_nothing() {
    let (database, package) = initial_package_database().await;
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates in split mode");
    let table = first_model_table(&database).await;
    let runtime = database.runtime_role.as_str();
    database
        .admin
        .batch_execute(&format!("ALTER TABLE {table} OWNER TO {runtime}"))
        .await
        .expect("the administrator hands a model table to the runtime role");
    let before = plan_durable_state(&database).await;

    let refusal = plan(
        &database,
        &package,
        ApplyPrecondition::RoleChange { current: &initial },
        false,
    )
    .await
    .expect_err("a runtime role that owns a model table is refused");
    assert!(
        matches!(refusal, MigrationError::RuntimeWriteAuthority(_)),
        "{refusal:?}"
    );
    assert_eq!(plan_durable_state(&database).await, before);
    database.cleanup().await;
}

/// A connection that is not the configured migration role is refused by
/// plan and apply alike, naming the role check, before maintenance: no
/// registry state is created and no activation is audited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_refused_migration_role_is_named_before_maintenance() {
    let (database, package) = initial_package_database().await;
    let refused = MigrationError::MigrationRoleRefused("migration connection uses the wrong role");
    let roles = ApplyRoles::new(&database.runtime_role, &database.runtime_role);
    database.provision_policy_roles(package.registry()).await;

    assert_value_free(
        plan_verified_package(ApplyVerifiedPackageRequest::plan(
            &database.migration_config,
            &package,
            deployment(),
            ApplyPrecondition::InitialActivation,
            roles,
            timeouts(),
        ))
        .await
        .err(),
        refused.clone(),
    );
    assert_value_free(
        apply_verified_package(ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            &package,
            deployment(),
            ApplyPrecondition::InitialActivation,
            roles,
            timeouts(),
            database.activation_audit(),
        ))
        .await
        .err(),
        refused,
    );
    assert_eq!(registry_state_table(&database).await, None);
    assert!(database.activation_audit_entries().is_empty());
    database.cleanup().await;
}

/// A fresh initial package whose declared schema fingerprint differs from
/// the catalog its DDL would install, as one built by another release, is
/// refused by plan and apply before maintenance begins: the database holds
/// no state, no audit is recorded, and the correct package still applies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_foreign_schema_fingerprint_is_refused_before_maintenance() {
    let (database, package) = initial_package_database().await;
    let base = compile_variant(Variant::Base);
    let declared = format!("sha256:{}", "0".repeat(64));
    let foreign = prepare_and_load_initial(&base, &declared);
    assert_initial_refused_before_maintenance(
        &database,
        &foreign,
        MigrationError::SchemaFingerprintMismatch {
            declared,
            measured: package.manifest().schema_fingerprint.clone(),
        },
    )
    .await;

    apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the package built with this release applies");
    database.cleanup().await;
}

/// A catalog change after the initial rehearsal leaves maintenance pinned to
/// the same package, with no committed Record or mutation storage or grants.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn initial_catalog_verification_precedes_ddl_commit() {
    let (database, package) = initial_package_database().await;
    let planned = plan(
        &database,
        &package,
        ApplyPrecondition::InitialActivation,
        false,
    )
    .await
    .expect("the exact initial package plans");
    assert_eq!(planned.activation, PlannedActivation::Initial);
    assert_rehearsal_database_clean(&database).await;

    // The sequence counts state-table creations even when the rehearsal rolls
    // back. Add a redundant check only in the durable begin, before compiler DDL,
    // and record whether the live rolled-back DDL transaction created the hook
    // retention function.
    let migration_role = quote(database.migration_role.as_str());
    database
        .admin
        .batch_execute(&format!(
            "CREATE SEQUENCE public.fixture_state_creations;
             GRANT USAGE ON SEQUENCE public.fixture_state_creations TO {migration_role};
             CREATE SEQUENCE public.fixture_hook_function_creations;
             GRANT USAGE ON SEQUENCE public.fixture_hook_function_creations TO {migration_role};
             CREATE FUNCTION public.fixture_change_initial_catalog() RETURNS event_trigger
                 LANGUAGE plpgsql SET search_path = pg_catalog AS $$
             BEGIN
                 IF EXISTS (
                     SELECT 1 FROM pg_catalog.pg_event_trigger_ddl_commands()
                     WHERE object_identity = 'registry_internal.registry_state'
                 ) THEN
                     IF pg_catalog.nextval('public.fixture_state_creations') = 2 THEN
                         ALTER TABLE registry_internal.registry_state
                             ADD CONSTRAINT fixture_epoch_check CHECK (epoch >= 0);
                     END IF;
                 ELSIF EXISTS (
                     SELECT 1 FROM pg_catalog.pg_event_trigger_ddl_commands()
                     WHERE command_tag = 'CREATE FUNCTION'
                       AND objid = pg_catalog.to_regprocedure(
                           'registry_internal.prune_terminal_hook_deliveries(integer, integer)'
                       )::oid
                 ) AND EXISTS (
                     SELECT 1 FROM pg_catalog.pg_constraint
                     WHERE conrelid = pg_catalog.to_regclass('registry_internal.registry_state')
                       AND conname = 'fixture_epoch_check'
                 ) THEN
                     PERFORM pg_catalog.nextval('public.fixture_hook_function_creations');
                 END IF;
             END
             $$;
             CREATE EVENT TRIGGER fixture_change_initial_catalog ON ddl_command_end
                 WHEN TAG IN ('CREATE TABLE', 'CREATE FUNCTION')
                 EXECUTE FUNCTION public.fixture_change_initial_catalog()",
        ))
        .await
        .expect("administrator installs the isolated catalog change");

    let refusal = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect_err("the changed catalog is refused");
    let MigrationError::SchemaFingerprintMismatchAfterMaintenance { declared, measured } = refusal
    else {
        panic!("expected a catalog mismatch after maintenance, got {refusal:?}");
    };
    assert_eq!(declared, package.manifest().schema_fingerprint);
    assert_ne!(measured, declared);

    let activation_id = activation_at(&database, 1).await;
    let target = ExpectedRegistryIdentity {
        activation_id,
        ..target_identity(&package)
    };
    assert_non_ready_target(&database, &target, &package, "failed").await;
    assert_eq!(
        ledger_snapshot(&database).await,
        [(
            package.package_digest().to_owned(),
            "initial".to_owned(),
            "failed".to_owned()
        )]
    );
    let retry = plan(
        &database,
        &package,
        ApplyPrecondition::InitialActivation,
        false,
    )
    .await
    .expect("a retry plans against the pinned target");
    assert_eq!(
        retry.resumes_activation_id.as_deref(),
        Some(target.activation_id.as_str())
    );

    let table = format!(
        "registry_data.{}",
        quote(&package.registry().entities()["asset"].physical_table)
    );
    let catalog = database
        .admin
        .query_one(
            "SELECT pg_catalog.to_regclass($1)::text,
                    pg_catalog.to_regclass('registry_internal.registry_revisions')::text,
                    pg_catalog.to_regclass('registry_internal.registry_history_schemas')::text,
                    COALESCE(pg_catalog.has_table_privilege(
                        $2, pg_catalog.to_regclass($1), 'SELECT, INSERT'
                    ), false),
                    COALESCE(pg_catalog.has_table_privilege(
                        $2, pg_catalog.to_regclass('registry_internal.registry_revisions'), 'SELECT, INSERT'
                    ), false),
                    pg_catalog.has_table_privilege($2, 'registry_internal.registry_state', 'SELECT'),
                    (SELECT is_called FROM public.fixture_hook_function_creations),
                    pg_catalog.to_regprocedure(
                        'registry_internal.prune_terminal_hook_deliveries(integer, integer)'
                    )::text,
                    COALESCE(pg_catalog.has_function_privilege(
                        $2,
                        pg_catalog.to_regprocedure(
                            'registry_internal.prune_terminal_hook_deliveries(integer, integer)'
                        )::oid,
                        'EXECUTE'
                    ), false),
                    pg_catalog.to_regclass('registry_internal.registry_outbox')::text,
                    pg_catalog.to_regclass('registry_internal.registry_webhook_deliveries')::text,
                    pg_catalog.to_regclass('registry_internal.registry_webhook_delivery_state')::text,
                    COALESCE(pg_catalog.has_table_privilege(
                        $2,
                        pg_catalog.to_regclass('registry_internal.registry_outbox'),
                        'SELECT, INSERT, UPDATE, DELETE'
                    ), false),
                    COALESCE(pg_catalog.has_table_privilege(
                        $2,
                        pg_catalog.to_regclass('registry_internal.registry_webhook_deliveries'),
                        'SELECT, INSERT, UPDATE, DELETE'
                    ), false),
                    COALESCE(pg_catalog.has_table_privilege(
                        $2,
                        pg_catalog.to_regclass('registry_internal.registry_webhook_delivery_state'),
                        'SELECT, INSERT, UPDATE, DELETE'
                    ), false)",
            &[&table, &database.runtime_role.as_str()],
        )
        .await
        .expect("the catalog and runtime privileges read");
    database.cleanup().await;

    assert_eq!(
        catalog.get::<_, Option<String>>(0),
        None,
        "compiler DDL rolls back"
    );
    assert_eq!(
        catalog.get::<_, Option<String>>(1),
        None,
        "mutation storage rolls back"
    );
    assert_eq!(
        catalog.get::<_, Option<String>>(2),
        None,
        "history storage rolls back"
    );
    assert!(!catalog.get::<_, bool>(3), "Record grants roll back");
    assert!(
        !catalog.get::<_, bool>(4),
        "mutation storage grants roll back"
    );
    assert!(
        catalog.get::<_, bool>(5),
        "the control-plane grant survives"
    );
    assert!(
        catalog.get::<_, bool>(6),
        "hook retention function was created inside the rolled-back initial DDL transaction"
    );
    assert_eq!(
        catalog.get::<_, Option<String>>(7),
        None,
        "hook retention function rolls back"
    );
    assert!(
        !catalog.get::<_, bool>(8),
        "hook retention function EXECUTE grant rolls back"
    );
    assert_eq!(
        catalog.get::<_, Option<String>>(9),
        None,
        "hook outbox table rolls back"
    );
    assert_eq!(
        catalog.get::<_, Option<String>>(10),
        None,
        "hook deliveries table rolls back"
    );
    assert_eq!(
        catalog.get::<_, Option<String>>(11),
        None,
        "hook delivery state table rolls back"
    );
    assert!(
        !catalog.get::<_, bool>(12),
        "hook outbox runtime grants roll back"
    );
    assert!(
        !catalog.get::<_, bool>(13),
        "hook deliveries runtime grants roll back"
    );
    assert!(
        !catalog.get::<_, bool>(14),
        "hook delivery state runtime grants roll back"
    );
}

/// A statement of a fresh initial package's DDL that PostgreSQL refuses is
/// met by the rehearsal before maintenance, so plan and apply both refuse it
/// with the SQLSTATE and leave the database without state or audit; once
/// the cause is removed, the same package applies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_refused_initial_ddl_statement_is_refused_before_maintenance() {
    let (database, package) = initial_package_database().await;
    database
        .admin
        .batch_execute(
            "CREATE FUNCTION public.refuse_registry_data_ddl() RETURNS event_trigger
                 LANGUAGE plpgsql AS $$
             BEGIN
                 IF EXISTS (
                     SELECT 1 FROM pg_catalog.pg_event_trigger_ddl_commands()
                     WHERE schema_name = 'registry_data'
                 ) THEN
                     RAISE EXCEPTION 'refused' USING ERRCODE = 'P0001';
                 END IF;
             END
             $$;
             CREATE EVENT TRIGGER refuse_registry_data_ddl ON ddl_command_end
                 EXECUTE FUNCTION public.refuse_registry_data_ddl()",
        )
        .await
        .expect("administrator installs an event trigger that refuses registry DDL");

    assert_initial_refused_before_maintenance(
        &database,
        &package,
        MigrationError::PackageDdlRefused(PostgresFailure {
            sqlstate: Some("P0001".to_owned()),
            ..PostgresFailure::default()
        }),
    )
    .await;

    database
        .admin
        .batch_execute("DROP EVENT TRIGGER refuse_registry_data_ddl")
        .await
        .expect("administrator removes the event trigger");
    apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the same package applies once PostgreSQL admits its DDL");
    database.cleanup().await;
}

/// A relation a managed schema does not admit, here a materialized view, is
/// met by the rehearsal of a fresh initial activation before maintenance, so
/// plan and apply both refuse the catalog and leave the database without
/// state or audit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_an_unadmitted_managed_relation_is_refused_before_maintenance() {
    let (database, package) = initial_package_database().await;
    database
        .admin
        .batch_execute(&format!(
            "CREATE MATERIALIZED VIEW registry_data.unadmitted AS SELECT 1 AS one;
             ALTER MATERIALIZED VIEW registry_data.unadmitted OWNER TO \"{}\"",
            database.migration_role.as_str()
        ))
        .await
        .expect("administrator adds an object the managed catalog refuses");

    assert_initial_refused_before_maintenance(
        &database,
        &package,
        MigrationError::CatalogRefused("managed catalog contains unsupported executable objects"),
    )
    .await;
    database.cleanup().await;
}

/// Status reads the active identity and every ledger entry in apply order as
/// the migration role, and answers while another session holds the apply
/// lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_status_reads_the_ledger_without_the_apply_lock() {
    let (database, package) = initial_package_database().await;
    assert_eq!(
        read_activation_status(
            &database.migration_config,
            &database.migration_role,
            timeouts()
        )
        .await
        .expect("a never-activated database reads"),
        None
    );
    let initial = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates");
    provision_policy_roles_for(&database, package.registry(), &database.migration_role).await;
    let single = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &package,
        deployment(),
        ApplyPrecondition::RoleChange { current: &initial },
        ApplyRoles::new(&database.migration_role, &database.migration_role),
        timeouts(),
        database.activation_audit(),
    ))
    .await
    .expect("serving with one role is its own activation");

    let lock_key = registry_breg::postgres::RegistryLockKey::derive(&package.manifest().package_id)
        .expect("the lock key derives");
    database
        .admin
        .execute("SELECT pg_catalog.pg_advisory_lock($1)", &[&lock_key.get()])
        .await
        .expect("another session holds the apply lock");
    let status = read_activation_status(
        &database.migration_config,
        &database.migration_role,
        timeouts(),
    )
    .await
    .expect("status reads")
    .expect("the database is activated");
    database
        .admin
        .execute(
            "SELECT pg_catalog.pg_advisory_unlock($1)",
            &[&lock_key.get()],
        )
        .await
        .expect("the apply lock releases");

    assert_eq!(status.identity, single);
    assert_eq!(status.maintenance_status, "ready");
    assert_eq!(status.maintenance_target_package_digest, None);
    assert_eq!(status.ledger.len(), 2);
    let entries = status
        .ledger
        .iter()
        .map(|entry| {
            (
                entry.activation_id.as_str(),
                entry.apply_order,
                entry.plan_kind.as_str(),
                entry.outcome.as_str(),
                entry.role_mode.as_str(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        entries,
        vec![
            (
                initial.activation_id.as_str(),
                1,
                "initial",
                "applied",
                "split"
            ),
            (
                single.activation_id.as_str(),
                2,
                "successor",
                "applied",
                "single"
            ),
        ]
    );
    let active = status.active_entry().expect("the active entry is recorded");
    assert_eq!(active.package_digest, package.package_digest());
    assert_eq!(active.registry_revision, package.registry().revision());
    assert!(active.applied_at.is_some());
    OffsetDateTime::parse(&active.started_at, &Rfc3339).expect("started_at is RFC 3339");
    database.cleanup().await;
}

async fn provision_policy_roles_for(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    runtime_role: &registry_breg::postgres::SqlIdentifier,
) {
    let required = registry_breg::postgres::required_policy_roles(registry, runtime_role);
    registry_breg::postgres::provision_policy_roles(&database.admin, runtime_role, &required)
        .await
        .expect("test administrator can provision derived policy roles");
}

async fn plan(
    database: &TestDatabase,
    package: &VerifiedPackage,
    precondition: ApplyPrecondition<'_>,
    single_role: bool,
) -> registry_breg::migration::Result<ActivationPlan> {
    let runtime_role = if single_role {
        &database.migration_role
    } else {
        &database.runtime_role
    };
    provision_policy_roles_for(database, package.registry(), runtime_role).await;
    plan_verified_package(ApplyVerifiedPackageRequest::plan(
        &database.migration_config,
        package,
        deployment(),
        precondition,
        ApplyRoles::new(&database.migration_role, runtime_role),
        timeouts(),
    ))
    .await
}

fn timeouts() -> ApplyTimeouts {
    ApplyTimeouts::new(Duration::from_secs(1), APPLY_STATEMENT_TIMEOUT)
        .expect("test timeouts are bounded")
}

async fn registry_state_table(database: &TestDatabase) -> Option<String> {
    database
        .admin
        .query_one(
            "SELECT pg_catalog.to_regclass('registry_internal.registry_state')::text",
            &[],
        )
        .await
        .expect("the catalog reads")
        .get(0)
}

/// Plan and apply of a fresh initial `package` both refuse with `refused`
/// before maintenance begins: the database holds no state and no activation
/// audit is recorded.
async fn assert_initial_refused_before_maintenance(
    database: &TestDatabase,
    package: &VerifiedPackage,
    refused: MigrationError,
) {
    database.provision_policy_roles(package.registry()).await;
    assert_value_free(
        plan_verified_package(ApplyVerifiedPackageRequest::plan(
            &database.migration_config,
            package,
            deployment(),
            ApplyPrecondition::InitialActivation,
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            timeouts(),
        ))
        .await
        .err(),
        refused.clone(),
    );
    assert_value_free(
        apply(database, package, ApplyPrecondition::InitialActivation)
            .await
            .err(),
        refused,
    );
    assert_eq!(registry_state_table(database).await, None);
    assert!(database.activation_audit_entries().is_empty());
}

/// What a plan must leave as it found it: the ledger, the state row, the
/// managed relations and their owners and privileges, and the activation
/// audit.
async fn plan_durable_state(
    database: &TestDatabase,
) -> (
    Vec<(String, String, String)>,
    Vec<String>,
    Vec<String>,
    usize,
) {
    let state = database
        .admin
        .query_one(
            "SELECT row_to_json(state)::text FROM registry_internal.registry_state AS state",
            &[],
        )
        .await
        .expect("the state row reads")
        .get::<_, String>(0);
    let catalog = database
        .admin
        .query(
            "SELECT format('%s.%s %s %s %s', namespace.nspname, class.relname, class.relkind,
                           pg_catalog.pg_get_userbyid(class.relowner),
                           COALESCE(class.relacl::text, ''))
             FROM pg_catalog.pg_class AS class
             JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = class.relnamespace
             WHERE namespace.nspname IN ('registry_internal', 'registry_data')
             ORDER BY 1",
            &[],
        )
        .await
        .expect("the catalog reads")
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    (
        ledger_snapshot(database).await,
        vec![state],
        catalog,
        database.activation_audit_entries().len(),
    )
}

/// Rewrite the kernel tables of an activated database into the shapes the
/// release before the activation ledger kept, as an in-place upgrade finds
/// them: the state row names a package revision, the claim lives in its own
/// table, the ledger is keyed by revision, and import authorities name the
/// revision they were opened under.
async fn downgrade_to_pre_ledger_kernel(database: &TestDatabase) {
    let migration = format!("\"{}\"", database.migration_role.as_str());
    let runtime = format!("\"{}\"", database.runtime_role.as_str());
    database
        .admin
        .batch_execute(&format!(
            "DROP TABLE registry_internal.registry_migration_steps;
             DROP TABLE registry_internal.registry_migrations;
             CREATE TABLE registry_internal.registry_migrations (
                 target_package_revision text PRIMARY KEY,
                 source_package_revision text,
                 package_sequence bigint NOT NULL,
                 plan_kind text NOT NULL,
                 outcome text NOT NULL
             );
             INSERT INTO registry_internal.registry_migrations
                 VALUES ('pre-ledger-revision', NULL, 1, 'compiled-additive', 'applied');
             CREATE TABLE registry_internal.registry_migration_steps (
                 target_package_revision text NOT NULL,
                 step_id text NOT NULL,
                 PRIMARY KEY (target_package_revision, step_id)
             );
             CREATE TABLE registry_internal.registry_instance_claim (
                 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
                 system_identifier bigint,
                 database_oid oid NOT NULL,
                 epoch bigint NOT NULL DEFAULT 1 CHECK (epoch >= 1),
                 claimed_at timestamptz NOT NULL DEFAULT transaction_timestamp()
             );
             INSERT INTO registry_internal.registry_instance_claim
                 SELECT true, system_identifier, database_oid, 2, claimed_at
                   FROM registry_internal.registry_state;
             ALTER TABLE registry_internal.registry_state RENAME TO registry_state_ledger;
             CREATE TABLE registry_internal.registry_state (
                 singleton boolean PRIMARY KEY DEFAULT true
                     CONSTRAINT registry_state_singleton_true CHECK (singleton),
                 environment text NOT NULL
                     CONSTRAINT registry_state_environment_nonempty CHECK (environment <> ''),
                 package_id text NOT NULL
                     CONSTRAINT registry_state_package_id_nonempty CHECK (package_id <> ''),
                 instance_id text NOT NULL
                     CONSTRAINT registry_state_instance_id_nonempty CHECK (instance_id <> ''),
                 database_id text NOT NULL
                     CONSTRAINT registry_state_database_id_nonempty CHECK (database_id <> ''),
                 active_package_revision text NOT NULL
                     CONSTRAINT registry_state_package_revision_nonempty
                     CHECK (active_package_revision <> ''),
                 schema_fingerprint text NOT NULL
                     CONSTRAINT registry_state_schema_fingerprint_nonempty
                     CHECK (schema_fingerprint <> ''),
                 package_sequence bigint NOT NULL
                     CONSTRAINT registry_state_package_sequence_nonnegative
                     CHECK (package_sequence >= 0),
                 maintenance_status text NOT NULL
                     CONSTRAINT registry_state_maintenance_status_closed
                     CHECK (maintenance_status IN ('ready', 'applying', 'failed')),
                 maintenance_target_revision text,
                 CONSTRAINT registry_state_maintenance_target_consistent CHECK (
                     (maintenance_status = 'ready' AND maintenance_target_revision IS NULL)
                     OR (maintenance_status IN ('applying', 'failed')
                         AND maintenance_target_revision IS NOT NULL)
                 ),
                 updated_at timestamptz NOT NULL DEFAULT transaction_timestamp()
             );
             INSERT INTO registry_internal.registry_state (
                 singleton, environment, package_id, instance_id, database_id,
                 active_package_revision, schema_fingerprint, package_sequence,
                 maintenance_status, maintenance_target_revision
             )
             SELECT true, '{ENVIRONMENT}', package_id, '{INSTANCE}', database_id,
                    'pre-ledger-revision', schema_fingerprint, 1, 'ready', NULL
               FROM registry_internal.registry_state_ledger;
             DROP TABLE registry_internal.registry_state_ledger;
             UPDATE registry_internal.registry_history_schemas
                SET package_revision = 'pre-ledger-revision';
             ALTER TABLE registry_internal.registry_import_authorities
                 RENAME COLUMN activation_id TO activation_revision;
             ALTER TABLE registry_internal.registry_import_authorities
                 ALTER COLUMN activation_revision TYPE text;
             UPDATE registry_internal.registry_import_authorities
                SET activation_revision = 'pre-ledger-revision';
             ALTER TABLE registry_internal.registry_import_authorities
                 ADD CHECK (activation_revision <> '');
             ALTER TABLE registry_internal.registry_state OWNER TO {migration};
             ALTER TABLE registry_internal.registry_instance_claim OWNER TO {migration};
             ALTER TABLE registry_internal.registry_migrations OWNER TO {migration};
             ALTER TABLE registry_internal.registry_migration_steps OWNER TO {migration};
             GRANT SELECT ON registry_internal.registry_state,
                 registry_internal.registry_instance_claim,
                 registry_internal.registry_migrations,
                 registry_internal.registry_migration_steps TO {runtime};",
        ))
        .await
        .expect("the administrator rewrites the kernel into its pre-ledger shape");
}

/// The kernel still has the shape the deployed release kept.
async fn assert_pre_ledger_kernel(database: &TestDatabase) {
    let row = database
        .admin
        .query_one(
            "SELECT
                 (SELECT active_package_revision FROM registry_internal.registry_state),
                 to_regclass('registry_internal.registry_instance_claim') IS NOT NULL,
                 (SELECT count(*) FROM registry_internal.registry_migrations
                   WHERE target_package_revision = 'pre-ledger-revision'),
                 (SELECT format_type(atttypid, atttypmod) FROM pg_attribute
                   WHERE attrelid = 'registry_internal.registry_import_authorities'::regclass
                     AND attname = 'activation_revision')",
            &[],
        )
        .await
        .expect("the pre-ledger kernel reads");
    assert_eq!(row.get::<_, String>(0), "pre-ledger-revision");
    assert!(row.get::<_, bool>(1));
    assert_eq!(row.get::<_, i64>(2), 1);
    assert_eq!(row.get::<_, String>(3), "text");
}

/// The model tables, by oid, so a test can tell no DDL replaced them.
async fn model_table_oids(database: &TestDatabase) -> Vec<(String, i64)> {
    database
        .admin
        .query(
            "SELECT class.relname::text, class.oid::bigint
               FROM pg_class AS class
               JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
              WHERE namespace.nspname = 'registry_data' AND class.relkind = 'r'
              ORDER BY 1",
            &[],
        )
        .await
        .expect("the model tables read")
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

async fn recorded_claim(database: &TestDatabase) -> (Option<i64>, i64) {
    let row = database
        .admin
        .query_one(
            "SELECT database_oid::bigint, epoch::bigint
               FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("the claim reads");
    (row.get(0), row.get(1))
}

async fn live_database_oid(database: &TestDatabase) -> i64 {
    database
        .admin
        .query_one(
            "SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname = current_database()",
            &[],
        )
        .await
        .expect("the live database reads")
        .get(0)
}

async fn ledger_roles(
    database: &TestDatabase,
) -> Vec<(String, String, String, Option<String>, String, String)> {
    database
        .admin
        .query(
            "SELECT activation_id::text, plan_kind, migration_kind, predecessor_package_digest,
                    role_mode, runtime_role
             FROM registry_internal.registry_migrations
             WHERE outcome = 'applied'
             ORDER BY apply_order",
            &[],
        )
        .await
        .expect("the ledger reads")
        .into_iter()
        .map(|row| {
            (
                row.get(0),
                row.get(1),
                row.get(2),
                row.get(3),
                row.get(4),
                row.get(5),
            )
        })
        .collect()
}

async fn retired_role_privileges(database: &TestDatabase, role: &str) -> i64 {
    database
        .admin
        .query_one(
            "SELECT
                 (SELECT count(*) FROM pg_class AS class
                  JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
                  CROSS JOIN LATERAL aclexplode(class.relacl) AS acl
                  WHERE namespace.nspname LIKE 'registry\\_%'
                    AND acl.grantee = to_regrole($1))
               + (SELECT count(*) FROM pg_namespace AS namespace
                  CROSS JOIN LATERAL aclexplode(namespace.nspacl) AS acl
                  WHERE namespace.nspname LIKE 'registry\\_%'
                    AND acl.grantee = to_regrole($1))
               + (SELECT count(*) FROM pg_proc AS function
                  JOIN pg_namespace AS namespace ON namespace.oid = function.pronamespace
                  CROSS JOIN LATERAL aclexplode(function.proacl) AS acl
                  WHERE namespace.nspname LIKE 'registry\\_%'
                    AND acl.grantee = to_regrole($1))",
            &[&role],
        )
        .await
        .expect("the catalog reads")
        .get(0)
}

async fn initial_package_database() -> (TestDatabase, VerifiedPackage) {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");
    let base = compile_variant(Variant::Base);
    let initial_fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &initial_fingerprint);
    (database, initial)
}

/// A successor activation supersedes every open import authority in the
/// transaction that makes it active, and each supersession is recorded
/// under the successor's activation id once that transaction commits. The
/// authority keeps the activation id it was opened under.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_successor_activation_supersedes_every_open_import_authority() {
    let (database, active, authority_id, package) = successor_over_an_open_import_authority().await;
    let activated = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("the successor activates");

    assert_eq!(
        import_authority_status(&database, authority_id).await,
        ("superseded".to_owned(), true)
    );
    let records = import_authority_records(&database, authority_id);
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["transition"], "superseded");
    assert_eq!(records[0]["authorityActivationId"], active.activation_id);
    assert_eq!(records[0]["activationId"], activated.activation_id);
    assert!(records[0].get("activationRevision").is_none());
    database.cleanup().await;
}

/// When the audit refuses a supersession record after the activation
/// committed, the activation stands and apply reports the audit trail as
/// incomplete rather than as a failed activation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_refused_supersession_record_reports_the_activation_audit_incomplete() {
    let (database, active, authority_id, package) = successor_over_an_open_import_authority().await;
    // The audit accepts the activation's request and applied response,
    // then refuses the supersession record this activation owes it.
    database.activation_audit_capture().fail_after(2);
    let refused = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect_err("the refused record is reported");
    assert_eq!(refused, MigrationError::ActivationAuditIncomplete);
    assert_eq!(
        import_authority_status(&database, authority_id).await,
        ("superseded".to_owned(), true)
    );
    let activated = ExpectedRegistryIdentity {
        activation_id: activation_at(&database, 2).await,
        ..target_identity(&package)
    };
    assert_ready_target(&database, &activated).await;
    database.cleanup().await;
}

/// An initial activation, one import authority opened under it, and a
/// reviewed successor ready to apply.
async fn successor_over_an_open_import_authority() -> (
    TestDatabase,
    ExpectedRegistryIdentity,
    Uuid,
    VerifiedPackage,
) {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");
    let base = compile_variant(Variant::Base);
    let initial_fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &initial_fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates");
    let authority_id = open_raw_import_authority(&database, &active.activation_id).await;

    let candidate = compile_variant(Variant::BatchAddedRequired);
    let target_fingerprint = added_required_target_fingerprint(&database, &candidate).await;
    let source = added_required_source(
        "add-required-supersede",
        &active,
        &base,
        &candidate,
        &target_fingerprint,
        0,
    );
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::BatchAddedRequired,
        &target_fingerprint,
        source,
    );
    (database, active, authority_id, package)
}

/// A successor activation that fails supersedes nothing: the authority it
/// would have retired stays open and no supersession is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_a_failed_successor_activation_supersedes_no_import_authority() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("the initial package activates");
    seed_backfill_rows(&database, &base, 1).await;
    let authority_id = open_raw_import_authority(&database, &active.activation_id).await;
    let required = compile_variant(Variant::RankRequired);
    let target_fingerprint = required_target_fingerprint(&database, &required).await;
    let entity = &required.entities()["asset"];
    let source = backfill_source_with_steps(
        BackfillSourceRequest {
            id: "rank-uncastable-supersede",
            current: &active,
            prior: &base,
            candidate: &required,
            final_fingerprint: &target_fingerprint,
            pre: AssertionMode::True,
            post: AssertionMode::True,
            rehearsed_rows: 1,
        },
        Some(format!(
            "UPDATE registry_data.{} SET {} = 'uncastable' WHERE record_id = ANY($1::pg_catalog.uuid[])",
            entity.physical_table, entity.fields["rank"].physical_name
        )),
        true,
    );
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        source,
    );
    apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect_err("PostgreSQL refuses the reviewed step's constant");

    assert_eq!(
        import_authority_status(&database, authority_id).await,
        ("open".to_owned(), false)
    );
    assert!(import_authority_records(&database, authority_id).is_empty());
    database.cleanup().await;
}

/// `bregctl test` rehearses a successor over an empty reproduction of the
/// verified predecessor schema before it measures the candidate. The rehearsal
/// accepts the plan activation accepts, refuses the plans activation would
/// refuse with a value-free PostgreSQL class and object, and rolls back so the
/// schema-test database is still clean afterward.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_rehearsal_refuses_a_reviewed_plan_activation_would_refuse() {
    let database = TestDatabase::create(1).await;
    let _unused_harness_configs = (&database.runtime_config, &database.tls_runtime_config);
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");

    let base = compile_variant(Variant::Base);
    let base_fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &base_fingerprint);
    let active = target_identity(&initial);
    let candidate = compile_variant(Variant::RankRequired);
    // A package's fingerprint is the fresh-install fingerprint of its registry,
    // and activation holds the migrated catalog to it.
    let target_fingerprint = initial_fingerprint(&database, &candidate).await;
    let rehearsal_request = |id: &'static str| BackfillSourceRequest {
        id,
        current: &active,
        prior: &base,
        candidate: &candidate,
        final_fingerprint: &target_fingerprint,
        pre: AssertionMode::True,
        post: AssertionMode::True,
        rehearsed_rows: 0,
    };

    let accepted = prepare_reviewed_candidate(
        &active,
        &base,
        &target_fingerprint,
        backfill_source(rehearsal_request("rank-reviewed")),
    );
    let outcome = rehearse(&database, &base, &base_fingerprint, &accepted)
        .await
        .expect("the reviewed plan activation accepts also rehearses");
    assert!(
        outcome.baseline_fingerprint_drift.is_none(),
        "a reproduced baseline carries no drift warning"
    );
    assert_rehearsal_database_clean(&database).await;

    // Comments, a line break after UPDATE, and statement words inside a
    // comment or a plain literal leave a chunk the journal can record.
    let entity = &candidate.entities()["asset"];
    let rank = &entity.fields["rank"].physical_name;
    let commented = prepare_reviewed_candidate(
        &active,
        &base,
        &target_fingerprint,
        backfill_source_with_steps(
            rehearsal_request("rank-commented"),
            Some(format!(
                "-- SPDX-License-Identifier: Apache-2.0\nUPDATE\n  registry_data.{}\n   SET {rank} = CASE WHEN 'never drop a row' = 'x' THEN 1 ELSE 1 END /* never drop a row */\n WHERE record_id = ANY($1::pg_catalog.uuid[]);\n",
                entity.physical_table
            )),
            true,
        ),
    );
    rehearse(&database, &base, &base_fingerprint, &commented)
        .await
        .expect("a commented chunk activation accepts also rehearses");
    assert_rehearsal_database_clean(&database).await;

    let unconstrained = prepare_reviewed_candidate(
        &active,
        &base,
        &target_fingerprint,
        backfill_source_with_steps(rehearsal_request("rank-unconstrained"), None, false),
    );
    let refused = rehearse(&database, &base, &base_fingerprint, &unconstrained)
        .await
        .expect_err("a plan that leaves the column nullable misses the candidate schema");
    assert_eq!(refused, MigrationRehearsalError::FinalSchemaMismatch);
    assert_rehearsal_database_clean(&database).await;

    let canary = "rehearsal-canary-value";
    let uncastable = prepare_reviewed_candidate(
        &active,
        &base,
        &target_fingerprint,
        backfill_source_with_steps(
            rehearsal_request("rank-uncastable"),
            Some(format!(
                "UPDATE registry_data.{} SET {rank} = '{canary}' WHERE record_id = ANY($1::pg_catalog.uuid[])",
                entity.physical_table
            )),
            true,
        ),
    );
    let refused = rehearse(&database, &base, &base_fingerprint, &uncastable)
        .await
        .expect_err("PostgreSQL refuses the reviewed step's constant");
    let MigrationRehearsalError::Step {
        migration_id,
        step_id,
        failure,
    } = &refused
    else {
        panic!("the refusal names the reviewed step: {refused:?}");
    };
    assert_eq!(migration_id, "rank-uncastable");
    assert_eq!(step_id, "backfill-rank");
    assert_eq!(failure.sqlstate.as_deref(), Some("22P02"));
    let rendered = format!("{refused} {refused:?}");
    assert!(
        rendered.contains("data exception"),
        "the refusal names the PostgreSQL error class: {rendered}"
    );
    assert!(
        !rendered.contains(canary),
        "the refusal carries no value from the statement: {rendered}"
    );
    assert_rehearsal_database_clean(&database).await;

    // The package accepts a chunk whose parsed statement is a plain UPDATE,
    // but activation also refuses a reviewed update whose text names a
    // refused statement word inside a dollar-quoted body, which the lexical
    // check reads as written, before the chunk runs.
    let metadata_writer = prepare_reviewed_candidate(
        &active,
        &base,
        &target_fingerprint,
        backfill_source_with_steps(
            rehearsal_request("rank-dollar-quoted"),
            Some(format!(
                "UPDATE registry_data.{} SET {rank} = CASE WHEN $$never drop a row$$ = $$x$$ THEN 1 ELSE 1 END WHERE record_id = ANY($1::pg_catalog.uuid[])",
                entity.physical_table
            )),
            true,
        ),
    );
    let refused = rehearse(&database, &base, &base_fingerprint, &metadata_writer)
        .await
        .expect_err("a chunk activation would refuse before it runs is refused");
    assert!(
        matches!(
            &refused,
            MigrationRehearsalError::HistoryStep { migration_id, step_id, .. }
                if migration_id == "rank-dollar-quoted" && step_id == "backfill-rank"
        ),
        "the refusal names the reviewed step the journal refuses: {refused:?}"
    );
    assert_rehearsal_database_clean(&database).await;

    // A predecessor signed by another engine release measures differently
    // under this one; the drift is reported and the rehearsal continues to
    // the strict final fingerprint check.
    let drifted = rehearse(&database, &base, &target_fingerprint, &accepted)
        .await
        .expect("a baseline that does not reproduce still rehearses the successor");
    let drift = drifted
        .baseline_fingerprint_drift
        .expect("a baseline that does not reproduce is reported as drift");
    assert_eq!(drift.signed, target_fingerprint);
    assert_eq!(drift.measured, base_fingerprint);
    assert_rehearsal_database_clean(&database).await;

    // Drift does not relax the final check: a candidate that does not reach
    // its own fingerprint is still refused.
    let unreachable = prepare_reviewed_candidate(
        &active,
        &base,
        &base_fingerprint,
        backfill_source(BackfillSourceRequest {
            final_fingerprint: &base_fingerprint,
            ..rehearsal_request("rank-unreachable")
        }),
    );
    let refused = rehearse(&database, &base, &target_fingerprint, &unreachable)
        .await
        .expect_err("a drifted baseline does not relax the final fingerprint check");
    assert_eq!(refused, MigrationRehearsalError::FinalSchemaMismatch);
    assert_rehearsal_database_clean(&database).await;

    database.cleanup().await;
}

/// The rehearsal runs a reviewed migration's assertions and steps under the
/// lock and statement timeouts its descriptor declares, the ones activation
/// sets, so an assertion that outlasts the declared statement timeout is
/// refused by the rehearsal as activation refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_rehearsal_holds_a_reviewed_migration_to_its_declared_timeouts() {
    let database = TestDatabase::create(1).await;
    let _unused_harness_configs = (&database.runtime_config, &database.tls_runtime_config);
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");

    let base = compile_variant(Variant::Base);
    let base_fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &base_fingerprint);
    let active = target_identity(&initial);
    let candidate = compile_variant(Variant::RankRequired);
    let target_fingerprint = initial_fingerprint(&database, &candidate).await;
    let request = |current| BackfillSourceRequest {
        id: "rank-outlasts-timeout",
        current,
        prior: &base,
        candidate: &candidate,
        final_fingerprint: &target_fingerprint,
        pre: AssertionMode::OutlastsStatementTimeout,
        post: AssertionMode::True,
        rehearsed_rows: 0,
    };
    let prepared = prepare_reviewed_candidate(
        &active,
        &base,
        &target_fingerprint,
        backfill_source(request(&active)),
    );
    let refused = rehearse(&database, &base, &base_fingerprint, &prepared)
        .await
        .expect_err("an assertion that outlasts the declared statement timeout is refused");
    let MigrationRehearsalError::Assertion {
        migration_id,
        phase,
        assertion_id,
        failure,
    } = &refused
    else {
        panic!("the refusal names the reviewed assertion: {refused:?}");
    };
    assert_eq!(migration_id, "rank-outlasts-timeout");
    assert_eq!(*phase, RehearsalAssertionPhase::Pre);
    assert_eq!(assertion_id, "pre");
    assert_eq!(failure.sqlstate.as_deref(), Some("57014"));
    assert_rehearsal_database_clean(&database).await;

    // Activation sets the same declared timeout and refuses the same plan.
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("the timeout scenario's initial package activates");
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        backfill_source(request(&active)),
    );
    let refused = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_value_free(refused.err(), MigrationError::ApplyFailed);

    database.cleanup().await;
}

/// A predecessor whose schema the current compiler cannot install is refused;
/// only a fingerprint difference is advisory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_rehearsal_refuses_a_predecessor_it_cannot_install() {
    let database = TestDatabase::create(1).await;
    let _unused_harness_configs = (&database.runtime_config, &database.tls_runtime_config);
    // Without CREATE on the data schema, the predecessor schema cannot be
    // installed.
    database
        .admin
        .batch_execute(&format!(
            "REVOKE CREATE ON SCHEMA registry_data FROM \"{}\"",
            database.migration_role.as_str()
        ))
        .await
        .expect("administrator revokes the data schema privilege");
    let fingerprint = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    let base = compile_variant(Variant::Base);
    let initial = prepare_and_load_initial(&base, fingerprint);
    let active = target_identity(&initial);
    let candidate = compile_variant(Variant::RankRequired);
    let prepared = prepare_reviewed_candidate(
        &active,
        &base,
        fingerprint,
        backfill_source(BackfillSourceRequest {
            id: "rank-uninstallable",
            current: &active,
            prior: &base,
            candidate: &candidate,
            final_fingerprint: fingerprint,
            pre: AssertionMode::True,
            post: AssertionMode::True,
            rehearsed_rows: 0,
        }),
    );

    let refused = rehearse(&database, &base, fingerprint, &prepared)
        .await
        .expect_err("a predecessor schema that cannot be installed is refused");
    assert_eq!(refused, MigrationRehearsalError::BaselineNotReproducible);
    assert_rehearsal_database_clean(&database).await;

    database.cleanup().await;
}

/// A reviewed plan that also carries compiler DDL rehearses it in activation
/// order: the added column arrives nullable, the managed read views are
/// rebuilt, and the deferred `SET NOT NULL` runs after the reviewed backfill.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_rehearsal_runs_compiler_ddl_around_the_reviewed_steps() {
    let database = TestDatabase::create(1).await;
    let _unused_harness_configs = (&database.runtime_config, &database.tls_runtime_config);
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");

    let base = compile_variant(Variant::Base);
    let base_fingerprint = initial_fingerprint(&database, &base).await;
    let active = target_identity(&prepare_and_load_initial(&base, &base_fingerprint));
    let candidate = compile_variant(Variant::BatchAddedRequired);
    let target_fingerprint = initial_fingerprint(&database, &candidate).await;
    let prepared = prepare_package(build_request(
        Variant::BatchAddedRequired,
        Some(&active.package_digest),
        &target_fingerprint,
        PackageMigrationPlanInput::ReviewedSuccessor {
            prior_registry: Box::new(base.clone()),
            prior_schema_fingerprint: active.schema_fingerprint.clone(),
            migrations: vec![added_required_source(
                "add-required-rehearsal",
                &active,
                &base,
                &candidate,
                &target_fingerprint,
                0,
            )],
        },
    ))
    .expect("reviewed candidate prepares");
    assert!(
        !prepared.manifest().migration_plan.statements.is_empty(),
        "the candidate carries compiler DDL around its reviewed step"
    );
    rehearse(&database, &base, &base_fingerprint, &prepared)
        .await
        .expect("compiler DDL and the reviewed backfill rehearse in activation order");
    assert_rehearsal_database_clean(&database).await;

    database.cleanup().await;
}

/// A reviewed field-encryption flip over rows an active registry already
/// holds: the engine seals each keyset chunk under lock in one transaction
/// with its journal capture and durable cursor, an injected fault after one
/// committed chunk leaves the step resumable without double-sealing, the
/// draining chunk verifies the stored ciphertext and records the flip
/// boundary, and only after that does the reviewed `DROP COLUMN` remove the
/// plaintext column.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_field_encryption_flip_seals_resumes_and_drops_the_plaintext_column() {
    let database = TestDatabase::create(1).await;
    let _unused_harness_configs = (&database.runtime_config, &database.tls_runtime_config);
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");

    let prior = compile_variant(Variant::EncryptedBase);
    let initial_fingerprint = initial_fingerprint(&database, &prior).await;
    let initial =
        prepare_and_load_initial_variant(Variant::EncryptedBase, &prior, &initial_fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("flip scenario initial package activates");
    // Each value seals to an envelope longer than 57 bytes, whose base64
    // PostgreSQL breaks across lines, so the journal capture of every sealed
    // chunk decodes a wrapped projection.
    let secrets = (0..5)
        .map(|index| format!("flip-secret-{index}-{}", "long-envelope-".repeat(6)))
        .collect::<Vec<_>>();
    seed_flip_rows(&database, &prior, &secrets, true).await;

    let candidate = compile_variant(Variant::EncryptedFlipOn);
    let statements = flip_compiler_statements(
        &active,
        &prior,
        &candidate,
        ReviewedFieldEncryptionHistory::EraseAndRebaseline,
    );
    let target_fingerprint =
        encrypted_flip_target_fingerprint(&database, &prior, &candidate, &statements).await;
    let source = encrypted_flip_source(FlipSourceRequest {
        id: "encrypt-secret",
        current: &active,
        prior: &prior,
        candidate: &candidate,
        final_fingerprint: &target_fingerprint,
        history: ReviewedFieldEncryptionHistory::EraseAndRebaseline,
        rehearsed_rows: 5,
        pre_sql: None,
    });
    let package = prepare_and_load_reviewed(
        &active,
        &prior,
        Variant::EncryptedFlipOn,
        &target_fingerprint,
        source,
    );
    let predecessor_baseline =
        CompiledRegistryMigrationBaseline::from_compiled(&active.package_digest, &prior);
    let (mut migration, migration_task) = database.connect_migration().await;
    use registry_platform_config::Posture;
    let preflight = |posture| FieldEncryptionBackfillPreflightRequest {
        posture,
        expected: &active,
        migration_role: &database.migration_role,
        timeouts: FieldEncryptionBackfillTimeouts::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .expect("preflight timeouts are bounded"),
        registry: &candidate,
        plan: package
            .reviewed_migration_plan()
            .expect("the successor carries its reviewed plan"),
        predecessor_baseline: Some(&predecessor_baseline),
        target_package_revision: package.package_digest(),
        field_encryption: None,
    };
    for (recorded, declared) in [
        ("production", Posture::Development),
        ("development", Posture::Production),
    ] {
        database
            .admin
            .execute(
                "UPDATE registry_internal.registry_state SET posture = $1 WHERE singleton",
                &[&recorded],
            )
            .await
            .unwrap();
        let refused = preflight_field_encryption_backfill(&mut migration, preflight(declared))
            .await
            .expect_err("a different posture is the only mismatch");
        assert_eq!(refused, FieldEncryptionBackfillPreflightError::Unavailable);
    }
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state SET posture = $1 WHERE singleton",
            &[&initial.posture().as_str()],
        )
        .await
        .unwrap();
    let report = preflight_field_encryption_backfill(&mut migration, preflight(package.posture()))
        .await
        .expect("the operator preflight counts stored copies and normalized collisions");
    migration_task.abort();
    assert_eq!(report.steps.len(), 1);
    assert_eq!(report.steps[0].fields.len(), 1);
    let field = &report.steps[0].fields[0];
    assert_eq!(field.plaintext_row_count, 5);
    assert_eq!(field.journal_row_count, 5);
    assert!(field.duplicate_record_ids.is_empty());
    let keys = flip_key_source();

    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_commit_head
                SET coverage_ready = false, unavailable_after_position = 0
              WHERE singleton",
            &[],
        )
        .await
        .expect("test marks history coverage incomplete");
    let coverage_refusal = apply_flip(&database, &package, &active, &keys, None).await;
    assert_eq!(
        coverage_refusal.expect_err("incomplete coverage refuses successor begin"),
        MigrationError::HistoryCoverage
    );
    let untouched = database
        .admin
        .query_one(
            "SELECT
                 (SELECT maintenance_status = 'ready'
                    AND maintenance_target_package_digest IS NULL
                    FROM registry_internal.registry_state WHERE singleton),
                 NOT EXISTS (
                     SELECT 1 FROM registry_internal.registry_migrations
                      WHERE package_digest = $1
                 ),
                 NOT EXISTS (
                     SELECT 1 FROM registry_internal.registry_field_encryption_flips
                 )",
            &[&package.package_digest()],
        )
        .await
        .expect("refused successor leaves no durable migration state");
    assert!(untouched.get::<_, bool>(0));
    assert!(untouched.get::<_, bool>(1));
    assert!(untouched.get::<_, bool>(2));
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_commit_head
                SET coverage_ready = true, unavailable_after_position = NULL
              WHERE singleton",
            &[],
        )
        .await
        .expect("test restores complete history coverage");

    let interrupted = apply_flip(&database, &package, &active, &keys, Some(1)).await;
    let error = interrupted.expect_err("the injected fault interrupts the flip after one chunk");
    assert_eq!(error, MigrationError::ApplyFailed);
    assert_flip_value_free(&error, &secrets);
    let checkpoint = step_snapshot(&database, &package, "seal-secret").await;
    assert_eq!(checkpoint.0, "applying");
    assert_eq!(checkpoint.1, Some(Uuid::from_u128(2)));
    assert_eq!(checkpoint.2, 2);
    assert_non_ready_target(&database, &active, &package, "applying").await;
    assert_plaintext_column_present(&database, &prior).await;

    let target = apply_flip(&database, &package, &active, &keys, None)
        .await
        .expect("the exact interrupted flip target resumes and completes");
    assert_ready_target(&database, &target).await;
    assert_eq!(
        target.schema_fingerprint, target_fingerprint,
        "the sealed managed schema matches the measured flip target"
    );
    let sealed_step = step_snapshot(&database, &package, "seal-secret").await;
    assert_eq!(sealed_step.0, "completed");
    assert_eq!(
        sealed_step.2, 6,
        "the resume processes every valued or null row exactly once"
    );
    assert_eq!(
        step_snapshot(&database, &package, "drop-secret-plaintext")
            .await
            .0,
        "completed"
    );
    assert_flip_sealed_at_rest(&database, &prior, &candidate, 1).await;
    assert_flip_journal(&database, &target).await;
    assert_flip_boundary_row(&database, &target, "erase-and-rebaseline", 5, 5, 5).await;
    database.cleanup().await;
}

/// The retain-plaintext-history choice seals and drops exactly like the erase
/// choice; what changes is that pre-boundary journal revisions keep serving
/// their plaintext members, and the boundary row records both the choice and
/// the accepted plaintext count so operator tooling stays value-free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_field_encryption_flip_retains_pre_boundary_plaintext_history() {
    let database = TestDatabase::create(1).await;
    let RetainFlip {
        active,
        prior,
        candidate,
        target_fingerprint,
        package,
    } = retain_flip_scenario(&database).await;
    let keys = flip_key_source();

    // A pre-flip guard snapshot can retain plaintext even when neither the
    // proposal effects nor request-target snapshots mention the field.
    let request_id = Uuid::from_u128(0xFE71);
    let fingerprint = format!("sha256:{}", "7".repeat(64));
    let guard_plaintext = "retained-guard-plaintext-canary".to_owned();
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_proposal_state
                 (action_id, proposal_id, owner_reference, state,
                  submission_version, workflow_revision)
             VALUES ('encryption-request', $1, 'owner:hash', 'cancelled', 1, 1)",
            &[&request_id],
        )
        .await
        .expect("retained guard request state inserts");
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_proposal_submissions
                 (action_id, proposal_id, submission_version, input_revision,
                  contract_fingerprint, effect_digest, snapshot)
             VALUES ('encryption-request', $1, 1, 1, $2, $2, $3)",
            &[
                &request_id,
                &fingerprint,
                &frozen_snapshot(
                    &active.activation_id,
                    FrozenEffect {
                        entity: "asset",
                        write: FrozenWrite::Patch {
                            record: Uuid::from_u128(1),
                            base_revision: 1,
                        },
                        field: "code",
                        before: None,
                        after: serde_json::json!("code-b"),
                    },
                    Some(FrozenGuard {
                        entity: "asset",
                        record: Uuid::from_u128(1),
                        field: "secret",
                        value: serde_json::json!(guard_plaintext),
                    }),
                ),
            ],
        )
        .await
        .expect("retained guard proposal inserts");

    let refused = apply_flip(&database, &package, &active, &keys, None)
        .await
        .expect_err("retain mode refuses frozen guard plaintext");
    assert_eq!(
        refused,
        MigrationError::FieldEncryptionRetainedProposalSnapshots {
            entity_id: "asset".to_owned(),
            field_id: "secret".to_owned(),
        }
    );
    assert_flip_value_free(&refused, std::slice::from_ref(&guard_plaintext));
    assert_plaintext_column_present(&database, &prior).await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_submissions
                SET snapshot = NULL, erased_at = transaction_timestamp()
              WHERE action_id = 'encryption-request' AND proposal_id = $1",
            &[&request_id],
        )
        .await
        .expect("operator clears the retained guard snapshot");

    let target = apply_flip(&database, &package, &active, &keys, None)
        .await
        .expect("the retained-history flip applies");
    assert_ready_target(&database, &target).await;
    assert_eq!(target.schema_fingerprint, target_fingerprint);
    assert_flip_sealed_at_rest(&database, &prior, &candidate, 0).await;
    assert_flip_journal(&database, &target).await;
    assert_flip_boundary_row(&database, &target, "retain-plaintext-history", 5, 5, 5).await;
    let retained = database
        .admin
        .query_one(
            "SELECT count(*)::bigint
             FROM registry_internal.registry_revisions
             WHERE entity_id = 'asset'
               AND package_revision = $1
               AND jsonb_typeof(convert_from(snapshot, 'UTF8')::jsonb -> 'secret') = 'string'",
            &[&active.activation_id],
        )
        .await
        .expect("pre-boundary journal revisions read");
    assert_eq!(
        retained.get::<_, i64>(0),
        5,
        "pre-boundary revisions keep serving plaintext under the retain choice"
    );
    assert_eq!(
        step_snapshot(&database, &package, "drop-secret-plaintext")
            .await
            .0,
        "completed"
    );
    database.cleanup().await;
}

/// A retain-plaintext-history flip of `asset.secret` over five seeded rows,
/// reviewed and loaded but not applied.
struct RetainFlip {
    active: ExpectedRegistryIdentity,
    prior: CompiledRegistry,
    candidate: CompiledRegistry,
    target_fingerprint: String,
    package: VerifiedPackage,
}

async fn retain_flip_scenario(database: &TestDatabase) -> RetainFlip {
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");

    let prior = compile_variant(Variant::EncryptedBase);
    let initial_fingerprint = initial_fingerprint(database, &prior).await;
    let initial =
        prepare_and_load_initial_variant(Variant::EncryptedBase, &prior, &initial_fingerprint);
    let active = apply(database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("retain scenario initial package activates");
    let secrets = (0..5)
        .map(|index| format!("retain-secret-{index}"))
        .collect::<Vec<_>>();
    seed_flip_rows(database, &prior, &secrets, false).await;

    let candidate = compile_variant(Variant::EncryptedFlipOn);
    let statements = flip_compiler_statements(
        &active,
        &prior,
        &candidate,
        ReviewedFieldEncryptionHistory::RetainPlaintextHistory,
    );
    let target_fingerprint =
        encrypted_flip_target_fingerprint(database, &prior, &candidate, &statements).await;
    let source = encrypted_flip_source(FlipSourceRequest {
        id: "retain-secret",
        current: &active,
        prior: &prior,
        candidate: &candidate,
        final_fingerprint: &target_fingerprint,
        history: ReviewedFieldEncryptionHistory::RetainPlaintextHistory,
        rehearsed_rows: 5,
        pre_sql: None,
    });
    let package = prepare_and_load_reviewed(
        &active,
        &prior,
        Variant::EncryptedFlipOn,
        &target_fingerprint,
        source,
    );
    RetainFlip {
        active,
        prior,
        candidate,
        target_fingerprint,
        package,
    }
}

/// The interlock and the operator preflight read the frozen snapshot Submit
/// stores. A frozen Create and a frozen Patch that set the field, with no
/// request-target copy beside them, still hold its plaintext: the preflight
/// counts both and the retain-plaintext flip refuses until they are erased.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_field_encryption_flip_sees_frozen_effect_plaintext() {
    let database = TestDatabase::create(1).await;
    let RetainFlip {
        active,
        prior,
        candidate,
        package,
        ..
    } = retain_flip_scenario(&database).await;
    let plaintext = ["frozen-create-canary", "frozen-patch-canary"];
    let writes = [
        FrozenWrite::Create {
            record: Uuid::from_u128(0xFE80),
        },
        FrozenWrite::Patch {
            record: Uuid::from_u128(1),
            base_revision: 1,
        },
    ];
    let requests = [Uuid::from_u128(0xFE81), Uuid::from_u128(0xFE82)];
    for ((request_id, write), value) in requests.iter().zip(writes).zip(plaintext) {
        let snapshot = frozen_snapshot(
            &active.activation_id,
            FrozenEffect {
                entity: "asset",
                write,
                field: "secret",
                before: None,
                after: serde_json::json!(value),
            },
            None,
        );
        database
            .admin
            .execute(
                "INSERT INTO registry_internal.registry_proposal_state
                     (action_id, proposal_id, owner_reference, state,
                      submission_version, workflow_revision)
                 VALUES ('encryption-request', $1, 'owner:hash', 'cancelled', 1, 1)",
                &[request_id],
            )
            .await
            .expect("frozen request state inserts");
        database
            .admin
            .execute(
                "INSERT INTO registry_internal.registry_proposal_submissions
                     (action_id, proposal_id, submission_version, input_revision,
                      contract_fingerprint, effect_digest, snapshot)
                 VALUES ('encryption-request', $1, 1, 1, $2, $3, $4)",
                &[
                    request_id,
                    &snapshot["contractFingerprint"].as_str().unwrap(),
                    &snapshot["effectDigest"].as_str().unwrap(),
                    &snapshot,
                ],
            )
            .await
            .expect("frozen submission inserts");
    }

    let predecessor_baseline =
        CompiledRegistryMigrationBaseline::from_compiled(&active.package_digest, &prior);
    let (mut migration, migration_task) = database.connect_migration().await;
    let report = preflight_field_encryption_backfill(
        &mut migration,
        FieldEncryptionBackfillPreflightRequest {
            posture: package.posture(),
            expected: &active,
            migration_role: &database.migration_role,
            timeouts: FieldEncryptionBackfillTimeouts::new(
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .expect("preflight timeouts are bounded"),
            registry: &candidate,
            plan: package
                .reviewed_migration_plan()
                .expect("the successor carries its reviewed plan"),
            predecessor_baseline: Some(&predecessor_baseline),
            target_package_revision: package.package_digest(),
            field_encryption: None,
        },
    )
    .await
    .expect("the operator preflight reads frozen snapshots");
    migration_task.abort();
    let field = &report.steps[0].fields[0];
    assert_eq!(field.proposal_target_row_count, 0);
    assert_eq!(
        field.proposal_submission_row_count, 2,
        "the preflight counts each frozen effect that sets the field"
    );

    let keys = flip_key_source();
    let refused = apply_flip(&database, &package, &active, &keys, None)
        .await
        .expect_err("retain mode refuses frozen effect plaintext");
    assert_eq!(
        refused,
        MigrationError::FieldEncryptionRetainedProposalSnapshots {
            entity_id: "asset".to_owned(),
            field_id: "secret".to_owned(),
        }
    );
    assert_flip_value_free(&refused, &plaintext.map(str::to_owned));
    assert_plaintext_column_present(&database, &prior).await;
    database.cleanup().await;
}

/// A reviewed flip of the first encrypted field can be abandoned when its
/// precondition fails before anything commits. An older stopped attempt that
/// already owns the first key binding must keep that binding and its pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_field_encryption_flip_precondition_refusal_stays_revertible() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");

    let prior = compile_variant(Variant::EncryptedBase);
    let initial_fingerprint = initial_fingerprint(&database, &prior).await;
    let initial =
        prepare_and_load_initial_variant(Variant::EncryptedBase, &prior, &initial_fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("first-field scenario initial package activates");
    seed_flip_rows(
        &database,
        &prior,
        &["precondition-fixture".to_owned()],
        false,
    )
    .await;

    let candidate = compile_variant(Variant::EncryptedFlipOn);
    let history = ReviewedFieldEncryptionHistory::EraseAndRebaseline;
    let statements = flip_compiler_statements(&active, &prior, &candidate, history);
    let target_fingerprint =
        encrypted_flip_target_fingerprint(&database, &prior, &candidate, &statements).await;
    let source = encrypted_flip_source(FlipSourceRequest {
        id: "refused-secret",
        current: &active,
        prior: &prior,
        candidate: &candidate,
        final_fingerprint: &target_fingerprint,
        history,
        rehearsed_rows: 1,
        pre_sql: Some("SELECT false"),
    });
    let package = prepare_and_load_reviewed(
        &active,
        &prior,
        Variant::EncryptedFlipOn,
        &target_fingerprint,
        source,
    );
    let keys = flip_key_source();
    assert_no_field_encryption_keys(&database).await;

    let refusal = apply_flip(&database, &package, &active, &keys, None)
        .await
        .expect_err("the authored precondition refuses the flip");
    assert_eq!(refusal, MigrationError::ApplyFailed);
    assert_no_field_encryption_keys(&database).await;
    for step_id in ["seal-secret", "drop-secret-plaintext"] {
        assert_eq!(
            step_snapshot(&database, &package, step_id).await,
            ("pending".to_owned(), None, 0)
        );
    }
    verify_catalog_identity_for_catalog(
        &database.admin,
        &active,
        &ExpectedManagedCatalog::compiled(&prior),
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the active identity and exact catalog survive the refusal");
    assert_non_ready_target(&database, &active, &package, "failed").await;
    let pinned_activation_id = activation_at(&database, 2).await;

    let assessed = reconcile(&database, &package, &active, &prior, false)
        .await
        .expect("the refused flip is assessed");
    assert_eq!(assessed.outcome, ReconcileOutcome::Revertible);
    assert_eq!(assessed.active_catalog_finding, None);
    assert!(assessed.target_catalog_finding.is_some());
    assert_eq!(assessed.durable_step_progress, Some(false));
    assert!(!assessed.executed);
    assert_non_ready_target(&database, &active, &package, "failed").await;
    assert_eq!(activation_at(&database, 2).await, pinned_activation_id);
    assert_no_field_encryption_keys(&database).await;

    // Recreate the state left by an older apply that bound the first key
    // to this activation before it evaluated the precondition.
    let (migration, task) = database.connect_migration().await;
    FieldEncryptionService::activate(
        &keys.provider,
        candidate.registry_id(),
        &pinned_activation_id,
        &keys.secrets,
        &migration,
    )
    .await
    .map(drop)
    .expect("the synthetic provider binds the first key to the stopped activation");
    drop(migration);
    task.abort();
    assert_eq!(
        field_key_rows_bound_to(&database, &pinned_activation_id).await,
        1
    );

    let assessed = reconcile(&database, &package, &active, &prior, false)
        .await
        .expect("the older stopped attempt is assessed");
    assert_eq!(assessed.outcome, ReconcileOutcome::Unresolvable);
    assert_eq!(assessed.active_catalog_finding, None);
    assert_eq!(assessed.durable_step_progress, Some(false));
    assert_eq!(
        assessed.unresolvable_reason,
        Some("the first field-encryption key is bound to the stopped activation")
    );
    assert!(!assessed.executed);
    let refused = reconcile(&database, &package, &active, &prior, true)
        .await
        .expect_err("reconciliation cannot abandon a target that owns the first key binding");
    let reason = assessed
        .unresolvable_reason
        .expect("assessment names the durable key binding");
    assert!(refused.to_string().contains(reason));
    assert_eq!(
        refused,
        ReconcileError::Unresolvable {
            reason,
            target_catalog_finding: assessed.target_catalog_finding,
            active_catalog_finding: assessed.active_catalog_finding,
        }
    );
    assert_non_ready_target(&database, &active, &package, "failed").await;
    assert_eq!(activation_at(&database, 2).await, pinned_activation_id);
    assert_eq!(
        field_key_rows_bound_to(&database, &pinned_activation_id).await,
        1
    );
    database.cleanup().await;
}

/// The normalized-duplicate preflight: two rows whose plaintexts collide only
/// after the declared blind-index normalization refuse the whole flip before
/// any chunk seals or any compiler DDL commits, naming the duplicate record
/// ids and never the values. The plaintext column and every value survive
/// untouched, no key or flip boundary is recorded, and the target stays revertible.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_field_encryption_flip_refuses_normalized_duplicates_value_free() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");

    let prior = compile_variant(Variant::EncryptedBase);
    let initial_fingerprint = initial_fingerprint(&database, &prior).await;
    let initial =
        prepare_and_load_initial_variant(Variant::EncryptedBase, &prior, &initial_fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("duplicate scenario initial package activates");
    // Put the normalized collision on opposite sides of the 512-row scan
    // boundary so both operator and apply preflights prove cross-page state.
    let mut secrets = (0..513)
        .map(|index| format!("unique-secret-{index}"))
        .collect::<Vec<_>>();
    secrets[0] = "dup-canary".to_owned();
    secrets[512] = "DUP-CANARY".to_owned();
    seed_flip_rows(&database, &prior, &secrets, false).await;

    let candidate = compile_variant(Variant::EncryptedFlipOn);
    let statements = flip_compiler_statements(
        &active,
        &prior,
        &candidate,
        ReviewedFieldEncryptionHistory::EraseAndRebaseline,
    );
    let target_fingerprint =
        encrypted_flip_target_fingerprint(&database, &prior, &candidate, &statements).await;
    let source = encrypted_flip_source(FlipSourceRequest {
        id: "duplicate-secret",
        current: &active,
        prior: &prior,
        candidate: &candidate,
        final_fingerprint: &target_fingerprint,
        history: ReviewedFieldEncryptionHistory::EraseAndRebaseline,
        rehearsed_rows: secrets.len() as u64,
        pre_sql: None,
    });
    let package = prepare_and_load_reviewed(
        &active,
        &prior,
        Variant::EncryptedFlipOn,
        &target_fingerprint,
        source,
    );
    let predecessor_baseline =
        CompiledRegistryMigrationBaseline::from_compiled(&active.package_digest, &prior);
    let (mut migration, migration_task) = database.connect_migration().await;
    let report = preflight_field_encryption_backfill(
        &mut migration,
        FieldEncryptionBackfillPreflightRequest {
            posture: package.posture(),
            expected: &active,
            migration_role: &database.migration_role,
            timeouts: FieldEncryptionBackfillTimeouts::new(
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .expect("preflight timeouts are bounded"),
            registry: &candidate,
            plan: package
                .reviewed_migration_plan()
                .expect("the successor carries its reviewed plan"),
            predecessor_baseline: Some(&predecessor_baseline),
            target_package_revision: package.package_digest(),
            field_encryption: None,
        },
    )
    .await
    .expect("the operator preflight reports normalized collisions");
    migration_task.abort();
    let field = &report.steps[0].fields[0];
    assert_eq!(field.plaintext_row_count, secrets.len() as u64);
    assert_eq!(field.journal_row_count, secrets.len() as u64);
    assert_eq!(
        field.duplicate_record_ids,
        vec![
            Uuid::from_u128(1).to_string(),
            Uuid::from_u128(513).to_string()
        ]
    );
    let keys = flip_key_source();
    assert_no_field_encryption_keys(&database).await;

    let refused = apply_flip(&database, &package, &active, &keys, None).await;
    let error = refused.expect_err("the normalized duplicate refuses the flip");
    assert_eq!(
        error,
        MigrationError::FieldEncryptionLookupCollision {
            entity_id: "asset".to_owned(),
            record_ids: vec![
                Uuid::from_u128(1).to_string(),
                Uuid::from_u128(513).to_string()
            ],
        }
    );
    assert_flip_value_free(&error, &secrets);
    assert_no_field_encryption_keys(&database).await;
    assert_non_ready_target(&database, &active, &package, "failed").await;
    let step = step_snapshot(&database, &package, "seal-secret").await;
    assert_eq!(step.0, "pending");
    assert_eq!(step.2, 0);
    assert_plaintext_column_present(&database, &prior).await;

    let entity = &candidate.entities()["asset"];
    let table = quote(&entity.physical_table);
    let envelope_columns: i64 = database
        .admin
        .query_one(
            "SELECT count(*)
             FROM information_schema.columns
             WHERE table_schema = 'registry_data'
               AND table_name = $1
               AND column_name = $2",
            &[
                &entity.physical_table,
                &entity.fields["secret"].physical_name,
            ],
        )
        .await
        .expect("envelope column presence reads")
        .get(0);
    assert_eq!(
        envelope_columns, 0,
        "the preflight refuses before the compiler DDL adds the envelope column"
    );

    let plaintext_column = quote(&prior.entities()["asset"].fields["secret"].physical_name);
    let surviving = database
        .admin
        .query(
            &format!("SELECT {plaintext_column} FROM registry_data.{table} ORDER BY record_id"),
            &[],
        )
        .await
        .expect("surviving plaintext reads");
    let surviving = surviving
        .into_iter()
        .map(|row| row.get::<_, String>(0))
        .collect::<Vec<_>>();
    assert_eq!(
        surviving, secrets,
        "every plaintext value survives untouched"
    );
    assert_flip_boundary_absent(&database).await;

    let assessed = reconcile(&database, &package, &active, &prior, false)
        .await
        .expect("the refused flip is assessed");
    assert_eq!(assessed.outcome, ReconcileOutcome::Revertible);
    assert_eq!(assessed.active_catalog_finding, None);
    assert_eq!(assessed.durable_step_progress, Some(false));
    database.cleanup().await;
}

/// The pre-drop content verification: an administrator who re-introduces
/// plaintext after the last sealing chunk but before the reviewed `DROP
/// COLUMN` must fail the resumed apply closed. The step keeps its durable
/// checkpoint, the plaintext column survives, and the refusal carries no
/// value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_field_encryption_flip_fails_closed_when_plaintext_returns_before_the_drop() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");

    let prior = compile_variant(Variant::EncryptedBase);
    let initial_fingerprint = initial_fingerprint(&database, &prior).await;
    let initial =
        prepare_and_load_initial_variant(Variant::EncryptedBase, &prior, &initial_fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("pre-drop scenario initial package activates");
    let secrets = (0..5)
        .map(|index| format!("predrop-secret-{index}"))
        .collect::<Vec<_>>();
    seed_flip_rows(&database, &prior, &secrets, false).await;

    let candidate = compile_variant(Variant::EncryptedFlipOn);
    let statements = flip_compiler_statements(
        &active,
        &prior,
        &candidate,
        ReviewedFieldEncryptionHistory::EraseAndRebaseline,
    );
    let target_fingerprint =
        encrypted_flip_target_fingerprint(&database, &prior, &candidate, &statements).await;
    let source = encrypted_flip_source(FlipSourceRequest {
        id: "predrop-secret",
        current: &active,
        prior: &prior,
        candidate: &candidate,
        final_fingerprint: &target_fingerprint,
        history: ReviewedFieldEncryptionHistory::EraseAndRebaseline,
        rehearsed_rows: 5,
        pre_sql: None,
    });
    let package = prepare_and_load_reviewed(
        &active,
        &prior,
        Variant::EncryptedFlipOn,
        &target_fingerprint,
        source,
    );
    let keys = flip_key_source();

    // Five rows in chunks of two: chunks 1-3 seal every row, and the fourth
    // chunk is the drain that verifies and would close the step.
    let interrupted = apply_flip(&database, &package, &active, &keys, Some(3)).await;
    let error = interrupted.expect_err("the injected fault interrupts after every sealing chunk");
    assert_eq!(error, MigrationError::ApplyFailed);
    let checkpoint = step_snapshot(&database, &package, "seal-secret").await;
    assert_eq!(checkpoint.0, "applying");
    assert_eq!(checkpoint.1, Some(Uuid::from_u128(5)));
    assert_eq!(checkpoint.2, 5);
    assert_non_ready_target(&database, &active, &package, "applying").await;

    let restored = "admin-restore-canary".to_owned();
    let entity = &prior.entities()["asset"];
    let table = quote(&entity.physical_table);
    let plaintext = quote(&entity.fields["secret"].physical_name);
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{table} SET {plaintext} = $1
                 WHERE record_id = $2"
            ),
            &[&restored, &Uuid::from_u128(1)],
        )
        .await
        .expect("administrator re-introduces plaintext between chunks");

    let mut canaries = secrets.clone();
    canaries.push(restored);
    let refused = apply_flip(&database, &package, &active, &keys, None).await;
    let error = refused.expect_err("the drain verification refuses the returned plaintext");
    assert_eq!(error, MigrationError::ApplyFailed);
    assert_flip_value_free(&error, &canaries);
    assert_non_ready_target(&database, &active, &package, "failed").await;
    assert_eq!(
        step_snapshot(&database, &package, "seal-secret").await,
        checkpoint,
        "the failed drain leaves the durable checkpoint resumable"
    );
    assert_plaintext_column_present(&database, &prior).await;
    assert_flip_boundary_absent(&database).await;
    let envelope = quote(&candidate.entities()["asset"].fields["secret"].physical_name);
    let sealed = database
        .admin
        .query_one(
            &format!(
                "SELECT count(*) FILTER (WHERE {envelope} IS NOT NULL)::bigint
                 FROM registry_data.{table}"
            ),
            &[],
        )
        .await
        .expect("sealed envelope state reads");
    assert_eq!(
        sealed.get::<_, i64>(0),
        5,
        "the sealed envelopes survive the refusal"
    );
    database.cleanup().await;
}

fn assert_flip_value_free(error: &MigrationError, canaries: &[String]) {
    let diagnostic = format!("{error:?} {error}").to_lowercase();
    for canary in canaries {
        assert!(
            !diagnostic.contains(&canary.to_lowercase()),
            "the refusal must not echo a sealed value"
        );
    }
}

#[derive(Clone, Copy)]
enum Variant {
    Base,
    SubjectWithoutLog,
    SubjectWithLog,
    RankRequired,
    LegacyRemoved,
    BatchAddedRequired,
    PatternAdded,
    PatternTightened,
    PatternLoosened,
    PatternInvalid,
    PatternQuoted,
    EncryptedBase,
    EncryptedFlipOn,
    /// The encrypted unique lookup after its normalization list gains the
    /// Unicode steps, over the same column and uniqueness as `EncryptedFlipOn`.
    EncryptedUnicodeLookup,
    /// An encrypted unique lookup that strips separators, the predecessor
    /// shape of a re-index whose new digests can meet stored ones.
    EncryptedSeparatorLookup,
    /// `EncryptedFlipOn` with `nfc` added before `uppercase`.
    EncryptedNfcUppercaseLookup,
    /// Two encrypted unique lookups, `secret` and `alias`, both upper-casing.
    EncryptedPairLookups,
    /// `EncryptedPairLookups` with `nfc` added to both lists.
    EncryptedPairNfcLookups,
    /// An encrypted lookup that is not unique, upper-casing.
    EncryptedSharedLookup,
    /// `EncryptedSharedLookup` with `nfc` added to its list.
    EncryptedSharedNfcLookup,
    /// A `link` Record type shaped like a membership source, without the
    /// declaration.
    MembershipFields,
    /// `MembershipFields` declaring `link` as a membership source.
    MembershipDeclared,
}

#[derive(Clone, Copy)]
enum AssertionMode {
    True,
    False,
    /// True, but only after it outlasts the statement timeout the migration
    /// declares, so activation cancels it.
    OutlastsStatementTimeout,
}

/// The statement timeout a backfill source declares, and the shorter one it
/// declares when an assertion is written to outlast it.
fn declared_statement_timeout_ms(pre: AssertionMode, post: AssertionMode) -> u64 {
    if matches!(pre, AssertionMode::OutlastsStatementTimeout)
        || matches!(post, AssertionMode::OutlastsStatementTimeout)
    {
        200
    } else {
        5_000
    }
}

async fn false_assertion_refusals_are_closed() {
    for (pre, post) in [
        (AssertionMode::False, AssertionMode::True),
        (AssertionMode::True, AssertionMode::False),
    ] {
        let database = TestDatabase::create(1).await;
        database
            .admin
            .batch_execute("CREATE EXTENSION btree_gist")
            .await
            .expect("administrator installs extension");
        let base = compile_variant(Variant::Base);
        let fingerprint = initial_fingerprint(&database, &base).await;
        let initial = prepare_and_load_initial(&base, &fingerprint);
        let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
            .await
            .expect("assertion scenario initial package activates");
        seed_backfill_rows(&database, &base, 1).await;
        let required = compile_variant(Variant::RankRequired);
        let target_fingerprint = required_target_fingerprint(&database, &required).await;
        let source = backfill_source(BackfillSourceRequest {
            id: if matches!(pre, AssertionMode::False) {
                "false-pre"
            } else {
                "false-post"
            },
            current: &active,
            prior: &base,
            candidate: &required,
            final_fingerprint: &target_fingerprint,
            pre,
            post,
            rehearsed_rows: 1,
        });
        let package = prepare_and_load_reviewed(
            &active,
            &base,
            Variant::RankRequired,
            &target_fingerprint,
            source,
        );
        let refused = apply(
            &database,
            &package,
            ApplyPrecondition::Successor { current: &active },
        )
        .await;
        assert_value_free(refused.err(), MigrationError::ApplyFailed);
        assert_non_ready_target(&database, &active, &package, "failed").await;
        let step = step_snapshot(&database, &package, "backfill-rank").await;
        if matches!(pre, AssertionMode::False) {
            assert_eq!(step.0, "pending");
        } else {
            assert_eq!(step.0, "completed");
        }
        database.cleanup().await;
    }
}

async fn row_count_mismatch_is_closed() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("row mismatch initial package activates");
    seed_backfill_rows(&database, &base, 2).await;
    let required = compile_variant(Variant::RankRequired);
    let target_fingerprint = required_target_fingerprint(&database, &required).await;
    let source = backfill_source(BackfillSourceRequest {
        id: "row-count-mismatch",
        current: &active,
        prior: &base,
        candidate: &required,
        final_fingerprint: &target_fingerprint,
        pre: AssertionMode::True,
        post: AssertionMode::True,
        rehearsed_rows: 2,
    });
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        source,
    );
    let entity = &base.entities()["asset"];
    let table = quote(&entity.physical_table);
    // A split apply refuses a trigger its migrations do not create before
    // any step runs, so the fault that makes the backfill update touch no row
    // is a rule the administrator installs.
    database
        .admin
        .batch_execute(&format!(
            "CREATE RULE migration_test_skip_update AS
                 ON UPDATE TO registry_data.{table} DO INSTEAD NOTHING"
        ))
        .await
        .expect("administrator installs a row-count fault rule");
    let refused = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_value_free(refused.err(), MigrationError::ApplyFailed);
    assert_non_ready_target(&database, &active, &package, "failed").await;
    let step = step_snapshot(&database, &package, "backfill-rank").await;
    assert_eq!(step.0, "pending");
    assert_eq!(step.2, 0);
    database.cleanup().await;
}

async fn lock_timeout_is_bounded() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("timeout scenario initial package activates");
    seed_backfill_rows(&database, &base, 1).await;
    let required = compile_variant(Variant::RankRequired);
    let target_fingerprint = required_target_fingerprint(&database, &required).await;
    let source = backfill_source(BackfillSourceRequest {
        id: "lock-timeout",
        current: &active,
        prior: &base,
        candidate: &required,
        final_fingerprint: &target_fingerprint,
        pre: AssertionMode::True,
        post: AssertionMode::True,
        rehearsed_rows: 1,
    });
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        source,
    );
    let table = quote(&base.entities()["asset"].physical_table);
    let (mut blocker_client, blocker_task) = database.connect_migration().await;
    let blocker = blocker_client
        .transaction()
        .await
        .expect("lock blocker transaction starts");
    blocker
        .batch_execute(&format!(
            "LOCK TABLE registry_data.{table} IN ACCESS EXCLUSIVE MODE"
        ))
        .await
        .expect("lock blocker holds the entity table");
    let refused = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_value_free(refused.err(), MigrationError::ApplyFailed);
    blocker.rollback().await.expect("lock blocker rolls back");
    blocker_task.abort();
    assert_non_ready_target(&database, &active, &package, "failed").await;
    database.cleanup().await;
}

/// A reviewed step PostgreSQL refuses fails `apply` with the SQLSTATE and the
/// object names the server reported, never its message or a statement value.
async fn refused_step_reports_its_sqlstate() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs extension");
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    let initial = prepare_and_load_initial(&base, &fingerprint);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .expect("refused-step scenario initial package activates");
    seed_backfill_rows(&database, &base, 1).await;
    let required = compile_variant(Variant::RankRequired);
    let target_fingerprint = required_target_fingerprint(&database, &required).await;
    let entity = &required.entities()["asset"];
    let canary = "apply-statement-canary";
    let source = backfill_source_with_steps(
        BackfillSourceRequest {
            id: "rank-uncastable",
            current: &active,
            prior: &base,
            candidate: &required,
            final_fingerprint: &target_fingerprint,
            pre: AssertionMode::True,
            post: AssertionMode::True,
            rehearsed_rows: 1,
        },
        Some(format!(
            "UPDATE registry_data.{} SET {} = '{canary}' WHERE record_id = ANY($1::pg_catalog.uuid[])",
            entity.physical_table, entity.fields["rank"].physical_name
        )),
        true,
    );
    let package = prepare_and_load_reviewed(
        &active,
        &base,
        Variant::RankRequired,
        &target_fingerprint,
        source,
    );
    let refused = apply(
        &database,
        &package,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect_err("PostgreSQL refuses the reviewed step's constant");
    let MigrationError::StatementFailed(failure) = &refused else {
        panic!("the refusal carries the PostgreSQL failure: {refused:?}");
    };
    assert_eq!(failure.sqlstate.as_deref(), Some("22P02"));
    let rendered = format!("{refused} {refused:?}");
    assert!(
        rendered.contains("SQLSTATE 22P02 (data exception)"),
        "the refusal names the SQLSTATE and its class: {rendered}"
    );
    assert!(
        !rendered.contains(canary),
        "the refusal carries no value from the statement: {rendered}"
    );
    assert_value_free(Some(refused.clone()), refused);
    assert_non_ready_target(&database, &active, &package, "failed").await;
    database.cleanup().await;
}

/// Open one import authority under the named activation, as an operator
/// would have before the activation under test.
async fn open_raw_import_authority(database: &TestDatabase, activation_id: &str) -> Uuid {
    let authority_id = Uuid::new_v4();
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_import_authorities
                 (authority_id, entity_id, profile_id, operation, max_items,
                  activation_id, expires_at, operator_reference, reason_reference)
             VALUES ($1, 'asset', 'loader', 'create', 5, $2::text::uuid,
                     now() + interval '1 day', 'operator-hash', 'reason-hash')",
            &[&authority_id, &activation_id],
        )
        .await
        .expect("administrator opens an import authority");
    authority_id
}

async fn import_authority_status(database: &TestDatabase, authority_id: Uuid) -> (String, bool) {
    let row = database
        .admin
        .query_one(
            "SELECT status, closed_at IS NOT NULL
               FROM registry_internal.registry_import_authorities
              WHERE authority_id = $1",
            &[&authority_id],
        )
        .await
        .expect("administrator reads the import authority");
    (row.get(0), row.get(1))
}

/// The import authority transitions the activation recorded for one
/// authority, oldest first.
fn import_authority_records(database: &TestDatabase, authority_id: Uuid) -> Vec<serde_json::Value> {
    database
        .activation_audit_entries()
        .into_iter()
        .filter(|entry| {
            entry["schema"] == "breg-import-authority-audit/v2"
                && entry["correlation"] == authority_id.to_string()
        })
        .map(|mut entry| {
            assert_eq!(entry["phase"], "response");
            entry["record"].take()
        })
        .collect()
}

fn compile_variant(variant: Variant) -> CompiledRegistry {
    let module_bytes = module_bytes(variant);
    let module = parse_module_yaml(&module_bytes).expect("test module parses");
    let project_bytes = project_bytes(&module_digest(&module));
    let project = parse_project_yaml(&project_bytes).expect("test project parses");
    compile_project(&project, &[module], CompileProfile::Production)
        .expect("test Registry compiles")
}

fn project_bytes(digest: &str) -> Vec<u8> {
    format!(
        r#"{{"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject","project":{{"id":"migration-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://migration.example.test"}},"package":{{"sourceRevision":"{SOURCE_REVISION}"}},"manifestProjection":{{"accessProfile":"reader","classificationCeiling":"internal","catalog":{{"baseUrl":"https://migration.example.test","title":"Migration Registry","publisher":{{"id":"migration-registry-authority","name":"Migration Publisher"}}}},"authorities":[{{"id":"migration-registry-authority","name":"Migration Publisher"}}],"publicServices":[{{"id":"migration-registry-service","title":"Migration Registry","competentAuthority":"migration-registry-authority"}}],"datasets":[{{"id":"migration-registry","title":"Migration Dataset","owner":"Migration Publisher","status":"active"}}],"dataServices":[{{"id":"migration-registry-data-service","title":"Migration Registry","endpointUrl":"https://migration.example.test","servesDatasets":["migration-registry"]}}]}},"datasets":{{"migration-registry": {{}}}},"modules":{{"core":{{"version":"1","digest":"{digest}"}}}}}}"#
    )
    .into_bytes()
}

fn module_bytes(variant: Variant) -> Vec<u8> {
    if matches!(
        variant,
        Variant::MembershipFields | Variant::MembershipDeclared
    ) {
        let mut source: serde_json::Value =
            serde_json::from_slice(&module_bytes(Variant::Base)).unwrap();
        let mut link = serde_json::json!({
            "primaryDataset":"migration-registry","route":"links","mutationMode":"mutable",
            "fields":[
                {"id":"asset","type":"reference","target":"asset","classification":"internal"},
                {"id":"principal","type":"string","maximumLength":32,"classification":"internal"},
                {"id":"active","type":"boolean","classification":"internal"}
            ],
            "accessProfiles":{"reader":{"requiredScopes":["records:write"],"rowBoundaries":"unrestricted",
                "principalClaim":"principal","operations":["get"],"readableFields":["asset"]}}
        });
        if matches!(variant, Variant::MembershipDeclared) {
            link["membership"] = serde_json::json!({"key":"asset","principal":"principal","active":"active","profiles":["reader"]});
            // The successor also installs a read policy on the retained table.
            link["accessProfiles"]["auditor"] = serde_json::json!({
                "requiredScopes":["records:audit"],"rowBoundaries":"unrestricted",
                "principalClaim":"principal","operations":["get"],"readableFields":["asset"]
            });
        }
        source["recordTypes"]["link"] = link;
        return serde_json::to_vec(&source).unwrap();
    }
    if matches!(
        variant,
        Variant::SubjectWithoutLog | Variant::SubjectWithLog
    ) {
        let mut source: serde_json::Value =
            serde_json::from_slice(&module_bytes(Variant::Base)).unwrap();
        source["recordTypes"]["asset"]["fields"][0]["required"] = serde_json::json!(true);
        if matches!(variant, Variant::SubjectWithLog) {
            source["recordTypes"]["asset"]["accessLog"] =
                serde_json::json!({"subjectField":"code"});
        }
        return serde_json::to_vec(&source).unwrap();
    }
    let rank_required = if matches!(variant, Variant::RankRequired | Variant::LegacyRemoved) {
        r#","required":true"#
    } else {
        ""
    };
    let legacy = if matches!(variant, Variant::LegacyRemoved) {
        ""
    } else {
        r#",{"id":"legacy","type":"string","maximumLength":16,"classification":"internal"}"#
    };
    let batch = if matches!(variant, Variant::BatchAddedRequired) {
        r#",{"id":"batch","type":"string","maximumLength":16,"classification":"internal","required":true}"#
    } else {
        ""
    };
    let pattern = match variant {
        Variant::PatternAdded => Some("^[0-9]+$"),
        Variant::PatternTightened => Some("^[0-9]{13}$"),
        Variant::PatternLoosened => Some("[0-9]"),
        Variant::PatternInvalid => Some("["),
        Variant::PatternQuoted => Some(r"^a'\\b$"),
        _ => None,
    };
    let legacy = if let Some(pattern) = pattern {
        format!(
            ",{{\"id\":\"legacy\",\"type\":\"string\",\"maximumLength\":16,\"classification\":\"internal\",\"pattern\":{}}}",
            serde_json::to_string(pattern).unwrap()
        )
    } else {
        legacy.to_owned()
    };
    let secret = match variant {
        Variant::EncryptedBase => {
            r#",{"id":"secret","type":"string","maximumLength":256,"classification":"restricted"}"#
        }
        Variant::EncryptedFlipOn => {
            r#",{"id":"secret","type":"string","maximumLength":256,"classification":"restricted","encrypted":true,"lookup":{"normalization":["uppercase"],"unique":true}}"#
        }
        Variant::EncryptedUnicodeLookup => {
            r#",{"id":"secret","type":"string","maximumLength":256,"classification":"restricted","encrypted":true,"lookup":{"normalization":["nfc","case-fold"],"unique":true}}"#
        }
        Variant::EncryptedSeparatorLookup => {
            r#",{"id":"secret","type":"string","maximumLength":256,"classification":"restricted","encrypted":true,"lookup":{"normalization":["remove-separators"],"unique":true}}"#
        }
        Variant::EncryptedNfcUppercaseLookup | Variant::EncryptedPairNfcLookups => {
            r#",{"id":"secret","type":"string","maximumLength":256,"classification":"restricted","encrypted":true,"lookup":{"normalization":["nfc","uppercase"],"unique":true}}"#
        }
        Variant::EncryptedPairLookups => {
            r#",{"id":"secret","type":"string","maximumLength":256,"classification":"restricted","encrypted":true,"lookup":{"normalization":["uppercase"],"unique":true}}"#
        }
        Variant::EncryptedSharedLookup => {
            r#",{"id":"secret","type":"string","maximumLength":256,"classification":"restricted","encrypted":true,"lookup":{"normalization":["uppercase"],"unique":false}}"#
        }
        Variant::EncryptedSharedNfcLookup => {
            r#",{"id":"secret","type":"string","maximumLength":256,"classification":"restricted","encrypted":true,"lookup":{"normalization":["nfc","uppercase"],"unique":false}}"#
        }
        _ => "",
    };
    let alias = match variant {
        Variant::EncryptedPairLookups => {
            r#",{"id":"alias","type":"string","maximumLength":256,"classification":"restricted","encrypted":true,"lookup":{"normalization":["uppercase"],"unique":true}}"#
        }
        Variant::EncryptedPairNfcLookups => {
            r#",{"id":"alias","type":"string","maximumLength":256,"classification":"restricted","encrypted":true,"lookup":{"normalization":["nfc","uppercase"],"unique":true}}"#
        }
        _ => "",
    };
    format!(
        r#"{{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{{"asset":{{"primaryDataset":"migration-registry","route":"assets","mutationMode":"create-only","fields":[{{"id":"code","type":"string","maximumLength":8,"classification":"internal"}},{{"id":"rank","type":"int64","classification":"internal"{rank_required}}}{legacy}{batch}{secret}{alias}],"accessProfiles":{{"reader":{{"requiredScopes":["records:write"],"rowBoundaries":"unrestricted","principalClaim":"principal","operations":["create","get","list"],"readableFields":["code"],"writableFields":["code"]}}}}}}}}}}"#
    )
    .into_bytes()
}

fn prepare_and_load_initial(registry: &CompiledRegistry, fingerprint: &str) -> VerifiedPackage {
    prepare_and_load_initial_variant(Variant::Base, registry, fingerprint)
}

fn prepare_and_load_initial_variant(
    variant: Variant,
    registry: &CompiledRegistry,
    fingerprint: &str,
) -> VerifiedPackage {
    let prepared = prepare_package(build_request(
        variant,
        None,
        fingerprint,
        PackageMigrationPlanInput::InitialCompiledDdl,
    ))
    .expect("initial package prepares");
    let loaded = publish_and_load(prepared, local_context());
    assert_eq!(loaded.registry(), registry);
    loaded
}

fn prepare_and_load_reviewed(
    current: &ExpectedRegistryIdentity,
    prior: &CompiledRegistry,
    variant: Variant,
    fingerprint: &str,
    source: ReviewedMigrationSource,
) -> VerifiedPackage {
    prepare_and_load_reviewed_as(current, prior, variant, fingerprint, source, None)
}

fn prepare_and_load_reviewed_as(
    current: &ExpectedRegistryIdentity,
    prior: &CompiledRegistry,
    variant: Variant,
    fingerprint: &str,
    source: ReviewedMigrationSource,
    release: Option<&str>,
) -> VerifiedPackage {
    let prepared = prepare_package(build_request(
        variant,
        Some(&current.package_digest),
        fingerprint,
        PackageMigrationPlanInput::ReviewedSuccessor {
            prior_registry: Box::new(prior.clone()),
            prior_schema_fingerprint: current.schema_fingerprint.clone(),
            migrations: vec![source],
        },
    ))
    .expect("reviewed package prepares");
    publish_and_load_as(prepared, local_context(), release)
}

fn build_request(
    variant: Variant,
    prior_revision: Option<&str>,
    schema_fingerprint: &str,
    migration_plan: PackageMigrationPlanInput,
) -> PackageBuildRequest {
    let module_bytes = module_bytes(variant);
    let module = parse_module_yaml(&module_bytes).expect("package module parses");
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
            bytes: module_bytes,
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: FIXTURE_JOURNEYS.to_vec(),
        },
        migration_plan,
    }
}

fn publish_and_load(
    prepared: registry_breg::package::PreparedPackage,
    context: PackageLoadContext,
) -> VerifiedPackage {
    publish_and_load_as(prepared, context, None)
}

/// Loads the package, sealed again as one that `release` built when given.
fn publish_and_load_as(
    prepared: registry_breg::package::PreparedPackage,
    context: PackageLoadContext,
    release: Option<&str>,
) -> VerifiedPackage {
    let root = publish_as(prepared, release);
    load_package(&root.path().join("package"), &context)
        .expect("published package loads with activation intent")
}

/// Publishes the package into `package` of a directory of its own.
fn publish_as(
    prepared: registry_breg::package::PreparedPackage,
    release: Option<&str>,
) -> tempfile::TempDir {
    let root = tempfile::Builder::new()
        .prefix("registry-reviewed-runtime-")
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
    if let Some(release) = release {
        let manifest = package.join("package.json");
        let mut envelope: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest).expect("package manifest reads"))
                .expect("package manifest parses");
        record_release(&mut envelope["manifest"], release);
        fs::write(
            &manifest,
            canonicalize_json(&envelope).expect("package manifest is canonical"),
        )
        .expect("package manifest writes");
        fs::remove_file(package.join("SHA256SUMS")).expect("the earlier sum file goes away");
        write_sum_file(
            &package,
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
        .expect("the package closes again");
    }
    root
}

fn local_context() -> PackageLoadContext {
    PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    }
}

struct BackfillSourceRequest<'a> {
    id: &'a str,
    current: &'a ExpectedRegistryIdentity,
    prior: &'a CompiledRegistry,
    candidate: &'a CompiledRegistry,
    final_fingerprint: &'a str,
    pre: AssertionMode,
    post: AssertionMode,
    rehearsed_rows: u64,
}

fn backfill_source(request: BackfillSourceRequest<'_>) -> ReviewedMigrationSource {
    backfill_source_with_steps(request, None, true)
}

/// The rank backfill with its update statement optionally replaced and its
/// `SET NOT NULL` step optionally left out, so a rehearsal can be handed a
/// plan PostgreSQL or activation would refuse.
fn backfill_source_with_steps(
    request: BackfillSourceRequest<'_>,
    update_sql_override: Option<String>,
    constrain_rank: bool,
) -> ReviewedMigrationSource {
    let BackfillSourceRequest {
        id,
        current,
        prior,
        candidate,
        final_fingerprint,
        pre,
        post,
        rehearsed_rows,
    } = request;
    let change = compiled_registry_change_set(prior, candidate, &current.package_digest)
        .changes
        .into_iter()
        .find(|change| change.code == CompiledRegistryChangeCode::FieldRequirednessChanged)
        .expect("rank requiredness change is classified");
    let entity = &candidate.entities()["asset"];
    let field = &entity.fields["rank"];
    let base = format!("modules/core/migrations/{id}");
    let update_path = format!("{base}/steps/backfill-rank.sql");
    let alter_path = format!("{base}/steps/set-rank-not-null.sql");
    let pre_path = format!("{base}/assertions/pre.sql");
    let post_path = format!("{base}/assertions/post.sql");
    let update_sql = update_sql_override.unwrap_or_else(|| {
        format!(
            "UPDATE registry_data.{} SET {} = 1 WHERE record_id = ANY($1::pg_catalog.uuid[])",
            entity.physical_table, field.physical_name
        )
    });
    let alter_sql = format!(
        "ALTER TABLE registry_data.{} ALTER COLUMN {} SET NOT NULL",
        entity.physical_table, field.physical_name
    );
    let true_pre = format!(
        "SELECT pg_catalog.count(*) >= 0 FROM registry_data.{}",
        entity.physical_table
    );
    let true_post = format!(
        "SELECT pg_catalog.count(*) = pg_catalog.count({}) FROM registry_data.{}",
        field.physical_name, entity.physical_table
    );
    // The assertion grammar admits no sleep, so the slow assertion counts a
    // hundred million rows of a cross join over literal values.
    let values = "(VALUES (1), (2), (3), (4), (5), (6), (7), (8), (9), (10))";
    let outlasting = format!(
        "SELECT pg_catalog.count(*) > 0 FROM {}",
        ["a", "b", "c", "d", "e", "f", "g", "h"]
            .map(|alias| format!("{values} AS {alias} (v)"))
            .join(", ")
    );
    let pre_sql = match pre {
        AssertionMode::True => true_pre,
        AssertionMode::False => "SELECT false".to_owned(),
        AssertionMode::OutlastsStatementTimeout => outlasting.clone(),
    };
    let post_sql = match post {
        AssertionMode::True => true_post,
        AssertionMode::False => "SELECT false".to_owned(),
        AssertionMode::OutlastsStatementTimeout => outlasting,
    };
    let statement_timeout_ms = declared_statement_timeout_ms(pre, post);
    let object = ReviewedMigrationObject {
        schema: "registry_data".to_owned(),
        table: entity.physical_table.clone(),
        entity_id: "asset".to_owned(),
        kind: ReviewedMigrationObjectKind::Field,
        member_id: Some("rank".to_owned()),
        physical_name: field.physical_name.clone(),
    };
    let descriptor = ReviewedMigrationDescriptor {
        id: id.to_owned(),
        change_class: CompiledRegistryChangeClass::DataBackfillRequired,
        covers: vec![ReviewedChangeCover::from(&change)],
        open_work: Vec::new(),
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        lock_timeout_ms: 50,
        statement_timeout_ms,
        steps: std::iter::once(ReviewedMigrationStepDescriptor::ChunkedBackfill {
            id: "backfill-rank".to_owned(),
            entity_id: "asset".to_owned(),
            sql_path: update_path.clone(),
            objects: vec![object.clone()],
            cursor: ChunkCursorProtocol::RecordIdUuidArray,
            chunk_size: 2,
            max_total_rows: 10,
            lock_timeout_ms: 50,
            statement_timeout_ms,
            exact_affected_rows: true,
        })
        .chain(
            constrain_rank.then(|| ReviewedMigrationStepDescriptor::TransactionalSql {
                id: "set-rank-not-null".to_owned(),
                sql_path: alter_path.clone(),
                objects: vec![object],
                affected_rows: None,
            }),
        )
        .collect(),
        pre_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "pre".to_owned(),
            sql_path: pre_path.clone(),
        }],
        post_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "post".to_owned(),
            sql_path: post_path.clone(),
        }],
        rehearsal_receipt_path: format!("{base}/rehearsal.json"),
        backup_binding_path: None,
        history: None,
    };
    reviewed_source(ReviewedSourceRequest {
        descriptor,
        current,
        final_fingerprint,
        steps: std::iter::once((update_path, update_sql))
            .chain(constrain_rank.then_some((alter_path, alter_sql)))
            .collect(),
        pre: (pre_path, pre_sql),
        post: (post_path, post_sql),
        row_assertions: vec![RehearsalRowAssertion {
            step_id: "backfill-rank".to_owned(),
            affected_rows: rehearsed_rows,
        }],
    })
}

fn added_required_source(
    id: &str,
    current: &ExpectedRegistryIdentity,
    prior: &CompiledRegistry,
    candidate: &CompiledRegistry,
    final_fingerprint: &str,
    rehearsed_rows: u64,
) -> ReviewedMigrationSource {
    let change = compiled_registry_change_set(prior, candidate, &current.package_digest)
        .changes
        .into_iter()
        .find(|change| change.code == CompiledRegistryChangeCode::FieldAddedRequired)
        .expect("the added required field is classified");
    let entity = &candidate.entities()["asset"];
    let field = &entity.fields["batch"];
    let base = format!("modules/core/migrations/{id}");
    let update_path = format!("{base}/steps/backfill-batch.sql");
    let pre_path = format!("{base}/assertions/pre.sql");
    let post_path = format!("{base}/assertions/post.sql");
    let update_sql = format!(
        "UPDATE registry_data.{} SET {} = 'reviewed-batch' WHERE record_id = ANY($1::pg_catalog.uuid[])",
        entity.physical_table, field.physical_name
    );
    let pre_sql = format!(
        "SELECT pg_catalog.count(*) >= 0 FROM registry_data.{}",
        entity.physical_table
    );
    let post_sql = format!(
        "SELECT pg_catalog.count(*) = pg_catalog.count({}) FROM registry_data.{}",
        field.physical_name, entity.physical_table
    );
    let descriptor = ReviewedMigrationDescriptor {
        id: id.to_owned(),
        change_class: CompiledRegistryChangeClass::DataBackfillRequired,
        covers: vec![ReviewedChangeCover::from(&change)],
        open_work: Vec::new(),
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        lock_timeout_ms: 50,
        statement_timeout_ms: 5_000,
        steps: vec![ReviewedMigrationStepDescriptor::ChunkedBackfill {
            id: "backfill-batch".to_owned(),
            entity_id: "asset".to_owned(),
            sql_path: update_path.clone(),
            objects: vec![ReviewedMigrationObject {
                schema: "registry_data".to_owned(),
                table: entity.physical_table.clone(),
                entity_id: "asset".to_owned(),
                kind: ReviewedMigrationObjectKind::Field,
                member_id: Some("batch".to_owned()),
                physical_name: field.physical_name.clone(),
            }],
            cursor: ChunkCursorProtocol::RecordIdUuidArray,
            chunk_size: 2,
            max_total_rows: 10,
            lock_timeout_ms: 50,
            statement_timeout_ms: 5_000,
            exact_affected_rows: true,
        }],
        pre_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "pre".to_owned(),
            sql_path: pre_path.clone(),
        }],
        post_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "post".to_owned(),
            sql_path: post_path.clone(),
        }],
        rehearsal_receipt_path: format!("{base}/rehearsal.json"),
        backup_binding_path: None,
        history: None,
    };
    reviewed_source(ReviewedSourceRequest {
        descriptor,
        current,
        final_fingerprint,
        steps: vec![(update_path, update_sql)],
        pre: (pre_path, pre_sql),
        post: (post_path, post_sql),
        row_assertions: vec![RehearsalRowAssertion {
            step_id: "backfill-batch".to_owned(),
            affected_rows: rehearsed_rows,
        }],
    })
}

/// The reviewed flip plan the engine executes: one engine-run
/// `FieldEncryptionBackfill` step with no authored SQL, an explicit history
/// choice, and the reviewed `DROP COLUMN` of the sealed plaintext column as a
/// separate transactional step the pre-drop content verification guards.
struct FlipSourceRequest<'a> {
    id: &'a str,
    current: &'a ExpectedRegistryIdentity,
    prior: &'a CompiledRegistry,
    candidate: &'a CompiledRegistry,
    final_fingerprint: &'a str,
    history: ReviewedFieldEncryptionHistory,
    rehearsed_rows: u64,
    pre_sql: Option<&'a str>,
}

fn encrypted_flip_source(request: FlipSourceRequest<'_>) -> ReviewedMigrationSource {
    let FlipSourceRequest {
        id,
        current,
        prior,
        candidate,
        final_fingerprint,
        history,
        rehearsed_rows,
        pre_sql,
    } = request;
    let change = compiled_registry_change_set(prior, candidate, &current.package_digest)
        .changes
        .into_iter()
        .find(|change| change.code == CompiledRegistryChangeCode::FieldEncryptionChanged)
        .expect("the encryption flip is classified");
    let prior_entity = &prior.entities()["asset"];
    let prior_secret = &prior_entity.fields["secret"];
    let entity = &candidate.entities()["asset"];
    let field = &entity.fields["secret"];
    let blind = field
        .encryption
        .as_ref()
        .and_then(|encryption| encryption.blind_index.as_ref())
        .expect("the flip candidate declares a blind index");
    assert_ne!(
        field.physical_name, prior_secret.physical_name,
        "the envelope column replaces the plaintext column under its own physical name"
    );
    let base = format!("modules/core/migrations/{id}");
    let drop_path = format!("{base}/steps/drop-secret-plaintext.sql");
    let pre_path = format!("{base}/assertions/pre.sql");
    let post_path = format!("{base}/assertions/post.sql");
    let drop_sql = format!(
        "ALTER TABLE registry_data.{} DROP COLUMN {}",
        entity.physical_table, prior_secret.physical_name
    );
    let assertion_sql = format!(
        "SELECT pg_catalog.count(*) >= 0 FROM registry_data.{}",
        entity.physical_table
    );
    let descriptor = ReviewedMigrationDescriptor {
        id: id.to_owned(),
        change_class: change.class,
        covers: vec![ReviewedChangeCover::from(&change)],
        open_work: Vec::new(),
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        lock_timeout_ms: 50,
        statement_timeout_ms: 5_000,
        steps: vec![
            ReviewedMigrationStepDescriptor::FieldEncryptionBackfill {
                id: "seal-secret".to_owned(),
                entity_id: "asset".to_owned(),
                objects: vec![
                    ReviewedMigrationObject {
                        schema: "registry_data".to_owned(),
                        table: entity.physical_table.clone(),
                        entity_id: "asset".to_owned(),
                        kind: ReviewedMigrationObjectKind::Field,
                        member_id: Some("secret".to_owned()),
                        physical_name: field.physical_name.clone(),
                    },
                    ReviewedMigrationObject {
                        schema: "registry_data".to_owned(),
                        table: entity.physical_table.clone(),
                        entity_id: "asset".to_owned(),
                        kind: ReviewedMigrationObjectKind::Field,
                        member_id: Some("secret#lookup".to_owned()),
                        physical_name: blind.physical_name.clone(),
                    },
                ],
                cursor: ChunkCursorProtocol::RecordIdUuidArray,
                chunk_size: 2,
                max_total_rows: 10_000,
                lock_timeout_ms: 50,
                statement_timeout_ms: 5_000,
            },
            ReviewedMigrationStepDescriptor::TransactionalSql {
                id: "drop-secret-plaintext".to_owned(),
                sql_path: drop_path.clone(),
                objects: vec![ReviewedMigrationObject {
                    schema: "registry_data".to_owned(),
                    table: entity.physical_table.clone(),
                    entity_id: "asset".to_owned(),
                    kind: ReviewedMigrationObjectKind::Field,
                    member_id: Some("secret".to_owned()),
                    physical_name: prior_secret.physical_name.clone(),
                }],
                affected_rows: None,
            },
        ],
        pre_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "pre".to_owned(),
            sql_path: pre_path.clone(),
        }],
        post_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "post".to_owned(),
            sql_path: post_path.clone(),
        }],
        rehearsal_receipt_path: format!("{base}/rehearsal.json"),
        backup_binding_path: None,
        history: Some(history),
    };
    reviewed_source(ReviewedSourceRequest {
        descriptor,
        current,
        final_fingerprint,
        steps: vec![(drop_path, drop_sql)],
        pre: (pre_path, pre_sql.unwrap_or(&assertion_sql).to_owned()),
        post: (post_path, assertion_sql),
        row_assertions: vec![RehearsalRowAssertion {
            step_id: "seal-secret".to_owned(),
            affected_rows: rehearsed_rows,
        }],
    })
}

/// The compiler delta a reviewed flip package carries: the same statement list
/// the apply executes around its reviewed steps. A probe package prepared
/// against a placeholder fingerprint is the cheapest way to read it, because
/// the statements are a pure function of the prior and candidate registries.
fn flip_compiler_statements(
    current: &ExpectedRegistryIdentity,
    prior: &CompiledRegistry,
    candidate: &CompiledRegistry,
    history: ReviewedFieldEncryptionHistory,
) -> Vec<(
    String,
    String,
    registry_breg::generated_ddl::DdlStatementKind,
)> {
    let placeholder = format!("sha256:{}", "0".repeat(64));
    let source = encrypted_flip_source(FlipSourceRequest {
        id: "encrypt-secret-probe",
        current,
        prior,
        candidate,
        final_fingerprint: &placeholder,
        history,
        rehearsed_rows: 5,
        pre_sql: None,
    });
    let probe = prepare_and_load_reviewed(
        current,
        prior,
        Variant::EncryptedFlipOn,
        &placeholder,
        source,
    );
    probe
        .manifest()
        .migration_plan
        .statements
        .iter()
        .map(|statement| (statement.id.clone(), statement.sql.clone(), statement.kind))
        .collect()
}

/// Rehearses the flip target the way the apply reaches it: the compiler's
/// non-view statements (envelope column, blind-index column, unique index)
/// arrive first, the managed read views drop, the sealed plaintext column
/// leaves, and the candidate read views are rebuilt.
async fn encrypted_flip_target_fingerprint(
    database: &TestDatabase,
    prior: &CompiledRegistry,
    candidate: &CompiledRegistry,
    statements: &[(
        String,
        String,
        registry_breg::generated_ddl::DdlStatementKind,
    )],
) -> String {
    use registry_breg::generated_ddl::DdlStatementKind;
    let entity = &candidate.entities()["asset"];
    let table = quote(&entity.physical_table);
    let plaintext = quote(&prior.entities()["asset"].fields["secret"].physical_name);
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("flip target fingerprint transaction starts");
    for (id, sql, _kind) in statements
        .iter()
        .filter(|(_, _, kind)| *kind != DdlStatementKind::View)
    {
        transaction
            .batch_execute(sql)
            .await
            .unwrap_or_else(|error| panic!("flip target rehearses {id}: {error}"));
    }
    drop_managed_views_for_fingerprint(&transaction).await;
    transaction
        .batch_execute(&format!(
            "ALTER TABLE registry_data.{table} DROP COLUMN {plaintext}"
        ))
        .await
        .expect("flip target rehearses the sealed plaintext column drop");
    create_candidate_views_for_fingerprint(&transaction, candidate, database.runtime_role.as_str())
        .await;
    let fingerprint = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(candidate),
    )
    .await
    .expect("flip target fingerprint computes");
    transaction
        .rollback()
        .await
        .expect("flip target rehearsal rolls back");
    task.abort();
    fingerprint
}

/// The local-file data-key fixture one flip apply resolves its key through,
/// mirroring the owner-only deployment shape the runtime documents.
struct FlipKeySource {
    provider: FieldEncryptionProvider,
    secrets: SecretResolver,
    _root: tempfile::TempDir,
}

fn flip_key_source() -> FlipKeySource {
    let root = tempfile::Builder::new()
        .prefix("registry-flip-dek-")
        .tempdir_in(
            std::env::temp_dir()
                .canonicalize()
                .expect("canonical temporary root"),
        )
        .expect("DEK temporary directory creates");
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))
        .expect("DEK root is owner-only");
    let dek_path = root.path().join("breg-field-dek");
    fs::write(&dek_path, b"Xl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl4=\n")
        .expect("DEK file writes");
    fs::set_permissions(&dek_path, fs::Permissions::from_mode(0o600))
        .expect("DEK file is owner-only");
    let dek_ref =
        SecretReference::parse("secret:file/breg-field-dek").expect("DEK reference parses");
    FlipKeySource {
        provider: FieldEncryptionProvider::LocalFile { dek_ref },
        secrets: SecretResolver::new([SecretProvider::File], root.path())
            .expect("DEK resolver builds"),
        _root: root,
    }
}

async fn apply_flip(
    database: &TestDatabase,
    package: &VerifiedPackage,
    current: &ExpectedRegistryIdentity,
    keys: &FlipKeySource,
    fault_after_chunks: Option<u64>,
) -> registry_breg::migration::Result<ExpectedRegistryIdentity> {
    let mut request = request(database, package, ApplyPrecondition::Successor { current })
        .with_field_encryption_key_source(AppliedFieldEncryptionKeySource::new(
            &keys.provider,
            &keys.secrets,
        ));
    if let Some(chunks) = fault_after_chunks {
        request =
            request.with_fault_for_test(ReviewedMigrationFaultPoint::AfterCommittedChunk(chunks));
    }
    database.provision_policy_roles(package.registry()).await;
    apply_verified_package(request).await
}

/// Seeds plaintext rows the flip must seal, each with the journal revision a
/// live registry would already hold for it, so the sealing journals a real
/// pre-boundary binding instead of fabricating one mid-apply.
async fn seed_flip_rows(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    secrets: &[String],
    include_null_secret: bool,
) {
    let entity = &registry.entities()["asset"];
    let table = quote(&entity.physical_table);
    let code = quote(&entity.fields["code"].physical_name);
    let secret = quote(&entity.fields["secret"].physical_name);
    let active_revision: String = database
        .admin
        .query_one(
            "SELECT active_activation_id::text
             FROM registry_internal.registry_state
             WHERE singleton",
            &[],
        )
        .await
        .expect("active revision reads for flip seed rows")
        .get(0);
    for (index, value) in secrets.iter().enumerate() {
        database
            .admin
            .execute(
                &format!(
                    "INSERT INTO registry_data.{table}
                         (record_id, active_package_revision, {code}, {secret})
                     VALUES ($1, $2, $3, $4)"
                ),
                &[
                    &Uuid::from_u128(index as u128 + 1),
                    &active_revision,
                    &format!("c{index}"),
                    value,
                ],
            )
            .await
            .expect("administrator seeds a flip row");
    }
    if include_null_secret {
        let index = secrets.len();
        database
            .admin
            .execute(
                &format!(
                    "INSERT INTO registry_data.{table}
                         (record_id, active_package_revision, {code}, {secret})
                     VALUES ($1, $2, $3, NULL)"
                ),
                &[
                    &Uuid::from_u128(index as u128 + 1),
                    &active_revision,
                    &format!("c{index}"),
                ],
            )
            .await
            .expect("administrator seeds a null flip row");
    }
    let (mut migration, migration_task) = database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("flip seed journal transaction starts");
    for (index, value) in secrets.iter().enumerate() {
        let record_id = Uuid::from_u128(index as u128 + 1);
        let snapshot = canonical(&serde_json::json!({
            "code": format!("c{index}"),
            "secret": value,
        }));
        transaction
            .execute(
                "INSERT INTO registry_internal.registry_revisions
                     (entity_id, record_id, record_reference, record_revision,
                      predecessor_revision, record_lifecycle, package_revision, operation_id,
                      mutation_kind, principal_reference, request_reference, snapshot)
                 VALUES ('asset', $1, $2, 1, NULL, 'active', $3, 'op-1',
                         'create', 'actor:hash', 'request:hash', $4)",
                &[
                    &record_id,
                    &format!("asset:{record_id}"),
                    &active_revision,
                    &snapshot,
                ],
            )
            .await
            .expect("flip seed revision inserts");
    }
    if include_null_secret {
        let index = secrets.len();
        let record_id = Uuid::from_u128(index as u128 + 1);
        let snapshot = canonical(&serde_json::json!({"code": format!("c{index}")}));
        transaction
            .execute(
                "INSERT INTO registry_internal.registry_revisions
                     (entity_id, record_id, record_reference, record_revision,
                      predecessor_revision, record_lifecycle, package_revision, operation_id,
                      mutation_kind, principal_reference, request_reference, snapshot)
                 VALUES ('asset', $1, $2, 1, NULL, 'active', $3, 'op-1',
                         'create', 'actor:hash', 'request:hash', $4)",
                &[
                    &record_id,
                    &format!("asset:{record_id}"),
                    &active_revision,
                    &snapshot,
                ],
            )
            .await
            .expect("null flip seed revision inserts");
    }
    let count = secrets.len() + usize::from(include_null_secret);
    let members = (0..count)
        .map(|index| ("asset", Uuid::from_u128(index as u128 + 1), 1))
        .collect::<Vec<_>>();
    index_revisions_for_test(&transaction, &active_revision, &members)
        .await
        .expect("flip fixture journals use the current commit allocator");
    transaction
        .commit()
        .await
        .expect("flip seed revisions commit");
    migration_task.abort();
}

async fn assert_plaintext_column_present(database: &TestDatabase, prior: &CompiledRegistry) {
    let entity = &prior.entities()["asset"];
    let row = database
        .admin
        .query_one(
            "SELECT count(*)
             FROM information_schema.columns
             WHERE table_schema = 'registry_data'
               AND table_name = $1
               AND column_name = $2",
            &[
                &entity.physical_table,
                &entity.fields["secret"].physical_name,
            ],
        )
        .await
        .expect("plaintext column presence reads");
    assert_eq!(row.get::<_, i64>(0), 1);
}

/// Ciphertext at rest: every row carries a versioned envelope and a 32-byte
/// blind index, blind indexes stay pairwise distinct, and the plaintext column
/// is gone.
async fn assert_flip_sealed_at_rest(
    database: &TestDatabase,
    prior: &CompiledRegistry,
    candidate: &CompiledRegistry,
    expected_null_rows: usize,
) {
    let entity = &candidate.entities()["asset"];
    let table = quote(&entity.physical_table);
    let envelope = quote(&entity.fields["secret"].physical_name);
    let blind = quote(
        &entity.fields["secret"]
            .encryption
            .as_ref()
            .and_then(|encryption| encryption.blind_index.as_ref())
            .expect("the candidate declares a blind index")
            .physical_name,
    );
    let rows = database
        .admin
        .query(
            &format!("SELECT {envelope}, {blind} FROM registry_data.{table} ORDER BY record_id"),
            &[],
        )
        .await
        .expect("sealed rows read");
    assert!(!rows.is_empty());
    let mut blind_indexes = BTreeSet::new();
    let mut null_rows = 0;
    for row in &rows {
        let envelope: Option<Vec<u8>> = row.get(0);
        let blind: Option<Vec<u8>> = row.get(1);
        let (envelope, blind) = match (envelope, blind) {
            (Some(envelope), Some(blind)) => (envelope, blind),
            (None, None) => {
                null_rows += 1;
                continue;
            }
            _ => panic!("an absent envelope cannot retain a blind index"),
        };
        assert_eq!(
            envelope.first(),
            Some(&1),
            "the envelope carries its version byte"
        );
        let key_version = u32::from_be_bytes(
            envelope[1..5]
                .try_into()
                .expect("the envelope header carries the key version"),
        );
        assert_eq!(key_version, 1);
        assert_eq!(
            blind.len(),
            32,
            "the blind index is one HMAC-SHA-256 output"
        );
        assert!(
            blind_indexes.insert(blind),
            "distinct plaintexts keep distinct blind indexes"
        );
    }
    assert_eq!(
        null_rows, expected_null_rows,
        "a null plaintext remains an absent envelope and blind index"
    );
    let prior_entity = &prior.entities()["asset"];
    let dropped = database
        .admin
        .query_one(
            "SELECT count(*)
             FROM information_schema.columns
             WHERE table_schema = 'registry_data'
               AND table_name = $1
               AND column_name = $2",
            &[
                &prior_entity.physical_table,
                &prior_entity.fields["secret"].physical_name,
            ],
        )
        .await
        .expect("plaintext column absence reads");
    assert_eq!(dropped.get::<_, i64>(0), 0);
}

/// The boundary journal holds exactly one sealed revision per record, every
/// one of them a tagged envelope member rather than plaintext.
async fn assert_flip_journal(database: &TestDatabase, target: &ExpectedRegistryIdentity) {
    let row = database
        .admin
        .query_one(
            "SELECT count(DISTINCT record_id)::bigint,
                    count(*)::bigint,
                    count(*) FILTER (
                        WHERE convert_from(snapshot, 'UTF8')::jsonb
                                  -> 'secret' ->> $2 IS NOT NULL
                    )::bigint
             FROM registry_internal.registry_revisions
             WHERE entity_id = 'asset'
               AND package_revision = $1
               AND convert_from(snapshot, 'UTF8')::jsonb ? 'secret'",
            &[&target.activation_id, &ENVELOPE_MEMBER_TAG],
        )
        .await
        .expect("flip journal reads");
    assert_eq!(row.get::<_, i64>(0), 5, "every sealed record is journalled");
    assert_eq!(
        row.get::<_, i64>(1),
        5,
        "no record is journalled twice across the resume"
    );
    assert_eq!(
        row.get::<_, i64>(2),
        5,
        "every boundary journal member is a tagged envelope"
    );
}

async fn assert_flip_boundary_row(
    database: &TestDatabase,
    target: &ExpectedRegistryIdentity,
    history_choice: &str,
    sealed_rows: i64,
    sealed_journal_rows: i64,
    accepted_plaintext_journal_rows: i64,
) {
    let row = database
        .admin
        .query_one(
            "SELECT boundary_package_revision, history_choice, sealed_row_count,
                    sealed_journal_row_count, accepted_plaintext_journal_row_count,
                    history_commit_position
             FROM registry_internal.registry_field_encryption_flips
             WHERE entity_id = 'asset' AND field_id = 'secret'",
            &[],
        )
        .await
        .expect("the flip boundary row exists");
    assert_eq!(row.get::<_, String>(0), target.activation_id);
    assert_eq!(row.get::<_, String>(1), history_choice);
    assert_eq!(row.get::<_, i64>(2), sealed_rows);
    assert_eq!(row.get::<_, i64>(3), sealed_journal_rows);
    assert_eq!(row.get::<_, i64>(4), accepted_plaintext_journal_rows);
    assert!(
        row.get::<_, i64>(5) > 0,
        "the flip records a positive exclusive history cutoff"
    );
}

async fn assert_flip_boundary_absent(database: &TestDatabase) {
    let row = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_field_encryption_flips",
            &[],
        )
        .await
        .expect("flip boundary absence reads");
    assert_eq!(row.get::<_, i64>(0), 0);
}

async fn assert_no_field_encryption_keys(database: &TestDatabase) {
    let rows = database
        .admin
        .field_key_row_count()
        .await
        .expect("field-encryption key count reads");
    assert_eq!(rows, 0, "the field-encryption key catalog must be empty");
}

async fn field_key_rows_bound_to(database: &TestDatabase, activation_id: &str) -> i64 {
    database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_field_encryption_keys
             WHERE activated_package_revision = $1",
            &[&activation_id],
        )
        .await
        .expect("the stopped activation's field-encryption key count reads")
        .get(0)
}

fn destructive_source(
    id: &str,
    current: &ExpectedRegistryIdentity,
    prior: &CompiledRegistry,
    candidate: &CompiledRegistry,
    final_fingerprint: &str,
) -> ReviewedMigrationSource {
    destructive_source_with_recovery_fault(id, current, prior, candidate, final_fingerprint, false)
}

fn destructive_recovery_source(
    id: &str,
    current: &ExpectedRegistryIdentity,
    prior: &CompiledRegistry,
    candidate: &CompiledRegistry,
    final_fingerprint: &str,
) -> ReviewedMigrationSource {
    destructive_source_with_recovery_fault(id, current, prior, candidate, final_fingerprint, true)
}

fn destructive_source_with_recovery_fault(
    id: &str,
    current: &ExpectedRegistryIdentity,
    prior: &CompiledRegistry,
    candidate: &CompiledRegistry,
    final_fingerprint: &str,
    recovery_fault: bool,
) -> ReviewedMigrationSource {
    let change = compiled_registry_change_set(prior, candidate, &current.package_digest)
        .changes
        .into_iter()
        .find(|change| change.code == CompiledRegistryChangeCode::FieldRemoved)
        .expect("legacy removal is classified");
    let entity = &prior.entities()["asset"];
    let field = &entity.fields["legacy"];
    let base = format!("modules/core/migrations/{id}");
    let step_path = format!("{base}/steps/drop-legacy.sql");
    let recovery_step_path = format!("{base}/steps/drop-legacy-after-restore.sql");
    let pre_path = format!("{base}/assertions/pre.sql");
    let post_path = format!("{base}/assertions/post.sql");
    let assertion = format!(
        "SELECT pg_catalog.count(*) >= 0 FROM registry_data.{}",
        entity.physical_table
    );
    let object = ReviewedMigrationObject {
        schema: "registry_data".to_owned(),
        table: entity.physical_table.clone(),
        entity_id: "asset".to_owned(),
        kind: ReviewedMigrationObjectKind::Field,
        member_id: Some("legacy".to_owned()),
        physical_name: field.physical_name.clone(),
    };
    let mut steps = vec![ReviewedMigrationStepDescriptor::TransactionalSql {
        id: "drop-legacy".to_owned(),
        sql_path: step_path.clone(),
        objects: vec![object.clone()],
        affected_rows: None,
    }];
    let mut step_files = vec![(
        step_path,
        format!(
            "ALTER TABLE registry_data.{} DROP COLUMN {}",
            entity.physical_table, field.physical_name
        ),
    )];
    if recovery_fault {
        steps.push(ReviewedMigrationStepDescriptor::TransactionalSql {
            id: "drop-legacy-after-restore".to_owned(),
            sql_path: recovery_step_path.clone(),
            objects: vec![object],
            affected_rows: None,
        });
        step_files.push((
            recovery_step_path,
            format!(
                "ALTER TABLE registry_data.{} DROP COLUMN {}",
                entity.physical_table, field.physical_name
            ),
        ));
    }
    let descriptor = ReviewedMigrationDescriptor {
        id: id.to_owned(),
        change_class: CompiledRegistryChangeClass::DestructiveOrIrreversible,
        covers: vec![ReviewedChangeCover::from(&change)],
        open_work: Vec::new(),
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        lock_timeout_ms: 50,
        statement_timeout_ms: 5_000,
        steps,
        pre_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "pre".to_owned(),
            sql_path: pre_path.clone(),
        }],
        post_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "post".to_owned(),
            sql_path: post_path.clone(),
        }],
        rehearsal_receipt_path: format!("{base}/rehearsal.json"),
        backup_binding_path: Some(format!("{base}/backup.json")),
        history: None,
    };
    reviewed_source(ReviewedSourceRequest {
        descriptor,
        current,
        final_fingerprint,
        steps: step_files,
        pre: (pre_path, assertion.clone()),
        post: (post_path, assertion),
        row_assertions: Vec::new(),
    })
}

struct ReviewedSourceRequest<'a> {
    descriptor: ReviewedMigrationDescriptor,
    current: &'a ExpectedRegistryIdentity,
    final_fingerprint: &'a str,
    steps: Vec<(String, String)>,
    pre: (String, String),
    post: (String, String),
    row_assertions: Vec<RehearsalRowAssertion>,
}

fn reviewed_source(request: ReviewedSourceRequest<'_>) -> ReviewedMigrationSource {
    let ReviewedSourceRequest {
        descriptor,
        current,
        final_fingerprint,
        steps,
        pre,
        post,
        row_assertions,
    } = request;
    let descriptor_path = format!("modules/core/migrations/{}/descriptor.json", descriptor.id);
    let descriptor_bytes = canonical(&descriptor);
    let fixture_path = format!(
        "modules/core/migrations/{}/fixtures/representative.jsonl",
        descriptor.id
    );
    let fixture_bytes = b"{\"fixture\":\"representative\"}\n".to_vec();
    let receipt = MigrationRehearsalReceipt {
        prior_package_digest: current.package_digest.clone(),
        prior_schema_fingerprint: current.schema_fingerprint.clone(),
        plan_sha256: digest(&descriptor_bytes),
        sql_sha256: steps
            .iter()
            .map(|(path, sql)| ArtifactDigestBinding {
                path: path.clone(),
                sha256: digest(sql.as_bytes()),
            })
            .collect(),
        assertion_sha256: vec![
            ArtifactDigestBinding {
                path: pre.0.clone(),
                sha256: digest(pre.1.as_bytes()),
            },
            ArtifactDigestBinding {
                path: post.0.clone(),
                sha256: digest(post.1.as_bytes()),
            },
        ],
        fixture_inventory: vec![RehearsalFixture {
            id: "representative".to_owned(),
            path: fixture_path.clone(),
            sha256: digest(&fixture_bytes),
            row_count: 1,
        }],
        postgres_major: 17,
        row_assertions,
        final_schema_fingerprint: final_fingerprint.to_owned(),
    };
    let mut files = steps
        .into_iter()
        .map(|(path, sql)| ReviewedMigrationFile {
            path,
            bytes: sql.into_bytes(),
        })
        .collect::<Vec<_>>();
    files.extend([
        ReviewedMigrationFile {
            path: pre.0,
            bytes: pre.1.into_bytes(),
        },
        ReviewedMigrationFile {
            path: post.0,
            bytes: post.1.into_bytes(),
        },
        ReviewedMigrationFile {
            path: descriptor.rehearsal_receipt_path.clone(),
            bytes: canonical(&receipt),
        },
        ReviewedMigrationFile {
            path: fixture_path,
            bytes: fixture_bytes,
        },
    ]);
    files.sort_by(|left, right| left.path.cmp(&right.path));
    ReviewedMigrationSource {
        module_id: "core".to_owned(),
        descriptor: ReviewedMigrationFile {
            path: descriptor_path,
            bytes: descriptor_bytes,
        },
        files,
    }
}

fn prepare_reviewed_candidate(
    current: &ExpectedRegistryIdentity,
    prior: &CompiledRegistry,
    fingerprint: &str,
    source: ReviewedMigrationSource,
) -> PreparedPackage {
    prepare_package(build_request(
        Variant::RankRequired,
        Some(&current.package_digest),
        fingerprint,
        PackageMigrationPlanInput::ReviewedSuccessor {
            prior_registry: Box::new(prior.clone()),
            prior_schema_fingerprint: current.schema_fingerprint.clone(),
            migrations: vec![source],
        },
    ))
    .expect("reviewed candidate prepares")
}

async fn rehearse(
    database: &TestDatabase,
    predecessor: &CompiledRegistry,
    predecessor_schema_fingerprint: &str,
    candidate: &PreparedPackage,
) -> Result<RehearsalOutcome, MigrationRehearsalError> {
    database.provision_policy_roles(predecessor).await;
    database.provision_policy_roles(candidate.registry()).await;
    rehearse_successor_migration(
        &database.migration_config,
        &database.migration_role,
        &database.runtime_role,
        SuccessorMigrationRehearsal {
            predecessor,
            predecessor_schema_fingerprint,
            candidate,
        },
    )
    .await
}

async fn assert_rehearsal_database_clean(database: &TestDatabase) {
    let managed = database
        .admin
        .query_one(
            "SELECT pg_catalog.count(*)
               FROM pg_catalog.pg_class c
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname IN ('registry_internal', 'registry_data', 'registry_source',
                                  'registry_derived', 'registry_context')",
            &[],
        )
        .await
        .expect("managed schemas are counted")
        .get::<_, i64>(0);
    assert_eq!(managed, 0, "the rehearsal rolls back every managed object");
}

async fn initial_fingerprint(database: &TestDatabase, registry: &CompiledRegistry) -> String {
    fingerprint_named_by(None, database, registry).await
}

/// The synthetic step names only the continuations table. Keep every other
/// column and constraint of this release in the starting schema.
async fn restore_stand_in_schema(migration: &impl tokio_postgres::GenericClient) {
    migration
        .batch_execute(&format!("DROP TABLE {CONTINUATIONS}"))
        .await
        .expect("the stand-in schema lacks the continuations table");
}

/// The fingerprint a package of `release` seals, or of this release when none
/// is given. A v0.62.0 package seals the schema of that release.
async fn fingerprint_named_by(
    release: Option<&str>,
    database: &TestDatabase,
    registry: &CompiledRegistry,
) -> String {
    database.provision_policy_roles(registry).await;
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("initial fingerprint transaction starts");
    install_compiled_schema(&transaction, registry, &database.runtime_role)
        .await
        .expect("initial schema rehearses");
    match release {
        Some(STAND_IN) => restore_stand_in_schema(&transaction).await,
        Some(_) => restore_v062_schema(&transaction).await,
        None => {}
    }
    let fingerprint = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(registry),
    )
    .await
    .expect("initial fingerprint computes");
    transaction
        .rollback()
        .await
        .expect("initial rehearsal rolls back");
    task.abort();
    fingerprint
}

/// Leaves the active registry as an earlier release activated it: its delivery
/// tables, and an active schema fingerprint measured with them.
async fn return_to_earlier_delivery_tables(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    active: &mut ExpectedRegistryIdentity,
) {
    database.reinstall_earlier_delivery_tables().await;
    record_earlier_schema(database, registry, active).await;
}

/// Records the fingerprint of the catalog as it is now, as the release that
/// installed it would have.
async fn record_earlier_schema(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    active: &mut ExpectedRegistryIdentity,
) {
    let (migration, task) = database.connect_migration().await;
    let fingerprint = managed_schema_fingerprint(
        &migration,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(registry),
    )
    .await
    .expect("the earlier catalog fingerprints");
    task.abort();
    assert_ne!(fingerprint, active.schema_fingerprint);
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state SET schema_fingerprint = $1 WHERE singleton",
            &[&fingerprint],
        )
        .await
        .expect("fixture records the earlier active fingerprint");
    active.schema_fingerprint = fingerprint;
}

async fn required_target_fingerprint(
    database: &TestDatabase,
    candidate: &CompiledRegistry,
) -> String {
    let entity = &candidate.entities()["asset"];
    let table = quote(&entity.physical_table);
    let rank = quote(&entity.fields["rank"].physical_name);
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("required target fingerprint transaction starts");
    transaction
        .batch_execute(&format!(
            "ALTER TABLE registry_data.{table} NO FORCE ROW LEVEL SECURITY;
             UPDATE registry_data.{table} SET {rank} = 1 WHERE {rank} IS NULL;
             ALTER TABLE registry_data.{table} ALTER COLUMN {rank} SET NOT NULL;
             ALTER TABLE registry_data.{table} FORCE ROW LEVEL SECURITY"
        ))
        .await
        .expect("required target rehearses");
    let fingerprint = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(candidate),
    )
    .await
    .expect("required target fingerprint computes");
    transaction
        .rollback()
        .await
        .expect("required target rehearsal rolls back");
    task.abort();
    fingerprint
}

/// Rehearses the added required column the way an adopter must: the column
/// arrives nullable, the reviewed backfill populates it, and only then does it
/// become `NOT NULL`. The compiler-owned read views are rebuilt because they
/// project the entity's columns.
async fn added_required_target_fingerprint(
    database: &TestDatabase,
    candidate: &CompiledRegistry,
) -> String {
    let entity = &candidate.entities()["asset"];
    let table = quote(&entity.physical_table);
    let batch = quote(&entity.fields["batch"].physical_name);
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("added required target fingerprint transaction starts");
    drop_managed_views_for_fingerprint(&transaction).await;
    transaction
        .batch_execute(&format!(
            "ALTER TABLE registry_data.{table} ADD COLUMN {batch} varchar(16) COLLATE pg_catalog.pg_c_utf8;
             ALTER TABLE registry_data.{table} NO FORCE ROW LEVEL SECURITY;
             UPDATE registry_data.{table} SET {batch} = 'reviewed-batch';
             ALTER TABLE registry_data.{table} FORCE ROW LEVEL SECURITY;
             ALTER TABLE registry_data.{table} ALTER COLUMN {batch} SET NOT NULL"
        ))
        .await
        .expect("added required target rehearses");
    create_candidate_views_for_fingerprint(&transaction, candidate, database.runtime_role.as_str())
        .await;
    let fingerprint = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(candidate),
    )
    .await
    .expect("added required target fingerprint computes");
    transaction
        .rollback()
        .await
        .expect("added required target rehearsal rolls back");
    task.abort();
    fingerprint
}

async fn destructive_target_fingerprint(
    database: &TestDatabase,
    candidate: &CompiledRegistry,
) -> String {
    let entity = &candidate.entities()["asset"];
    let table = quote(&entity.physical_table);
    let prior = compile_variant(Variant::RankRequired);
    let legacy = quote(&prior.entities()["asset"].fields["legacy"].physical_name);
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("destructive fingerprint transaction starts");
    drop_managed_views_for_fingerprint(&transaction).await;
    transaction
        .batch_execute(&format!(
            "ALTER TABLE registry_data.{table} DROP COLUMN {legacy}"
        ))
        .await
        .expect("destructive target rehearses");
    create_candidate_views_for_fingerprint(&transaction, candidate, database.runtime_role.as_str())
        .await;
    let fingerprint = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(candidate),
    )
    .await
    .expect("destructive target fingerprint computes");
    transaction
        .rollback()
        .await
        .expect("destructive target rehearsal rolls back");
    task.abort();
    fingerprint
}

async fn drop_managed_views_for_fingerprint(transaction: &tokio_postgres::Transaction<'_>) {
    let rows = transaction
        .query(
            "SELECT schemaname, viewname
               FROM pg_catalog.pg_views
              WHERE schemaname IN ('registry_derived', 'registry_source')
              ORDER BY CASE schemaname WHEN 'registry_derived' THEN 0 ELSE 1 END,
                       viewname",
            &[],
        )
        .await
        .expect("fingerprint rehearsal inventories compiler-owned views");
    for row in rows {
        let schema: String = row.get(0);
        let view: String = row.get(1);
        transaction
            .batch_execute(&format!(
                "DROP VIEW {}.{} RESTRICT",
                quote(&schema),
                quote(&view)
            ))
            .await
            .expect("fingerprint rehearsal drops the prior compiler-owned read view");
    }
}

async fn create_candidate_views_for_fingerprint(
    transaction: &tokio_postgres::Transaction<'_>,
    candidate: &CompiledRegistry,
    runtime_role: &str,
) {
    for statement in
        candidate.ddl().statements.iter().filter(|statement| {
            statement.kind == registry_breg::generated_ddl::DdlStatementKind::View
        })
    {
        transaction
            .batch_execute(&statement.sql)
            .await
            .expect("fingerprint rehearsal creates the candidate compiler-owned read view");
    }
    let role_id = registry_breg::postgres::SqlIdentifier::parse(runtime_role)
        .expect("test runtime role identifier");
    registry_breg::postgres::reconcile_compiled_runtime_acl_for_test(
        transaction,
        candidate,
        &role_id,
    )
    .await
    .expect("fingerprint rehearsal reconciles candidate ACL and views");
}

async fn seed_backfill_rows(database: &TestDatabase, registry: &CompiledRegistry, count: u64) {
    let entity = &registry.entities()["asset"];
    let table = quote(&entity.physical_table);
    let code = quote(&entity.fields["code"].physical_name);
    let rank = quote(&entity.fields["rank"].physical_name);
    let legacy = quote(&entity.fields["legacy"].physical_name);
    let active_revision: String = database
        .admin
        .query_one(
            "SELECT active_activation_id::text
             FROM registry_internal.registry_state
             WHERE singleton",
            &[],
        )
        .await
        .expect("active revision reads for seed rows")
        .get(0);
    for index in 0..count {
        database
            .admin
            .execute(
                &format!(
                    "INSERT INTO registry_data.{table}
                         (record_id, active_package_revision, {code}, {rank}, {legacy})
                     VALUES ($1, $2, $3, NULL, $4)"
                ),
                &[
                    &Uuid::from_u128(index as u128 + 1),
                    &active_revision,
                    &format!("c{index}"),
                    &format!("legacy-{index}"),
                ],
            )
            .await
            .expect("administrator seeds a backfill row");
    }
    // Every live row carries its journal head, as rows written through the
    // runtime do, so a reviewed chunk can append the next revision.
    let (mut migration, migration_task) = database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("backfill seed journal transaction starts");
    for index in 0..count {
        let record_id = Uuid::from_u128(index as u128 + 1);
        let snapshot = canonical(&serde_json::json!({
            "code": format!("c{index}"),
            "legacy": format!("legacy-{index}"),
        }));
        transaction
            .execute(
                "INSERT INTO registry_internal.registry_revisions
                     (entity_id, record_id, record_reference, record_revision,
                      predecessor_revision, record_lifecycle, package_revision, operation_id,
                      mutation_kind, principal_reference, request_reference, snapshot)
                 VALUES ('asset', $1, $2, 1, NULL, 'active', $3, 'op-1',
                         'create', 'actor:hash', 'request:hash', $4)",
                &[
                    &record_id,
                    &format!("asset:{record_id}"),
                    &active_revision,
                    &snapshot,
                ],
            )
            .await
            .expect("backfill seed revision inserts");
    }
    for page in (0..count).collect::<Vec<_>>().chunks(1_000) {
        let members = page
            .iter()
            .map(|index| ("asset", Uuid::from_u128(*index as u128 + 1), 1))
            .collect::<Vec<_>>();
        index_revisions_for_test(&transaction, &active_revision, &members)
            .await
            .expect("backfill fixture journals use the current commit allocator");
    }
    transaction
        .commit()
        .await
        .expect("backfill seed revisions commit");
    migration_task.abort();
}

fn synthetic_backup_sql(
    registry: &CompiledRegistry,
    active: &ExpectedRegistryIdentity,
    runtime_role: &registry_breg::postgres::SqlIdentifier,
    count: u64,
) -> Vec<u8> {
    let entity = &registry.entities()["asset"];
    let table = quote(&entity.physical_table);
    let code = quote(&entity.fields["code"].physical_name);
    let rank = quote(&entity.fields["rank"].physical_name);
    let legacy = quote(&entity.fields["legacy"].physical_name);
    let values = (0..count)
        .map(|index| {
            format!(
                "('{}'::uuid, '{}', 'c{index}'::varchar(8), 1::bigint, 'legacy-{index}'::varchar(16))",
                Uuid::from_u128(index as u128 + 1)
                , active.activation_id.replace('\'', "''")
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let create = registry
        .ddl()
        .statements
        .iter()
        .find(|statement| statement.id == "entity.asset.table")
        .expect("compiled table DDL exists");
    let asset_views = registry
        .ddl()
        .views
        .iter()
        .filter(|view| view.id.starts_with("entity.asset."))
        .collect::<Vec<_>>();
    let mut sql = String::new();
    for schema in ["registry_derived", "registry_source"] {
        for view in asset_views.iter().filter(|view| view.schema == schema) {
            sql.push_str(&format!(
                "DROP VIEW IF EXISTS {}.{} RESTRICT;\n",
                quote(&view.schema),
                quote(&view.name)
            ));
        }
    }
    sql.push_str(&format!(
        "DROP TABLE registry_data.{table};\n{};\n\
         INSERT INTO registry_data.{table}\n\
             (record_id, active_package_revision, {code}, {rank}, {legacy})\n\
         VALUES {values};\n",
        create.sql
    ));
    for statement in registry.ddl().statements.iter().filter(|statement| {
        statement.id.starts_with("entity.asset.") && statement.id != "entity.asset.table"
    }) {
        sql.push_str(&statement.sql);
        sql.push_str(";\n");
    }
    sql.push_str(&format!(
        "REVOKE ALL ON TABLE registry_data.{table} FROM PUBLIC, {};\n\
         GRANT SELECT, INSERT ON TABLE registry_data.{table} TO {};\n",
        quote(runtime_role.as_str()),
        quote(runtime_role.as_str())
    ));
    for view in asset_views {
        let privileges = view
            .runtime_privileges
            .iter()
            .map(|privilege| privilege.as_sql())
            .collect::<Vec<_>>()
            .join(", ");
        sql.push_str(&format!(
            "REVOKE ALL ON TABLE {}.{} FROM PUBLIC, {};\n",
            quote(&view.schema),
            quote(&view.name),
            quote(runtime_role.as_str())
        ));
        if !privileges.is_empty() {
            sql.push_str(&format!(
                "GRANT {privileges} ON TABLE {}.{} TO {};\n",
                quote(&view.schema),
                quote(&view.name),
                quote(runtime_role.as_str())
            ));
        }
    }
    sql.into_bytes()
}

/// Writes one backup binding file, as an operator supplies it to `bregctl
/// apply --backup`, and returns its path.
fn write_backup_binding(
    directory: &std::path::Path,
    name: &str,
    binding: &ExternalBackupBinding,
) -> std::path::PathBuf {
    let path = directory.join(name);
    fs::write(&path, canonical(binding)).expect("backup binding writes");
    path
}

/// Writes an owner-only synthetic backup of the active registry beside its
/// fresh binding, and returns the binding file.
fn write_synthetic_backup(
    directory: &std::path::Path,
    current: &ExpectedRegistryIdentity,
    bytes: &[u8],
) -> std::path::PathBuf {
    let backup_path = directory.join("pattern.backup");
    fs::write(&backup_path, bytes).expect("synthetic backup writes");
    fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600))
        .expect("synthetic backup permissions close");
    write_backup_binding(
        directory,
        "pattern-binding.json",
        &ExternalBackupBinding {
            database_id: DATABASE.to_owned(),
            prior_package_digest: current.package_digest.clone(),
            prior_schema_fingerprint: current.schema_fingerprint.clone(),
            backup_file: backup_path.to_str().expect("UTF-8 backup path").to_owned(),
            sha256: digest(bytes),
            byte_length: bytes.len() as u64,
            created_at: OffsetDateTime::now_utc().format(&Rfc3339).unwrap(),
            max_age_seconds: 3600,
        },
    )
}

async fn restore_synthetic_backup(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    binding: &ExternalBackupBinding,
    backup_path: &std::path::Path,
) {
    let bytes = fs::read(backup_path).expect("operator reads the retained backup artifact");
    assert_eq!(bytes.len() as u64, binding.byte_length);
    assert_eq!(digest(&bytes), binding.sha256);
    let sql = std::str::from_utf8(&bytes).expect("synthetic backup is exact UTF-8 SQL");
    let (migration, migration_task) = database.connect_migration().await;
    migration
        .batch_execute(sql)
        .await
        .expect("operator executes the digest-verified restoration bytes");
    registry_breg::postgres::reconcile_compiled_runtime_acl_for_test(
        &migration,
        registry,
        &database.runtime_role,
    )
    .await
    .expect("restored backup reconciles compiled policy-role ACLs");
    migration_task.abort();
}

async fn assert_restored_prior_schema_and_rows(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    expected: &ExpectedRegistryIdentity,
    count: u64,
) {
    let (migration, migration_task) = database.connect_migration().await;
    let fingerprint = managed_schema_fingerprint(
        &migration,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(registry),
    )
    .await
    .expect("restored managed schema fingerprints");
    assert_eq!(fingerprint, expected.schema_fingerprint);
    migration_task.abort();
    let entity = &registry.entities()["asset"];
    let rows = database
        .admin
        .query(
            &format!(
                "SELECT record_id, {} FROM registry_data.{} ORDER BY record_id",
                quote(&entity.fields["legacy"].physical_name),
                quote(&entity.physical_table)
            ),
            &[],
        )
        .await
        .expect("restored rows read");
    assert_eq!(rows.len() as u64, count);
    for (index, row) in rows.iter().enumerate() {
        assert_eq!(row.get::<_, Uuid>(0), Uuid::from_u128(index as u128 + 1));
        assert_eq!(row.get::<_, String>(1), format!("legacy-{index}"));
    }
}

async fn assert_legacy_column_absent(database: &TestDatabase, prior: &CompiledRegistry) {
    let entity = &prior.entities()["asset"];
    let row = database
        .admin
        .query_one(
            "SELECT count(*)
             FROM information_schema.columns
             WHERE table_schema = 'registry_data'
               AND table_name = $1
               AND column_name = $2",
            &[
                &entity.physical_table,
                &entity.fields["legacy"].physical_name,
            ],
        )
        .await
        .expect("column absence reads");
    assert_eq!(row.get::<_, i64>(0), 0);
}

async fn apply(
    database: &TestDatabase,
    package: &VerifiedPackage,
    precondition: ApplyPrecondition<'_>,
) -> registry_breg::migration::Result<ExpectedRegistryIdentity> {
    database.provision_policy_roles(package.registry()).await;
    apply_verified_package(request(database, package, precondition)).await
}

fn request<'a>(
    database: &'a TestDatabase,
    package: &'a VerifiedPackage,
    precondition: ApplyPrecondition<'a>,
) -> ApplyVerifiedPackageRequest<'a> {
    request_for_deployment(database, package, precondition, deployment())
}

fn deployment() -> ActivationDeployment<'static> {
    ActivationDeployment::new(ENVIRONMENT, INSTANCE, DATABASE)
}

fn request_for_deployment<'a>(
    database: &'a TestDatabase,
    package: &'a VerifiedPackage,
    precondition: ApplyPrecondition<'a>,
    deployment: ActivationDeployment<'a>,
) -> ApplyVerifiedPackageRequest<'a> {
    ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        package,
        deployment,
        precondition,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        timeouts(),
        database.activation_audit(),
    )
}

async fn apply_with_evidence(
    database: &TestDatabase,
    package: &VerifiedPackage,
    current: &ExpectedRegistryIdentity,
    evidence: &[DestructiveBackupEvidence<'_>],
) -> registry_breg::migration::Result<ExpectedRegistryIdentity> {
    database.provision_policy_roles(package.registry()).await;
    apply_verified_package(
        request(database, package, ApplyPrecondition::Successor { current })
            .with_destructive_backup_evidence(evidence),
    )
    .await
}

async fn step_snapshot(
    database: &TestDatabase,
    package: &VerifiedPackage,
    step_id: &str,
) -> (String, Option<Uuid>, i64) {
    let row = database
        .admin
        .query_one(
            "SELECT outcome, checkpoint_record_id, affected_rows
             FROM registry_internal.registry_migration_steps
             WHERE activation_id = (
                       SELECT activation_id FROM registry_internal.registry_migrations
                        WHERE package_digest = $1
                        ORDER BY apply_order DESC LIMIT 1
                   )
               AND step_id = $2",
            &[&package.package_digest(), &step_id],
        )
        .await
        .expect("step state reads");
    (row.get(0), row.get(1), row.get(2))
}

async fn ledger_snapshot(database: &TestDatabase) -> Vec<(String, String, String)> {
    database
        .admin
        .query(
            "SELECT package_digest, plan_kind, outcome
             FROM registry_internal.registry_migrations
             ORDER BY apply_order",
            &[],
        )
        .await
        .expect("ledger reads")
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect()
}

fn assert_reconciliation_transition(
    assessment: &ReconcileReport,
    result: &ReconcileReport,
    before: &ExpectedRegistryIdentity,
    after: &ExpectedRegistryIdentity,
    target: &VerifiedPackage,
) {
    assert_eq!(assessment.maintenance_status.as_deref(), Some("failed"));
    assert_eq!(
        assessment.maintenance_target_package_digest.as_deref(),
        Some(target.package_digest())
    );
    assert_eq!(
        assessment.active_package_digest.as_ref(),
        Some(&before.package_digest)
    );
    assert_eq!(assessment.target_package_digest, target.package_digest());

    assert_eq!(result.outcome, assessment.outcome);
    assert_eq!(result.maintenance_status.as_deref(), Some("ready"));
    assert_eq!(result.maintenance_target_package_digest, None);
    assert_eq!(
        result.active_package_digest.as_ref(),
        Some(&after.package_digest)
    );
    assert_eq!(result.target_package_digest, target.package_digest());
}

async fn assert_non_ready_target(
    database: &TestDatabase,
    active: &ExpectedRegistryIdentity,
    target: &VerifiedPackage,
    expected_status: &str,
) {
    let row = database
        .admin
        .query_one(
            "SELECT active_activation_id::text, maintenance_status,
                    maintenance_target_package_digest
             FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("maintenance state reads");
    assert_eq!(row.get::<_, String>(0), active.activation_id);
    assert_eq!(row.get::<_, String>(1), expected_status);
    assert_eq!(
        row.get::<_, Option<String>>(2).as_deref(),
        Some(target.package_digest())
    );
}

async fn assert_ready_target(database: &TestDatabase, expected: &ExpectedRegistryIdentity) {
    let row = database
        .admin
        .query_one(
            "SELECT state.active_activation_id::text, state.active_package_digest,
                    state.schema_fingerprint, state.maintenance_status,
                    state.maintenance_target_package_digest, ledger.outcome
             FROM registry_internal.registry_state AS state
             JOIN registry_internal.registry_migrations AS ledger
               ON ledger.activation_id = state.active_activation_id
             WHERE state.singleton",
            &[],
        )
        .await
        .expect("ready state reads");
    assert_eq!(row.get::<_, String>(0), expected.activation_id);
    assert_eq!(row.get::<_, String>(1), expected.package_digest);
    assert_eq!(row.get::<_, String>(2), expected.schema_fingerprint);
    assert_eq!(row.get::<_, String>(3), "ready");
    assert_eq!(row.get::<_, Option<String>>(4), None);
    assert_eq!(row.get::<_, String>(5), "applied");
}

async fn assert_added_required_column(
    database: &TestDatabase,
    candidate: &CompiledRegistry,
    expected: &str,
) {
    let entity = &candidate.entities()["asset"];
    let column = database
        .admin
        .query_one(
            "SELECT is_nullable
             FROM information_schema.columns
             WHERE table_schema = 'registry_data'
               AND table_name = $1
               AND column_name = $2",
            &[
                &entity.physical_table,
                &entity.fields["batch"].physical_name,
            ],
        )
        .await
        .expect("added column nullability reads");
    assert_eq!(column.get::<_, String>(0), "NO");
    let rows = database
        .admin
        .query(
            &format!(
                "SELECT {} FROM registry_data.{} ORDER BY record_id",
                quote(&entity.fields["batch"].physical_name),
                quote(&entity.physical_table)
            ),
            &[],
        )
        .await
        .expect("added column values read");
    assert_eq!(rows.len(), 5);
    assert!(rows.iter().all(|row| row.get::<_, String>(0) == expected));
}

/// The reviewed-migration history a backfill appended: how many records reached
/// revision 2 and the member count of each reviewed-migration commit, in
/// commit order.
async fn reviewed_migration_history(database: &TestDatabase) -> (i64, Vec<i64>) {
    let revised: i64 = database
        .admin
        .query_one(
            "SELECT count(*)
               FROM registry_internal.registry_revisions
              WHERE entity_id = 'asset'
                AND record_revision = 2
                AND predecessor_revision = 1",
            &[],
        )
        .await
        .expect("migration revisions count")
        .get(0);
    let commits = database
        .admin
        .query(
            "SELECT count(member.record_id)
               FROM registry_internal.registry_revision_commits AS commit
               JOIN registry_internal.registry_revision_commit_members AS member
                 ON member.commit_position = commit.commit_position
              WHERE commit.system_origin = 'breg-reviewed-migration-v1'
              GROUP BY commit.commit_position
              ORDER BY commit.commit_position",
            &[],
        )
        .await
        .expect("migration commits read")
        .iter()
        .map(|row| row.get::<_, i64>(0))
        .collect();
    (revised, commits)
}

async fn assert_all_ranks(database: &TestDatabase, registry: &CompiledRegistry, expected: i64) {
    let entity = &registry.entities()["asset"];
    let rows = database
        .admin
        .query(
            &format!(
                "SELECT {} FROM registry_data.{} ORDER BY record_id",
                quote(&entity.fields["rank"].physical_name),
                quote(&entity.physical_table)
            ),
            &[],
        )
        .await
        .expect("backfilled values read");
    assert_eq!(rows.len(), 5);
    assert!(rows.iter().all(|row| row.get::<_, i64>(0) == expected));
}

async fn reconcile(
    database: &TestDatabase,
    package: &VerifiedPackage,
    current: &ExpectedRegistryIdentity,
    current_registry: &CompiledRegistry,
    execute: bool,
) -> Result<ReconcileReport, ReconcileError> {
    let current_catalog =
        registry_breg::postgres::ExpectedManagedCatalog::compiled(current_registry);
    reconcile_with_catalog(database, package, current, &current_catalog, execute).await
}

async fn reconcile_with_catalog(
    database: &TestDatabase,
    package: &VerifiedPackage,
    current: &ExpectedRegistryIdentity,
    current_catalog: &ExpectedManagedCatalog,
    execute: bool,
) -> Result<ReconcileReport, ReconcileError> {
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x63; 32].into())
            .expect("test owns a keyed audit profile"),
    );
    reconcile_failed_migration(ReconcileRequest {
        events: registry_breg::proposal_events::ActivationEventCapture::new("reconcile-test"),
        config: &database.migration_config,
        target_package: package,
        current,
        current_catalog: ReconcileActiveCatalog::Compiled(current_catalog),
        migration_role: &database.migration_role,
        runtime_role: &database.runtime_role,
        timeouts: ReconcileTimeouts::new(Duration::from_secs(1), Duration::from_secs(5))
            .expect("test timeouts are bounded"),
        audit: if execute {
            ReconcileAudit::Execute(&audit)
        } else {
            ReconcileAudit::Assess(audit.profile())
        },
        operator_reference: RECONCILE_OPERATOR_CANARY,
    })
    .await
}

/// The identity one package activates to in this test's deployment. The
/// activation id is a deterministic stand-in; a test that asserts the active
/// identity replaces it with the id the ledger recorded.
fn target_identity(package: &VerifiedPackage) -> ExpectedRegistryIdentity {
    let manifest = package.manifest();
    ExpectedRegistryIdentity {
        package_id: manifest.package_id.clone(),
        database_id: DATABASE.to_owned(),
        package_digest: package.package_digest().to_owned(),
        activation_id: registry_breg::postgres::test_activation_id(package.package_digest()),
        schema_fingerprint: manifest.schema_fingerprint.clone(),
    }
}

/// The activation id the ledger recorded at one apply order.
async fn activation_at(database: &TestDatabase, apply_order: i64) -> String {
    database
        .admin
        .query_one(
            "SELECT activation_id::text FROM registry_internal.registry_migrations
             WHERE apply_order = $1",
            &[&apply_order],
        )
        .await
        .expect("the ledger records that apply order")
        .get(0)
}

/// The whole durable maintenance record an assessment must leave untouched:
/// the state row, every ledger row and step, and the audit entries.
async fn durable_snapshot(
    database: &TestDatabase,
) -> (
    Vec<(String, String, String)>,
    Vec<(String, Option<Uuid>, i64)>,
    Vec<String>,
    (String, String, Option<String>),
) {
    let steps = database
        .admin
        .query(
            "SELECT step.outcome, step.checkpoint_record_id, step.affected_rows
             FROM registry_internal.registry_migration_steps AS step
             JOIN registry_internal.registry_migrations AS ledger
               ON ledger.activation_id = step.activation_id
             ORDER BY ledger.apply_order, step.migration_ordinal, step.step_ordinal",
            &[],
        )
        .await
        .expect("step states read")
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    let audit = database
        .audit_entries()
        .iter()
        .map(serde_json::Value::to_string)
        .collect();
    let state = database
        .admin
        .query_one(
            "SELECT active_activation_id::text, maintenance_status,
                    maintenance_target_package_digest
             FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("maintenance state reads");
    (
        ledger_snapshot(database).await,
        steps,
        audit,
        (state.get(0), state.get(1), state.get(2)),
    )
}

/// The reconciliation audit records carry identities, the plan shape, and
/// counts: every execution of `action` writes a request entry before its
/// transition and one correlated response entry after it, and the last
/// execution committed. The operator's own reference must reach them only as
/// a keyed hash.
async fn assert_reconcile_audit_is_minimized(database: &TestDatabase, action: &str) {
    let mut matched = Vec::new();
    for entry in database.audit_entries() {
        let text = entry.to_string();
        assert!(!text.contains(RECONCILE_OPERATOR_CANARY));
        if entry["schema"] == "breg-migration-reconcile-audit/v3" {
            assert!(text.contains(&format!("\"action\":\"{action}\"")));
            matched.push(entry);
        }
    }
    // Every execution is a request answered by one response under its
    // correlation; the last one committed.
    assert!(!matched.is_empty() && matched.len() % 2 == 0, "{matched:?}");
    for pair in matched.chunks(2) {
        assert_eq!(pair[0]["phase"], "request");
        assert_eq!(pair[1]["phase"], "response");
        assert_eq!(pair[0]["correlation"], pair[1]["correlation"]);
    }
    assert_eq!(matched[matched.len() - 1]["record"]["outcome"], "committed");
}

fn assert_value_free(actual: Option<MigrationError>, expected: MigrationError) {
    let actual = actual.expect("operation must fail");
    assert_eq!(actual, expected);
    let diagnostic = format!("{actual:?} {actual}");
    for canary in ["path-record-sql-canary", "legacy-0", "registry_data"] {
        assert!(!diagnostic.contains(canary));
    }
}

fn canonical(value: &impl Serialize) -> Vec<u8> {
    canonicalize_json(&serde_json::to_value(value).expect("test value serializes"))
        .expect("test value canonicalizes")
}

fn digest(bytes: &[u8]) -> String {
    let mut result = String::from("sha256:");
    for byte in Sha256::digest(bytes) {
        use std::fmt::Write as _;
        write!(&mut result, "{byte:02x}").expect("writing to String cannot fail");
    }
    result
}

fn quote(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_patterns_validate_empty_tables_existing_rows_and_exact_target_recovery() {
    use registry_breg::generated_ddl::field_pattern_constraint_name;
    use registry_breg::migration::ConstraintImpact;
    let database = TestDatabase::create(1).await;
    let base = compile_variant(Variant::Base);
    let added = compile_variant(Variant::PatternAdded);
    let tightened = compile_variant(Variant::PatternTightened);
    let loosened = compile_variant(Variant::PatternLoosened);
    let removed = compile_variant(Variant::Base);
    let base_fp = initial_fingerprint(&database, &base).await;
    let added_fp = initial_fingerprint(&database, &added).await;
    let tightened_fp = initial_fingerprint(&database, &tightened).await;
    let loosened_fp = initial_fingerprint(&database, &loosened).await;
    let removed_fp = initial_fingerprint(&database, &removed).await;
    assert_ne!(base_fp, added_fp);
    assert_ne!(added_fp, tightened_fp);
    assert_eq!(base_fp, removed_fp);

    // This is the installer used by pre-sign schema-test. A native syntax error
    // must fail before any fixture value exists to exercise its CHECK.
    let invalid = compile_variant(Variant::PatternInvalid);
    database.provision_policy_roles(&invalid).await;
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration.transaction().await.unwrap();
    let error = install_compiled_schema(&transaction, &invalid, &database.runtime_role).await;
    assert!(
        matches!(error, Err(registry_breg::postgres::PostgresKernelError::FieldPatternSyntax { entity_id, field_id }) if entity_id == "asset" && field_id == "legacy"),
        "invalid ARE syntax is addressed even with empty tables"
    );
    transaction.rollback().await.unwrap();
    task.abort();

    let initial = prepare_and_load_initial(&base, &base_fp);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .unwrap();
    let table = quote(&base.entities()["asset"].physical_table);
    let field = quote(&base.entities()["asset"].fields["legacy"].physical_name);
    database
        .admin
        .execute(
            &format!("INSERT INTO registry_data.{table} (record_id, {field}, active_package_revision) VALUES ($1, $2, $3)"),
            &[&Uuid::from_u128(91), &"invalid", &active.activation_id],
        )
        .await
        .unwrap();
    let prepared = prepare_package(build_request(
        Variant::PatternAdded,
        Some(&active.package_digest),
        &added_fp,
        PackageMigrationPlanInput::Successor {
            prior_registry: Box::new(base.clone()),
        },
    ))
    .unwrap();
    let addition = publish_and_load(prepared, local_context());
    // The added pattern needs no reviewed step, so the stored value refuses it
    // before maintenance and the active package stays ready.
    assert_value_free(
        apply(
            &database,
            &addition,
            ApplyPrecondition::Successor { current: &active },
        )
        .await
        .err(),
        MigrationError::ConstraintViolations(vec![ConstraintImpact {
            record_type: "asset".to_owned(),
            constraint: "legacy.pattern".to_owned(),
            kind: "pattern".to_owned(),
            constraint_name: field_pattern_constraint_name("asset", "legacy"),
            violating_rows: Some(1),
        }]),
    );
    assert_ready_target(&database, &active).await;
    database
        .admin
        .execute(
            &format!("UPDATE registry_data.{table} SET {field} = $1"),
            &[&"12"],
        )
        .await
        .unwrap();
    let mut active = apply(
        &database,
        &addition,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("corrected existing data admits the same successor");
    assert_ready_target(&database, &active).await;

    // Changed/removal constraints remain reviewed operations under the existing
    // evolution contract, with exact object coverage and backup binding.
    let mut prior = added;
    for (sequence, variant, candidate, target_fp) in [
        (3, Variant::PatternTightened, tightened, tightened_fp),
        (4, Variant::PatternLoosened, loosened, loosened_fp),
        (5, Variant::Base, removed, removed_fp),
    ] {
        let id = format!("pattern-{sequence}");
        let backup_bytes = format!(
            "-- Synthetic pattern migration recovery evidence for {}\n",
            active.package_digest
        )
        .into_bytes();
        let source = pattern_reviewed_source(&id, &active, &prior, &candidate, &target_fp);
        let package = prepare_and_load_reviewed(&active, &prior, variant, &target_fp, source);
        let directory = tempfile::tempdir().unwrap();
        let binding_file = write_synthetic_backup(directory.path(), &active, &backup_bytes);
        let binding = package.reviewed_migration_plan().unwrap().migrations()[0]
            .descriptor
            .backup_binding_path
            .as_deref()
            .unwrap();
        let evidence = [DestructiveBackupEvidence::new(binding, &binding_file)];
        if sequence == 3 {
            assert_value_free(
                apply_with_evidence(&database, &package, &active, &evidence)
                    .await
                    .err(),
                MigrationError::FieldPatternExistingRows {
                    entity_id: "asset".to_owned(),
                    field_id: "legacy".to_owned(),
                },
            );
            assert_non_ready_target(&database, &active, &package, "failed").await;
            database
                .admin
                .execute(
                    &format!("UPDATE registry_data.{table} SET {field} = $1"),
                    &[&"0123456789012"],
                )
                .await
                .unwrap();
        }
        active = apply_with_evidence(&database, &package, &active, &evidence)
            .await
            .expect("reviewed native pattern transition activates validated catalog");
        assert_ready_target(&database, &active).await;
        assert_eq!(active.schema_fingerprint, target_fp);
        let names: Vec<String> = database.admin.query("SELECT conname FROM pg_catalog.pg_constraint WHERE conrelid = $1::text::regclass AND conname LIKE 'breg_pattern_%'", &[&format!("registry_data.{table}")]).await.unwrap().iter().map(|row| row.get(0)).collect();
        if sequence == 5 {
            assert!(names.is_empty(), "removal leaves no orphan check");
        } else {
            assert_eq!(names, [field_pattern_constraint_name("asset", "legacy")]);
        }
        if sequence == 3 {
            for invalid in [
                "012345678901",
                "01234567890123",
                "٠١٢٣٤٥٦٧٨٩٠١٢",
                " 123456789012",
                "0123456789012\n",
                "012345\n789012",
                "",
            ] {
                let error = database
                    .admin
                    .execute(
                        &format!("UPDATE registry_data.{table} SET {field} = $1"),
                        &[&invalid],
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    error.code(),
                    Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION)
                );
                assert_eq!(
                    error.as_db_error().unwrap().constraint(),
                    Some(field_pattern_constraint_name("asset", "legacy").as_str())
                );
            }
            let stored: String = database
                .admin
                .query_one(&format!("SELECT {field} FROM registry_data.{table}"), &[])
                .await
                .unwrap()
                .get(0);
            assert_eq!(
                stored, "0123456789012",
                "native text integrity preserves the leading zero"
            );
            database
                .admin
                .execute(
                    &format!("UPDATE registry_data.{table} SET {field} = NULL"),
                    &[],
                )
                .await
                .unwrap();
            database
                .admin
                .execute(
                    &format!("UPDATE registry_data.{table} SET {field} = $1"),
                    &[&"0123456789012"],
                )
                .await
                .unwrap();
        } else if sequence == 4 {
            database
                .admin
                .execute(
                    &format!("UPDATE registry_data.{table} SET {field} = $1"),
                    &[&"prefix1suffix"],
                )
                .await
                .expect("native regex remains unanchored when authored unanchored");
        } else {
            database
                .admin
                .execute(
                    &format!("UPDATE registry_data.{table} SET {field} = $1"),
                    &[&"arbitrary"],
                )
                .await
                .expect("removed pattern no longer enforces its old rule");
        }
        prior = candidate;
    }
    database.cleanup().await;
}

fn pattern_reviewed_source(
    id: &str,
    current: &ExpectedRegistryIdentity,
    prior: &CompiledRegistry,
    candidate: &CompiledRegistry,
    final_fingerprint: &str,
) -> ReviewedMigrationSource {
    use registry_breg::generated_ddl::field_pattern_constraint_name;
    let change = compiled_registry_change_set(prior, candidate, &current.package_digest)
        .changes
        .into_iter()
        .find(|change| {
            matches!(
                change.code,
                CompiledRegistryChangeCode::FieldPatternChanged
                    | CompiledRegistryChangeCode::FieldPatternRemoved
            )
        })
        .unwrap();
    let entity = &prior.entities()["asset"];
    let name = field_pattern_constraint_name("asset", "legacy");
    let base = format!("modules/core/migrations/{id}");
    let step_path = format!("{base}/steps/pattern.sql");
    let pre_path = format!("{base}/assertions/pre.sql");
    let post_path = format!("{base}/assertions/post.sql");
    let mut sql = format!(
        "ALTER TABLE registry_data.{} DROP CONSTRAINT {}",
        entity.physical_table, name
    );
    if let Some(statement) = candidate
        .ddl()
        .statements
        .iter()
        .find(|s| s.id == "entity.asset.field.legacy.pattern")
    {
        // Expression syntax was independently validated by the candidate installer.
        // Reviewed SQL owns only the managed constraint replacement.
        sql.push_str(", ");
        sql.push_str(
            statement
                .sql
                .split_once(" ADD CONSTRAINT ")
                .map(|(_, body)| format!("ADD CONSTRAINT {body}"))
                .unwrap()
                .as_str(),
        );
    }
    let assertion = format!(
        "SELECT pg_catalog.count(*) >= 0 FROM registry_data.{}",
        entity.physical_table
    );
    let descriptor = ReviewedMigrationDescriptor {
        id: id.to_owned(),
        change_class: CompiledRegistryChangeClass::DestructiveOrIrreversible,
        covers: vec![ReviewedChangeCover::from(&change)],
        open_work: Vec::new(),
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        lock_timeout_ms: 1000,
        statement_timeout_ms: 5000,
        steps: vec![ReviewedMigrationStepDescriptor::TransactionalSql {
            id: "pattern".to_owned(),
            sql_path: step_path.clone(),
            objects: vec![ReviewedMigrationObject {
                schema: "registry_data".to_owned(),
                table: entity.physical_table.clone(),
                entity_id: "asset".to_owned(),
                kind: ReviewedMigrationObjectKind::Constraint,
                member_id: Some("pattern:legacy".to_owned()),
                physical_name: name,
            }],
            affected_rows: None,
        }],
        pre_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "pre".to_owned(),
            sql_path: pre_path.clone(),
        }],
        post_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "post".to_owned(),
            sql_path: post_path.clone(),
        }],
        rehearsal_receipt_path: format!("{base}/rehearsal.json"),
        backup_binding_path: Some(format!("{base}/backup.json")),
        history: None,
    };
    reviewed_source(ReviewedSourceRequest {
        descriptor,
        current,
        final_fingerprint,
        steps: vec![(step_path, sql)],
        pre: (pre_path, assertion.clone()),
        post: (post_path, assertion),
        row_assertions: Vec::new(),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_patterns_quote_apostrophes_and_backslashes_independent_of_session_settings() {
    let database = TestDatabase::create(1).await;
    let registry = compile_variant(Variant::PatternQuoted);
    database.provision_policy_roles(&registry).await;
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration.transaction().await.unwrap();
    transaction
        .batch_execute("SET LOCAL standard_conforming_strings = off")
        .await
        .unwrap();
    install_compiled_schema(&transaction, &registry, &database.runtime_role)
        .await
        .expect("generated native expression is safely quoted");
    transaction.commit().await.unwrap();
    task.abort();
    let entity = &registry.entities()["asset"];
    let table = quote(&entity.physical_table);
    let field = quote(&entity.fields["legacy"].physical_name);
    let accepted = r"a'\b";
    database.admin.execute(&format!("INSERT INTO registry_data.{table} (record_id, {field}, active_package_revision) VALUES ($1, $2, 'synthetic-package')"), &[&Uuid::from_u128(92), &accepted]).await.expect("quoted pattern keeps literal apostrophe and backslash semantics");
    let actual: String = database
        .admin
        .query_one(&format!("SELECT {field} FROM registry_data.{table}"), &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(actual, accepted);
    let rejected = database
        .admin
        .execute(
            &format!("UPDATE registry_data.{table} SET {field} = $1"),
            &[&"a'b"],
        )
        .await
        .unwrap_err();
    assert_eq!(
        rejected.code(),
        Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION)
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_patterns_invalid_initial_activation_is_refused_before_maintenance() {
    let database = TestDatabase::create(1).await;
    let base = compile_variant(Variant::Base);
    let fingerprint = initial_fingerprint(&database, &base).await;
    // The local unsigned test policy permits exercising the activation defense
    // independently of the production pre-sign schema-test refusal.
    let prepared = prepare_package(build_request(
        Variant::PatternInvalid,
        None,
        &fingerprint,
        PackageMigrationPlanInput::InitialCompiledDdl,
    ))
    .unwrap();
    let invalid = publish_and_load(prepared, local_context());
    assert_initial_refused_before_maintenance(
        &database,
        &invalid,
        MigrationError::FieldPatternSyntaxRefused {
            entity_id: "asset".to_owned(),
            field_id: "legacy".to_owned(),
        },
    )
    .await;
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_patterns_invalid_successors_report_the_field_for_additive_and_reviewed_paths() {
    for reviewed in [false, true] {
        let database = TestDatabase::create(1).await;
        let variant = if reviewed {
            Variant::PatternAdded
        } else {
            Variant::Base
        };
        let prior = compile_variant(variant);
        let fingerprint = initial_fingerprint(&database, &prior).await;
        let prepared = prepare_package(build_request(
            variant,
            None,
            &fingerprint,
            PackageMigrationPlanInput::InitialCompiledDdl,
        ))
        .unwrap();
        let initial = publish_and_load(prepared, local_context());
        let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
            .await
            .unwrap();
        let invalid = compile_variant(Variant::PatternInvalid);
        // An unsigned test package supplies a synthetic fingerprint to reach
        // activation independently of the pre-sign native syntax refusal.
        let target_fingerprint = format!("sha256:{}", "f".repeat(64));
        let (package, error) = if reviewed {
            let bytes = b"-- Synthetic pre-activation pattern backup\n";
            let source = pattern_reviewed_source(
                "invalid-pattern",
                &active,
                &prior,
                &invalid,
                &target_fingerprint,
            );
            let package = prepare_and_load_reviewed(
                &active,
                &prior,
                Variant::PatternInvalid,
                &target_fingerprint,
                source,
            );
            let directory = tempfile::tempdir().unwrap();
            let path = write_synthetic_backup(directory.path(), &active, bytes);
            let binding = package.reviewed_migration_plan().unwrap().migrations()[0]
                .descriptor
                .backup_binding_path
                .as_deref()
                .unwrap();
            let error = apply_with_evidence(
                &database,
                &package,
                &active,
                &[DestructiveBackupEvidence::new(binding, &path)],
            )
            .await
            .err();
            (package, error)
        } else {
            let prepared = prepare_package(build_request(
                Variant::PatternInvalid,
                Some(&active.package_digest),
                &target_fingerprint,
                PackageMigrationPlanInput::Successor {
                    prior_registry: Box::new(prior.clone()),
                },
            ))
            .unwrap();
            let package = publish_and_load(prepared, local_context());
            let error = apply(
                &database,
                &package,
                ApplyPrecondition::Successor { current: &active },
            )
            .await
            .err();
            (package, error)
        };
        let (entity_id, field_id) = ("asset".to_owned(), "legacy".to_owned());
        if reviewed {
            assert_value_free(
                error,
                MigrationError::FieldPatternSyntax {
                    entity_id,
                    field_id,
                },
            );
            assert_non_ready_target(&database, &active, &package, "failed").await;
        } else {
            // Counting the stored Records tries the pattern before maintenance.
            assert_value_free(
                error,
                MigrationError::FieldPatternSyntaxRefused {
                    entity_id,
                    field_id,
                },
            );
            assert_ready_target(&database, &active).await;
        }
        let (migration, task) = database.connect_migration().await;
        assert_eq!(
            managed_schema_fingerprint(
                &migration,
                &database.runtime_role,
                &ExpectedManagedCatalog::compiled(&prior)
            )
            .await
            .unwrap(),
            fingerprint,
            "syntax refusal preserves the pre-activation catalog on an empty table"
        );
        task.abort();
        database.cleanup().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_retired_activation_plan_kind_is_refused_without_status_mutation() {
    let (database, package) = initial_package_database().await;
    let active = apply(&database, &package, ApplyPrecondition::InitialActivation)
        .await
        .expect("current initial activation applies");
    let constraints = database
        .admin
        .query(
            "SELECT conname FROM pg_catalog.pg_constraint
         WHERE conrelid = 'registry_internal.registry_migrations'::regclass AND contype = 'c'
            AND pg_catalog.pg_get_constraintdef(oid) LIKE '%plan_kind%'",
            &[],
        )
        .await
        .expect("fixture finds the current ledger shape checks");
    for constraint in constraints {
        let name: String = constraint.get(0);
        database
            .admin
            .batch_execute(&format!(
                "ALTER TABLE registry_internal.registry_migrations DROP CONSTRAINT {}",
                quote(&name)
            ))
            .await
            .expect("fixture corrupts only its disposable ledger constraints");
    }
    database.admin.execute(
        "UPDATE registry_internal.registry_migrations SET plan_kind = 'adopted' WHERE activation_id = $1::text::uuid",
        &[&active.activation_id],
    ).await.expect("fixture writes a retired plan kind");
    assert!(read_activation_status(
        &database.migration_config,
        &database.migration_role,
        timeouts()
    )
    .await
    .is_err());
    let unchanged: bool = database
        .admin
        .query_one(
            "SELECT maintenance_status = 'ready' AND maintenance_target_package_digest IS NULL
            AND active_activation_id = $1::text::uuid
         FROM registry_internal.registry_state WHERE singleton",
            &[&active.activation_id],
        )
        .await
        .expect("current state remains readable")
        .get(0);
    assert!(unchanged);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_encryption_erasure_refuses_missing_indexes_and_activation_provenance() {
    for corruption in ["member", "flip-activation", "proposal-activation"] {
        let database = TestDatabase::create(1).await;
        let registry = compile_variant(Variant::EncryptedBase);
        let fingerprint = initial_fingerprint(&database, &registry).await;
        let package =
            prepare_and_load_initial_variant(Variant::EncryptedBase, &registry, &fingerprint);
        let active = apply(&database, &package, ApplyPrecondition::InitialActivation)
            .await
            .expect("current initial activation applies");
        seed_flip_rows(
            &database,
            &registry,
            &["retained-history-canary".to_owned()],
            false,
        )
        .await;
        let revision_snapshot: Vec<u8> = database
            .admin
            .query_one(
                "SELECT snapshot FROM registry_internal.registry_revisions",
                &[],
            )
            .await
            .expect("fixture retains one exact journal snapshot")
            .get(0);
        let boundary = if corruption == "flip-activation" {
            Uuid::from_u128(0xAD02).to_string()
        } else {
            active.activation_id.clone()
        };
        database.admin.execute(
            "INSERT INTO registry_internal.registry_field_encryption_flips
                (entity_id, field_id, boundary_package_revision, history_choice, history_commit_position,
                 sealed_row_count, sealed_journal_row_count, accepted_plaintext_journal_row_count,
                 accepted_proposal_target_row_count, accepted_proposal_submission_row_count,
                 accepted_idempotency_row_count, accepted_outbox_row_count)
             SELECT 'asset', 'secret', $1, 'erase-and-rebaseline', latest_position + 1, 0, 0, 0, 0, 0, 0, 0
             FROM registry_internal.registry_commit_head WHERE singleton", &[&boundary],
        ).await.expect("fixture records a flip boundary");
        let proposal_id = Uuid::from_u128(0xAD03);
        let origin = if corruption == "proposal-activation" {
            Uuid::from_u128(0xAD04).to_string()
        } else {
            active.activation_id.clone()
        };
        let snapshot = frozen_snapshot(
            &origin,
            FrozenEffect {
                entity: "asset",
                write: FrozenWrite::Patch {
                    record: Uuid::from_u128(1),
                    base_revision: 1,
                },
                field: "code",
                before: None,
                after: serde_json::json!("code-b"),
            },
            Some(FrozenGuard {
                entity: "asset",
                record: Uuid::from_u128(1),
                field: "secret",
                value: serde_json::json!("retained-proposal-canary"),
            }),
        );
        database.admin.execute(
            "INSERT INTO registry_internal.registry_proposal_state
                (action_id, proposal_id, owner_reference, state, submission_version, workflow_revision)
             VALUES ('fixture-action', $1, 'fixture-owner', 'cancelled', 1, 1)", &[&proposal_id],
        ).await.expect("fixture records a cancelled native Proposal");
        database.admin.execute(
            "INSERT INTO registry_internal.registry_proposal_submissions
                (action_id, proposal_id, submission_version, input_revision, contract_fingerprint, effect_digest, snapshot)
             VALUES ('fixture-action', $1, 1, 1, $2, $2, $3)",
            &[&proposal_id, &format!("sha256:{}", "7".repeat(64)), &snapshot],
        ).await.expect("fixture retains native Proposal plaintext");
        if corruption == "member" {
            database.admin.execute(
                "DELETE FROM registry_internal.registry_revision_commit_members WHERE entity_id = 'asset'", &[],
            ).await.expect("fixture removes mandatory retained revision membership");
        }
        let (mut migration, task) = database.connect_migration().await;
        let audit = database
            .audit(AuditProfile::production_from_secret_bytes(vec![0x76; 32].into()).unwrap());
        let refusal = registry_breg::field_encryption_backfill::erase_field_encryption_history(
            &mut migration,
            registry_breg::field_encryption_backfill::FieldEncryptionHistoryErasureRequest {
                expected: &active,
                migration_role: &database.migration_role,
                lock_key: registry_breg::postgres::RegistryLockKey::derive(&active.package_id)
                    .unwrap(),
                timeouts: registry_breg::history_erasure::HistoryErasureTimeouts::new(
                    Duration::from_secs(5),
                    Duration::from_secs(5),
                )
                .unwrap(),
                audit: &audit,
                operator_reference: "fixture-operator",
                reason: "fixture-refusal",
                registry: &registry,
            },
        )
        .await
        .expect_err("corrupt current history/provenance must refuse erasure");
        assert!(!format!("{refusal:?} {refusal}").contains("canary"));
        let unchanged = database.admin.query_one(
            "SELECT (SELECT count(*) FROM registry_internal.registry_revisions WHERE snapshot IS NOT NULL AND erased_at IS NULL),
                    (SELECT snapshot FROM registry_internal.registry_proposal_submissions WHERE proposal_id = $1),
                    (SELECT coverage_ready FROM registry_internal.registry_commit_head WHERE singleton),
                    (SELECT snapshot FROM registry_internal.registry_revisions)", &[&proposal_id],
        ).await.expect("retained bytes and coverage remain readable after refusal");
        assert_eq!(unchanged.get::<_, i64>(0), 1, "{corruption}");
        assert_eq!(
            unchanged.get::<_, serde_json::Value>(1),
            snapshot,
            "{corruption}"
        );
        assert!(unchanged.get::<_, bool>(2), "{corruption}");
        assert_eq!(
            unchanged.get::<_, Vec<u8>>(3),
            revision_snapshot,
            "{corruption}"
        );
        task.abort();
        database.cleanup().await;
    }
}

/// A reviewed blind-index re-index over rows an active registry already
/// holds: the predecessor and the successor declare the same encrypted
/// lookups, and only their normalization lists differ.
struct ReindexScenario {
    database: TestDatabase,
    prior: CompiledRegistry,
    candidate: CompiledRegistry,
    active: ExpectedRegistryIdentity,
    package: VerifiedPackage,
    keys: FlipKeySource,
    service: FieldEncryptionService,
    successor_normalization: Vec<NormalizationStep>,
}

struct ReindexScenarioRequest<'a> {
    prior_variant: Variant,
    prior_normalization: &'a [NormalizationStep],
    candidate_variant: Variant,
    successor_normalization: &'a [NormalizationStep],
    /// The plaintext of each seeded record, sealed under the predecessor's
    /// normalization; record ids count up from one.
    secrets: &'a [Option<&'a str>],
    /// The `alias` plaintext of each seeded record under the same lists, one
    /// per secret; empty when the variants declare no `alias`.
    aliases: &'a [Option<&'a str>],
    /// The `maximumTotalRows` of every re-index step.
    max_total_rows: u64,
}

fn blind_column(registry: &CompiledRegistry, field: &str) -> String {
    registry.entities()["asset"].fields[field]
        .encryption
        .as_ref()
        .and_then(|encryption| encryption.blind_index.as_ref())
        .expect("the field declares a blind index")
        .physical_name
        .clone()
}

/// One encrypted field as stored: its sealed envelope and its blind-index digest.
type StoredSeal = (Option<Vec<u8>>, Option<Vec<u8>>);

/// Seal one seeded plaintext the way a write under the predecessor stored it.
fn seed_seal(
    service: &FieldEncryptionService,
    field: &str,
    record_id: Uuid,
    normalization: &[NormalizationStep],
    plaintext: Option<&str>,
) -> StoredSeal {
    let Some(plaintext) = plaintext else {
        return (None, None);
    };
    let envelope = service
        .seal("asset", field, &record_id.to_string(), plaintext.as_bytes())
        .expect("the seed value seals");
    let digest = service
        .blind_index(
            "asset",
            field,
            &FieldEncryptionService::normalize(normalization, plaintext),
        )
        .to_vec();
    (Some(envelope), Some(digest))
}

async fn reindex_scenario(request: ReindexScenarioRequest<'_>) -> ReindexScenario {
    assert!(request.aliases.is_empty() || request.aliases.len() == request.secrets.len());
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the required extension");
    let prior = compile_variant(request.prior_variant);
    let fingerprint = initial_fingerprint(&database, &prior).await;
    let initial = prepare_and_load_initial_variant(request.prior_variant, &prior, &fingerprint);
    let keys = flip_key_source();
    database.provision_policy_roles(initial.registry()).await;
    let active = apply_verified_package(
        self::request(&database, &initial, ApplyPrecondition::InitialActivation)
            .with_field_encryption_key_source(AppliedFieldEncryptionKeySource::new(
                &keys.provider,
                &keys.secrets,
            )),
    )
    .await
    .expect("the encrypted predecessor activates");
    let service = FieldEncryptionService::open_existing(
        &keys.provider,
        prior.registry_id(),
        &keys.secrets,
        &database.admin,
    )
    .await
    .expect("the activated key state opens");

    let entity = &prior.entities()["asset"];
    let table = quote(&entity.physical_table);
    let code = quote(&entity.fields["code"].physical_name);
    let mut columns = vec![
        quote(&entity.fields["secret"].physical_name),
        quote(&blind_column(&prior, "secret")),
    ];
    if !request.aliases.is_empty() {
        columns.push(quote(&entity.fields["alias"].physical_name));
        columns.push(quote(&blind_column(&prior, "alias")));
    }
    let placeholders = (0..columns.len())
        .map(|index| format!("${}", index + 4))
        .collect::<Vec<_>>()
        .join(", ");
    let insert = format!(
        "INSERT INTO registry_data.{table}
             (record_id, active_package_revision, {code}, {})
         VALUES ($1, $2, $3, {placeholders})",
        columns.join(", ")
    );
    for (index, secret) in request.secrets.iter().enumerate() {
        let record_id = Uuid::from_u128(index as u128 + 1);
        let row_code = format!("c{index}");
        let (secret_envelope, secret_digest) = seed_seal(
            &service,
            "secret",
            record_id,
            request.prior_normalization,
            *secret,
        );
        let (alias_envelope, alias_digest) = seed_seal(
            &service,
            "alias",
            record_id,
            request.prior_normalization,
            request.aliases.get(index).copied().flatten(),
        );
        let mut parameters: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![
            &record_id,
            &active.activation_id,
            &row_code,
            &secret_envelope,
            &secret_digest,
        ];
        if !request.aliases.is_empty() {
            parameters.push(&alias_envelope);
            parameters.push(&alias_digest);
        }
        database
            .admin
            .execute(&insert, &parameters)
            .await
            .expect("administrator seeds a sealed row");
    }

    let candidate = compile_variant(request.candidate_variant);
    let source = blind_index_reindex_source(
        &active,
        &prior,
        &candidate,
        request.secrets.len(),
        request.max_total_rows,
    );
    let package = prepare_and_load_reviewed(
        &active,
        &prior,
        request.candidate_variant,
        &active.schema_fingerprint,
        source,
    );
    ReindexScenario {
        database,
        prior,
        candidate,
        active,
        package,
        keys,
        service,
        successor_normalization: request.successor_normalization.to_vec(),
    }
}

/// The reviewed plan of a re-index: one engine step per changed lookup, in
/// field order `secret` then `alias`, each naming only that blind-index
/// column, with no authored SQL, no history choice, and no column change,
/// since a lookup keeps its column and uniqueness.
fn blind_index_reindex_source(
    current: &ExpectedRegistryIdentity,
    prior: &CompiledRegistry,
    candidate: &CompiledRegistry,
    rehearsed_rows: usize,
    max_total_rows: u64,
) -> ReviewedMigrationSource {
    let changes = compiled_registry_change_set(prior, candidate, &current.package_digest)
        .changes
        .into_iter()
        .filter(|change| change.code == CompiledRegistryChangeCode::FieldLookupChanged)
        .collect::<Vec<_>>();
    assert!(
        !changes.is_empty(),
        "the normalization change is classified"
    );
    assert!(changes
        .iter()
        .all(|change| change.class == CompiledRegistryChangeClass::DataBackfillRequired));
    let entity = &candidate.entities()["asset"];
    let fields = ["secret", "alias"]
        .into_iter()
        .filter(|field| {
            changes
                .iter()
                .any(|change| change.target.member_id.as_deref() == Some(*field))
        })
        .collect::<Vec<_>>();
    assert_eq!(fields.len(), changes.len());
    let base = "modules/core/migrations/reindex-secret";
    let pre_path = format!("{base}/assertions/pre.sql");
    let post_path = format!("{base}/assertions/post.sql");
    let assertion_sql = format!(
        "SELECT pg_catalog.count(*) >= 0 FROM registry_data.{}",
        entity.physical_table
    );
    let steps = fields
        .iter()
        .map(
            |field| ReviewedMigrationStepDescriptor::FieldEncryptionBackfill {
                id: format!("reindex-{field}-lookup"),
                entity_id: "asset".to_owned(),
                objects: vec![ReviewedMigrationObject {
                    schema: "registry_data".to_owned(),
                    table: entity.physical_table.clone(),
                    entity_id: "asset".to_owned(),
                    kind: ReviewedMigrationObjectKind::Field,
                    member_id: Some(format!("{field}#lookup")),
                    physical_name: blind_column(candidate, field),
                }],
                cursor: ChunkCursorProtocol::RecordIdUuidArray,
                chunk_size: 2,
                max_total_rows,
                lock_timeout_ms: 50,
                statement_timeout_ms: 5_000,
            },
        )
        .collect();
    let descriptor = ReviewedMigrationDescriptor {
        id: "reindex-secret".to_owned(),
        change_class: CompiledRegistryChangeClass::DataBackfillRequired,
        covers: changes.iter().map(ReviewedChangeCover::from).collect(),
        open_work: Vec::new(),
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        lock_timeout_ms: 50,
        statement_timeout_ms: 5_000,
        steps,
        pre_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "pre".to_owned(),
            sql_path: pre_path.clone(),
        }],
        post_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "post".to_owned(),
            sql_path: post_path.clone(),
        }],
        rehearsal_receipt_path: format!("{base}/rehearsal.json"),
        backup_binding_path: None,
        history: None,
    };
    // The rehearsal ran over a representative fixture, so it never reports
    // more rows than the reviewed ceiling, whatever the live table holds.
    let rehearsed = (rehearsed_rows as u64).min(max_total_rows);
    reviewed_source(ReviewedSourceRequest {
        descriptor,
        current,
        final_fingerprint: &current.schema_fingerprint,
        steps: Vec::new(),
        pre: (pre_path, assertion_sql.clone()),
        post: (post_path, assertion_sql),
        row_assertions: fields
            .iter()
            .map(|field| RehearsalRowAssertion {
                step_id: format!("reindex-{field}-lookup"),
                affected_rows: rehearsed,
            })
            .collect(),
    })
}

async fn stored_envelopes_and_digests(scenario: &ReindexScenario) -> Vec<StoredSeal> {
    let entity = &scenario.candidate.entities()["asset"];
    let envelope = quote(&entity.fields["secret"].physical_name);
    let blind = quote(
        &entity.fields["secret"]
            .encryption
            .as_ref()
            .and_then(|encryption| encryption.blind_index.as_ref())
            .expect("the candidate declares a blind index")
            .physical_name,
    );
    scenario
        .database
        .admin
        .query(
            &format!(
                "SELECT {envelope}, {blind} FROM registry_data.{} ORDER BY record_id",
                quote(&entity.physical_table)
            ),
            &[],
        )
        .await
        .expect("stored columns read")
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

/// Rows sealed under the old normalization list are re-indexed in resumable
/// chunks: the digests follow the new list, envelopes are untouched, and the
/// unique index then refuses a record whose spelling is Unicode-equivalent to
/// a stored one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_blind_index_reindex_resumes_and_makes_the_unique_index_unicode_aware() {
    let nfc = "Zo\u{eb}";
    let nfd = "Zoe\u{308}";
    let secrets = [
        Some(nfc),
        Some("ana"),
        Some("Stra\u{df}e"),
        Some("Bob"),
        Some("Carol"),
        None,
    ];
    let scenario = reindex_scenario(ReindexScenarioRequest {
        prior_variant: Variant::EncryptedFlipOn,
        prior_normalization: &[NormalizationStep::Uppercase],
        candidate_variant: Variant::EncryptedUnicodeLookup,
        successor_normalization: &[NormalizationStep::Nfc, NormalizationStep::CaseFold],
        secrets: &secrets,
        aliases: &[],
        max_total_rows: 10_000,
    })
    .await;
    let before = stored_envelopes_and_digests(&scenario).await;
    let old_digest_of_nfd = scenario
        .service
        .blind_index(
            "asset",
            "secret",
            &FieldEncryptionService::normalize(&[NormalizationStep::Uppercase], nfd),
        )
        .to_vec();
    assert_ne!(
        before[0].1.as_ref(),
        Some(&old_digest_of_nfd),
        "the old list keeps the two spellings apart, which is the defect"
    );

    let interrupted = apply_flip(
        &scenario.database,
        &scenario.package,
        &scenario.active,
        &scenario.keys,
        Some(1),
    )
    .await;
    assert_eq!(
        interrupted.expect_err("the injected fault interrupts the re-index after one chunk"),
        MigrationError::ApplyFailed
    );
    let checkpoint = step_snapshot(
        &scenario.database,
        &scenario.package,
        "reindex-secret-lookup",
    )
    .await;
    assert_eq!(checkpoint.0, "applying");
    assert_eq!(checkpoint.1, Some(Uuid::from_u128(2)));
    assert_eq!(checkpoint.2, 2);
    // A committed chunk cannot be reverted: reconcile names the steps only
    // the same target can finish, and the retried apply resumes them.
    let assessed = reconcile(
        &scenario.database,
        &scenario.package,
        &scenario.active,
        &scenario.prior,
        false,
    )
    .await
    .expect("an interrupted re-index is an inspectable reconcile finding");
    assert_eq!(assessed.outcome, ReconcileOutcome::Unresolvable);
    assert_eq!(assessed.durable_step_progress, Some(true));
    assert_eq!(
        assessed.unresolvable_reason,
        Some(UNRESOLVABLE_STEPS_COMMITTED)
    );
    assert!(!assessed.executed);

    let target = apply_flip(
        &scenario.database,
        &scenario.package,
        &scenario.active,
        &scenario.keys,
        None,
    )
    .await
    .expect("the exact interrupted re-index target resumes and completes");
    assert_ready_target(&scenario.database, &target).await;
    let completed = step_snapshot(
        &scenario.database,
        &scenario.package,
        "reindex-secret-lookup",
    )
    .await;
    assert_eq!(completed.0, "completed");
    assert_eq!(
        completed.2, 6,
        "the resume processes every valued or null row exactly once"
    );

    let after = stored_envelopes_and_digests(&scenario).await;
    assert_eq!(after.len(), secrets.len());
    for (index, secret) in secrets.iter().enumerate() {
        assert_eq!(
            after[index].0, before[index].0,
            "the re-index never rewrites an envelope"
        );
        let expected = secret.map(|plaintext| {
            scenario
                .service
                .blind_index(
                    "asset",
                    "secret",
                    &FieldEncryptionService::normalize(
                        &scenario.successor_normalization,
                        plaintext,
                    ),
                )
                .to_vec()
        });
        assert_eq!(after[index].1, expected, "row {index} follows the new list");
    }
    assert_eq!(
        after[2].1,
        Some(
            scenario
                .service
                .blind_index(
                    "asset",
                    "secret",
                    &FieldEncryptionService::normalize(
                        &scenario.successor_normalization,
                        "STRASSE",
                    ),
                )
                .to_vec()
        ),
        "the sharp s and its expansion share one digest after the re-index"
    );

    // A record spelled in the decomposed form of a stored name derives the
    // stored digest, so the unique index refuses it.
    let entity = &scenario.candidate.entities()["asset"];
    let table = quote(&entity.physical_table);
    let code = quote(&entity.fields["code"].physical_name);
    let envelope = quote(&entity.fields["secret"].physical_name);
    let blind = quote(
        &entity.fields["secret"]
            .encryption
            .as_ref()
            .and_then(|encryption| encryption.blind_index.as_ref())
            .expect("the candidate declares a blind index")
            .physical_name,
    );
    let duplicate_id = Uuid::from_u128(100);
    let duplicate_envelope = scenario
        .service
        .seal("asset", "secret", &duplicate_id.to_string(), nfd.as_bytes())
        .expect("the duplicate seals");
    let duplicate_digest = scenario
        .service
        .blind_index(
            "asset",
            "secret",
            &FieldEncryptionService::normalize(&scenario.successor_normalization, nfd),
        )
        .to_vec();
    let refusal = scenario
        .database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.{table}
                     (record_id, active_package_revision, {code}, {envelope}, {blind})
                 VALUES ($1, $2, 'dup', $3, $4)"
            ),
            &[
                &duplicate_id,
                &target.activation_id,
                &duplicate_envelope,
                &duplicate_digest,
            ],
        )
        .await
        .expect_err("the unique blind index refuses the Unicode-equivalent spelling");
    assert_eq!(
        refusal.code(),
        Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
    );
    scenario.database.cleanup().await;
}

/// Two records that differ only by Unicode spelling collide under the new
/// list: the re-index refuses before any digest changes, names record ids
/// and no value, and leaves the step unstarted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_blind_index_reindex_refuses_unicode_equivalent_duplicates_value_free() {
    let nfc = "Zo\u{eb}-canary";
    let nfd = "Zoe\u{308}-canary";
    let secrets = [Some(nfc), Some("ana"), Some(nfd)];
    let scenario = reindex_scenario(ReindexScenarioRequest {
        prior_variant: Variant::EncryptedFlipOn,
        prior_normalization: &[NormalizationStep::Uppercase],
        candidate_variant: Variant::EncryptedUnicodeLookup,
        successor_normalization: &[NormalizationStep::Nfc, NormalizationStep::CaseFold],
        secrets: &secrets,
        aliases: &[],
        max_total_rows: 10_000,
    })
    .await;
    let before = stored_envelopes_and_digests(&scenario).await;
    let error = apply_flip(
        &scenario.database,
        &scenario.package,
        &scenario.active,
        &scenario.keys,
        None,
    )
    .await
    .expect_err("the Unicode-equivalent pair refuses the re-index");
    assert_eq!(
        error,
        MigrationError::FieldEncryptionLookupCollision {
            entity_id: "asset".to_owned(),
            record_ids: vec![
                Uuid::from_u128(1).to_string(),
                Uuid::from_u128(3).to_string()
            ],
        }
    );
    assert_flip_value_free(
        &error,
        &[nfc.to_owned(), nfd.to_owned(), "canary".to_owned()],
    );
    assert_non_ready_target(
        &scenario.database,
        &scenario.active,
        &scenario.package,
        "failed",
    )
    .await;
    let step = step_snapshot(
        &scenario.database,
        &scenario.package,
        "reindex-secret-lookup",
    )
    .await;
    assert_eq!(step.0, "pending");
    assert_eq!(step.2, 0);
    assert_eq!(
        stored_envelopes_and_digests(&scenario).await,
        before,
        "a refused re-index leaves every stored column untouched"
    );
    scenario.database.cleanup().await;
}

/// A unique lookup holds "Zoë" spelled in NFC and in NFD. Adding `nfc` to its
/// list would merge them, so the apply refuses, naming the two record ids and
/// no value, before any step commits. The active catalog survives, so
/// reconcile answers Revertible, reverts the target, and the runtime serves
/// reads again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_refused_blind_index_reindex_stays_revertible_and_readable() {
    let nfc = "Zo\u{eb}";
    let nfd = "Zoe\u{308}";
    let secrets = [Some(nfc), Some("ana"), Some(nfd)];
    let scenario = reindex_scenario(ReindexScenarioRequest {
        prior_variant: Variant::EncryptedFlipOn,
        prior_normalization: &[NormalizationStep::Uppercase],
        candidate_variant: Variant::EncryptedNfcUppercaseLookup,
        successor_normalization: &[NormalizationStep::Nfc, NormalizationStep::Uppercase],
        secrets: &secrets,
        aliases: &[],
        max_total_rows: 10_000,
    })
    .await;
    let before = stored_envelopes_and_digests(&scenario).await;
    let error = apply_flip(
        &scenario.database,
        &scenario.package,
        &scenario.active,
        &scenario.keys,
        None,
    )
    .await
    .expect_err("the NFC and NFD spellings refuse the re-index");
    assert_eq!(
        error,
        MigrationError::FieldEncryptionLookupCollision {
            entity_id: "asset".to_owned(),
            record_ids: vec![
                Uuid::from_u128(1).to_string(),
                Uuid::from_u128(3).to_string()
            ],
        }
    );
    assert_flip_value_free(&error, &[nfc.to_owned(), nfd.to_owned()]);
    assert_refused_reindex_is_revertible(&scenario, &["reindex-secret-lookup"], &before).await;
    scenario.database.cleanup().await;
}

/// Two re-index steps where only the second collides: the first step must not
/// commit before the second step's check passes, so the refusal stays
/// revertible.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_blind_index_reindex_checks_every_step_before_any_commits() {
    let nfc = "Zo\u{eb}";
    let nfd = "Zoe\u{308}";
    let scenario = reindex_scenario(ReindexScenarioRequest {
        prior_variant: Variant::EncryptedPairLookups,
        prior_normalization: &[NormalizationStep::Uppercase],
        candidate_variant: Variant::EncryptedPairNfcLookups,
        successor_normalization: &[NormalizationStep::Nfc, NormalizationStep::Uppercase],
        secrets: &[Some("one"), Some("two"), Some("three")],
        aliases: &[Some(nfc), Some("ana"), Some(nfd)],
        max_total_rows: 10_000,
    })
    .await;
    let before = stored_envelopes_and_digests(&scenario).await;
    let error = apply_flip(
        &scenario.database,
        &scenario.package,
        &scenario.active,
        &scenario.keys,
        None,
    )
    .await
    .expect_err("the colliding alias lookup refuses the whole plan");
    assert_eq!(
        error,
        MigrationError::FieldEncryptionLookupCollision {
            entity_id: "asset".to_owned(),
            record_ids: vec![
                Uuid::from_u128(1).to_string(),
                Uuid::from_u128(3).to_string()
            ],
        }
    );
    assert_flip_value_free(&error, &[nfc.to_owned(), nfd.to_owned()]);
    assert_refused_reindex_is_revertible(
        &scenario,
        &["reindex-secret-lookup", "reindex-alias-lookup"],
        &before,
    )
    .await;
    scenario.database.cleanup().await;
}

/// A re-index over more rows than its step's reviewed `maxTotalRows` would
/// stop partway and leave mixed digests, so the apply counts the rows before
/// any write and refuses by name, for a unique and a non-unique lookup alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_blind_index_reindex_refuses_more_rows_than_its_ceiling() {
    for (prior_variant, candidate_variant) in [
        (
            Variant::EncryptedFlipOn,
            Variant::EncryptedNfcUppercaseLookup,
        ),
        (
            Variant::EncryptedSharedLookup,
            Variant::EncryptedSharedNfcLookup,
        ),
    ] {
        let scenario = reindex_scenario(ReindexScenarioRequest {
            prior_variant,
            prior_normalization: &[NormalizationStep::Uppercase],
            candidate_variant,
            successor_normalization: &[NormalizationStep::Nfc, NormalizationStep::Uppercase],
            secrets: &[Some("one"), Some("two"), None],
            aliases: &[],
            max_total_rows: 2,
        })
        .await;
        let before = stored_envelopes_and_digests(&scenario).await;
        let error = apply_flip(
            &scenario.database,
            &scenario.package,
            &scenario.active,
            &scenario.keys,
            None,
        )
        .await
        .expect_err("three rows exceed the reviewed ceiling of two");
        assert_eq!(
            error,
            MigrationError::BlindIndexReindexRowLimit {
                entity_id: "asset".to_owned(),
                step_id: "reindex-secret-lookup".to_owned(),
                row_count: 3,
                maximum_total_rows: 2,
            }
        );
        assert_refused_reindex_is_revertible(&scenario, &["reindex-secret-lookup"], &before).await;
        scenario.database.cleanup().await;
    }
}

/// The operator preflight scans a re-index step the way the apply does: it
/// counts the rows the step walks and names the records whose new digests
/// collide, value-free, opening the envelopes through the configured key
/// source. Without a key source it refuses the re-index by name instead of
/// skipping it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_operator_preflight_scans_blind_index_reindex_steps() {
    let nfc = "Zo\u{eb}";
    let nfd = "Zoe\u{308}";
    let scenario = reindex_scenario(ReindexScenarioRequest {
        prior_variant: Variant::EncryptedFlipOn,
        prior_normalization: &[NormalizationStep::Uppercase],
        candidate_variant: Variant::EncryptedNfcUppercaseLookup,
        successor_normalization: &[NormalizationStep::Nfc, NormalizationStep::Uppercase],
        secrets: &[Some(nfc), Some("ana"), Some(nfd), None],
        aliases: &[],
        max_total_rows: 10_000,
    })
    .await;
    let predecessor_baseline = CompiledRegistryMigrationBaseline::from_compiled(
        &scenario.active.package_digest,
        &scenario.prior,
    );
    let plan = scenario
        .package
        .reviewed_migration_plan()
        .expect("the successor carries its reviewed plan");
    let request = |field_encryption| FieldEncryptionBackfillPreflightRequest {
        posture: scenario.package.posture(),
        expected: &scenario.active,
        migration_role: &scenario.database.migration_role,
        timeouts: FieldEncryptionBackfillTimeouts::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .expect("preflight timeouts are bounded"),
        registry: &scenario.candidate,
        plan,
        predecessor_baseline: Some(&predecessor_baseline),
        target_package_revision: scenario.package.package_digest(),
        field_encryption,
    };
    let (mut migration, migration_task) = scenario.database.connect_migration().await;
    assert_eq!(
        preflight_field_encryption_backfill(&mut migration, request(None))
            .await
            .expect_err("a re-index needs the key to open its envelopes"),
        FieldEncryptionBackfillPreflightError::KeySource
    );
    let report = preflight_field_encryption_backfill(
        &mut migration,
        request(Some(AppliedFieldEncryptionKeySource::new(
            &scenario.keys.provider,
            &scenario.keys.secrets,
        ))),
    )
    .await
    .expect("the operator preflight scans the re-index");
    migration_task.abort();
    assert!(report.steps.is_empty(), "the plan seals no plaintext");
    assert_eq!(
        report.reindex_steps,
        vec![BlindIndexReindexStepPreflight {
            entity_id: "asset".to_owned(),
            step_id: "reindex-secret-lookup".to_owned(),
            maximum_total_rows: 10_000,
            row_count: 4,
            fields: vec![BlindIndexReindexFieldPreflight {
                field_id: "secret".to_owned(),
                unique_blind_index: true,
                duplicate_record_ids: vec![
                    Uuid::from_u128(1).to_string(),
                    Uuid::from_u128(3).to_string()
                ],
            }],
        }]
    );
    let rendered = serde_json::to_string(&report).expect("the report renders");
    assert!(!rendered.contains(nfc) && !rendered.contains(nfd));
    scenario.database.cleanup().await;
}

/// A refused re-index left no durable trace: the target is `failed`, every
/// step is pending, the stored columns are unchanged, reconcile answers
/// Revertible over the intact active catalog, executing it restores the
/// active registry, and the runtime then reads every record.
async fn assert_refused_reindex_is_revertible(
    scenario: &ReindexScenario,
    step_ids: &[&str],
    before: &[StoredSeal],
) {
    assert_non_ready_target(
        &scenario.database,
        &scenario.active,
        &scenario.package,
        "failed",
    )
    .await;
    for step_id in step_ids {
        let step = step_snapshot(&scenario.database, &scenario.package, step_id).await;
        assert_eq!(step.0, "pending", "{step_id} never started");
        assert_eq!(step.2, 0, "{step_id} wrote no row");
    }
    assert_eq!(
        stored_envelopes_and_digests(scenario).await,
        before,
        "a refused re-index leaves every stored column untouched"
    );

    let assessed = reconcile(
        &scenario.database,
        &scenario.package,
        &scenario.active,
        &scenario.prior,
        false,
    )
    .await
    .expect("the refused target is assessed");
    assert_eq!(assessed.outcome, ReconcileOutcome::Revertible);
    assert_eq!(assessed.active_catalog_finding, None);
    assert_eq!(assessed.durable_step_progress, Some(false));
    let reverted = reconcile(
        &scenario.database,
        &scenario.package,
        &scenario.active,
        &scenario.prior,
        true,
    )
    .await
    .expect("the refused target reverts");
    assert!(reverted.executed);
    assert_ready_target(&scenario.database, &scenario.active).await;
    assert_eq!(
        runtime_asset_count(scenario).await,
        i64::try_from(before.len()).expect("the seed count fits"),
        "the runtime reads every record after the revert"
    );
}

/// Counts the records a runtime read transaction sees through the source view.
async fn runtime_asset_count(scenario: &ReindexScenario) -> i64 {
    let pool = scenario
        .database
        .runtime_config
        .build_pool()
        .expect("runtime pool builds");
    let mut runtime = pool.get_for_test().await.expect("runtime connects");
    let claims = ClaimContext::for_compiled(
        &scenario.prior,
        "asset",
        Some("reindex-reader".to_owned()),
        "reader",
        None,
        Vec::new(),
    )
    .expect("claim context is compiler-bound");
    let lock_key = RegistryLockKey::derive(scenario.prior.registry_id())
        .expect("lock key is bounded")
        .for_posture(registry_platform_config::Posture::Development);
    let transaction = begin_record_transaction(
        &mut runtime,
        lock_key,
        Duration::from_secs(1),
        &scenario.active,
        &claims,
    )
    .await
    .expect("the runtime opens a record transaction on the ready registry");
    let view = &scenario.prior.entities()["asset"].source_relation.sql_name;
    let role = registry_breg::postgres::policy_role_name(
        &scenario.database.runtime_role,
        registry_breg::generated_ddl::PolicyRoleKind::Record,
        "reader",
    );
    transaction
        .transaction_for_test()
        .execute(
            "SELECT pg_catalog.set_config('role', $1, true)",
            &[&role.as_str()],
        )
        .await
        .expect("switches to reader policy role");
    let count: i64 = transaction
        .transaction_for_test()
        .query_one(
            &format!(
                "SELECT pg_catalog.count(*) FROM registry_source.{}",
                quote(view)
            ),
            &[],
        )
        .await
        .expect("the runtime reads the source view")
        .get(0);
    transaction
        .rollback()
        .await
        .expect("the read transaction rolls back");
    count
}

/// A record whose new digest equals the stored digest of a record the walk
/// has not reached yet is a valid end state: each chunk clears that stale
/// digest before it writes the new ones, so the re-index completes in either
/// record order, inside one chunk or across chunks and an interruption.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_blind_index_reindex_completes_when_a_later_record_holds_a_new_digest() {
    // Under the predecessor's separator-stripping list "abc" and "AB-C" hold
    // "abc" and "ABC"; under the upper-casing successor "abc" derives "ABC"
    // and "AB-C" derives "AB-C", so the end state is unique.
    for secrets in [
        &[Some("abc"), Some("AB-C")][..],
        &[Some("AB-C"), Some("abc")][..],
    ] {
        let scenario = reindex_scenario(ReindexScenarioRequest {
            prior_variant: Variant::EncryptedSeparatorLookup,
            prior_normalization: &[NormalizationStep::RemoveSeparators],
            candidate_variant: Variant::EncryptedFlipOn,
            successor_normalization: &[NormalizationStep::Uppercase],
            secrets,
            aliases: &[],
            max_total_rows: 10_000,
        })
        .await;
        let target = apply_flip(
            &scenario.database,
            &scenario.package,
            &scenario.active,
            &scenario.keys,
            None,
        )
        .await
        .expect("a later record holding a new digest does not refuse the re-index");
        assert_ready_target(&scenario.database, &target).await;
        assert_digests_follow_successor(&scenario, secrets).await;
        scenario.database.cleanup().await;
    }

    // With chunks of two, the holder of "ABC" is in the second chunk: the
    // first chunk clears it, the interruption leaves it cleared, and the
    // resume derives its new digest.
    let secrets = [Some("abc"), Some("xy"), Some("AB-C")];
    let scenario = reindex_scenario(ReindexScenarioRequest {
        prior_variant: Variant::EncryptedSeparatorLookup,
        prior_normalization: &[NormalizationStep::RemoveSeparators],
        candidate_variant: Variant::EncryptedFlipOn,
        successor_normalization: &[NormalizationStep::Uppercase],
        secrets: &secrets,
        aliases: &[],
        max_total_rows: 10_000,
    })
    .await;
    let interrupted = apply_flip(
        &scenario.database,
        &scenario.package,
        &scenario.active,
        &scenario.keys,
        Some(1),
    )
    .await;
    assert_eq!(
        interrupted.expect_err("the injected fault interrupts the re-index after one chunk"),
        MigrationError::ApplyFailed
    );
    let stopped = stored_envelopes_and_digests(&scenario).await;
    assert_eq!(
        stopped[2].1, None,
        "the first chunk cleared the stale digest the later record held"
    );
    let target = apply_flip(
        &scenario.database,
        &scenario.package,
        &scenario.active,
        &scenario.keys,
        None,
    )
    .await
    .expect("the interrupted re-index resumes and completes");
    assert_ready_target(&scenario.database, &target).await;
    assert_digests_follow_successor(&scenario, &secrets).await;
    scenario.database.cleanup().await;
}

/// Every stored digest equals the one the successor list derives from the
/// seeded plaintext, and no two records share one.
async fn assert_digests_follow_successor(scenario: &ReindexScenario, secrets: &[Option<&str>]) {
    let stored = stored_envelopes_and_digests(scenario).await;
    assert_eq!(stored.len(), secrets.len());
    for (index, secret) in secrets.iter().enumerate() {
        let expected = secret.map(|plaintext| {
            scenario
                .service
                .blind_index(
                    "asset",
                    "secret",
                    &FieldEncryptionService::normalize(
                        &scenario.successor_normalization,
                        plaintext,
                    ),
                )
                .to_vec()
        });
        assert_eq!(
            stored[index].1, expected,
            "row {index} follows the new list"
        );
    }
    let distinct = stored
        .iter()
        .filter_map(|(_, digest)| digest.as_ref())
        .collect::<BTreeSet<_>>();
    assert_eq!(distinct.len(), secrets.iter().flatten().count());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_live_membership_rows_refuse_the_unique_index_by_name_until_repaired() {
    let database = TestDatabase::create(1).await;
    let fields = compile_variant(Variant::MembershipFields);
    let declared = compile_variant(Variant::MembershipDeclared);
    let fields_fp = initial_fingerprint(&database, &fields).await;
    let declared_fp = initial_fingerprint(&database, &declared).await;
    let initial = prepare_and_load_initial_variant(Variant::MembershipFields, &fields, &fields_fp);
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
        .await
        .unwrap();
    let active_catalog = ExpectedManagedCatalog::compiled(&fields);
    verify_catalog_identity_for_catalog(
        &database.admin,
        &active,
        &active_catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the predecessor starts with its exact managed catalog");
    let assets = quote(&fields.entities()["asset"].physical_table);
    let link = &fields.entities()["link"];
    let table = quote(&link.physical_table);
    let column = |field: &str| quote(&link.fields[field].physical_name);
    let asset = Uuid::from_u128(71);
    database
        .admin
        .execute(
            &format!("INSERT INTO registry_data.{assets} (record_id, active_package_revision) VALUES ($1, $2)"),
            &[&asset, &active.activation_id],
        )
        .await
        .unwrap();
    // Two live rows for one key and principal, written before the source was
    // declared, and a third that is inactive.
    for (id, live) in [(72_u128, true), (73, true), (74, false)] {
        database
            .admin
            .execute(
                &format!(
                    "INSERT INTO registry_data.{table} (record_id, {}, {}, {}, active_package_revision) VALUES ($1, $2, $3, $4, $5)",
                    column("asset"), column("principal"), column("active")
                ),
                &[&Uuid::from_u128(id), &asset, &"person-a", &live, &active.activation_id],
            )
            .await
            .unwrap();
    }
    let prepared = prepare_package(build_request(
        Variant::MembershipDeclared,
        Some(&active.package_digest),
        &declared_fp,
        PackageMigrationPlanInput::Successor {
            prior_registry: Box::new(fields.clone()),
        },
    ))
    .unwrap();
    let successor = publish_and_load(prepared, local_context());
    assert_value_free(
        apply(
            &database,
            &successor,
            ApplyPrecondition::Successor { current: &active },
        )
        .await
        .err(),
        MigrationError::MembershipDuplicateLiveRows {
            entity_id: "link".to_owned(),
        },
    );
    // Concurrent index preparation fails before maintenance starts, so the
    // database stays ready with no failed activation ledger row.
    assert_ready_target(&database, &active).await;
    let before_repair = durable_snapshot(&database).await;
    assert_eq!(
        before_repair.0,
        [(
            active.package_digest.clone(),
            "initial".to_owned(),
            "applied".to_owned()
        )]
    );
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{table} SET {} = false WHERE record_id = $1",
                column("active")
            ),
            &[&Uuid::from_u128(73)],
        )
        .await
        .unwrap();
    let active = apply(
        &database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
    )
    .await
    .expect("repaired rows admit the exact pinned successor");
    assert_eq!(active.activation_id, activation_at(&database, 2).await);
    assert_ready_target(&database, &active).await;
    // The index now refuses a second live row for the same key and principal.
    let error = database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{table} SET {} = true WHERE record_id = $1",
                column("active")
            ),
            &[&Uuid::from_u128(74)],
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
    );
    database.cleanup().await;
}
