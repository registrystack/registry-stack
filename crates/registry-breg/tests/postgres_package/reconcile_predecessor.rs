// SPDX-License-Identifier: Apache-2.0

#[path = "../support/sealed_release.rs"]
mod sealed_release;

use super::*;
use registry_breg::migration::{
    read_activation_status, successor_plan_is_empty_with_predecessor, ActivationPlan,
    ActivationStatus, ReviewedMigrationFaultPoint,
};
use registry_breg::migration_reconcile::{
    reconcile_failed_migration, v051_predecessor_catalog_for_test, ReconcileActiveCatalog,
    ReconcileAudit, ReconcileError, ReconcileOutcome, ReconcileReport, ReconcileRequest,
    ReconcileTimeouts, MIGRATION_RECONCILE_AUDIT_SCHEMA, UNRESOLVABLE_CATALOG_UNMATCHED,
    UNRESOLVABLE_IDENTITY_DIFFERS, UNRESOLVABLE_LEDGER_DIFFERS,
};
use registry_breg::mutation::install_mutation_schema;
use registry_breg::package::{
    compiled_registry_change_set_from_baseline, PreparedPackage, VerifiedPackage,
    VerifiedPredecessorPackage,
};
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, RegistryStateTestIdentity,
};
use registry_platform_hooks::delivery_schema;
use sealed_release::record_release;
use tokio_postgres::{error::SqlState, Client};

const HOOK_RETENTION_FUNCTION: &str =
    "registry_internal.prune_terminal_hook_deliveries(integer, integer)";
const HOOK_DELIVERY_TABLES: [&str; 3] = [
    "registry_internal.registry_outbox",
    "registry_internal.registry_webhook_deliveries",
    "registry_internal.registry_webhook_delivery_state",
];
const PREPARED_INDEXES_TABLE: &str = "registry_internal.registry_prepared_indexes";
const QUEUE_INDEX: &str = "registry_internal.registry_webhook_delivery_state_queue_idx";

#[test]
fn v051_proposal_ownership_comparison_preserves_the_full_governed_model() {
    let sealed = fingerprint(1);
    let archive = archived_proposal_package(sealed.clone());
    let predecessor = load_predecessor_package(archive.root.path(), &archive.context()).unwrap();
    let (_target_archive, no_op) = proposal_store_only_successor(&predecessor, sealed.clone());
    let archived_model = fs::read(archive.root.path().join("effective-model.json")).unwrap();
    assert_eq!(
        predecessor.migration_baseline().registry_revision,
        format!("sha256:{}", hex(&Sha256::digest(&archived_model))),
    );
    assert_eq!(predecessor.package_digest(), archive.digest());
    assert_eq!(
        no_op.manifest().migration_plan.prior_baseline.as_ref(),
        Some(predecessor.migration_baseline())
    );
    let target_model = no_op
        .manifest()
        .files
        .iter()
        .find(|file| file.role == PackageFileRole::GovernedModel)
        .unwrap();
    assert_ne!(
        target_model.sha256,
        predecessor.migration_baseline().registry_revision
    );
    assert!(successor_plan_is_empty_with_predecessor(
        &no_op,
        &predecessor
    ));

    let path = archive.root.path();
    let mut model: Value = serde_json::from_slice(&archived_model).unwrap();
    model["historicalExtension"] = json!({"value": "retained in the comparison"});
    write_signed_files(
        path,
        [("effective-model.json", canonicalize_json(&model).unwrap())],
    );
    let changed = load_predecessor_package(path, &archive.context()).unwrap();
    let (_target_archive, metadata) = proposal_store_only_successor(&changed, sealed);
    assert_ne!(changed.package_digest(), predecessor.package_digest());
    assert!(!successor_plan_is_empty_with_predecessor(
        &metadata, &changed
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v051_proposal_store_only_successor_plans_and_applies() {
    let database = TestDatabase::create(1).await;
    let (mut migration, task) = database.connect_migration().await;
    let fixture = prepare_proposal_store_package(fingerprint(1), None, |_| {});
    let registry = fixture.registry().clone();
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .unwrap();
    let catalog = ExpectedManagedCatalog::compiled(&registry);
    let target_fingerprint =
        managed_schema_fingerprint(&migration, &database.runtime_role, &catalog)
            .await
            .unwrap();
    let (predecessor, current) =
        install_v051_predecessor(&mut migration, &database, &registry).await;
    assert_ne!(target_fingerprint, current.schema_fingerprint);

    let (archive, target) = proposal_store_only_successor(&predecessor, target_fingerprint.clone());
    let (_no_op_archive, no_op) =
        proposal_store_only_successor(&predecessor, current.schema_fingerprint.clone());
    let (_wrong_target_archive, wrong_target) =
        proposal_store_only_successor(&predecessor, fingerprint(8));
    assert!(!successor_plan_is_empty_with_predecessor(
        &target,
        &predecessor
    ));
    assert!(successor_plan_is_empty_with_predecessor(
        &no_op,
        &predecessor
    ));

    let roles = ApplyRoles::new(&database.migration_role, &database.runtime_role);
    let deployment = ActivationDeployment::new("local", INSTANCE, DATABASE);
    let timeouts = ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(5)).unwrap();
    let history = predecessor.history_schema_descriptor();
    let plan = async |package: &VerifiedPackage, archive: &VerifiedPredecessorPackage| {
        database.provision_policy_roles(package.registry()).await;
        plan_verified_package(
            ApplyVerifiedPackageRequest::plan(
                &database.migration_config,
                package,
                deployment,
                ApplyPrecondition::Successor { current: &current },
                roles,
                timeouts,
            )
            .with_verified_predecessor(archive)
            .with_predecessor_history_descriptor(&history),
        )
        .await
    };
    let apply = async |package: &VerifiedPackage| {
        database.provision_policy_roles(package.registry()).await;
        apply_verified_package(
            ApplyVerifiedPackageRequest::new(
                &database.migration_config,
                package,
                deployment,
                ApplyPrecondition::Successor { current: &current },
                roles,
                timeouts,
                database.activation_audit(),
            )
            .with_verified_predecessor(&predecessor)
            .with_predecessor_history_descriptor(&history),
        )
        .await
    };
    let status = || {
        read_activation_status(
            &database.migration_config,
            &database.migration_role,
            timeouts,
        )
    };
    let before = status().await.unwrap().unwrap();
    let other_archive = load_predecessor_package(archive.root.path(), &archive.context()).unwrap();
    assert!(matches!(
        plan(&target, &other_archive).await,
        Err(MigrationError::PackageBinding)
    ));
    assert!(matches!(
        plan(&no_op, &predecessor).await,
        Err(MigrationError::EmptyPlan)
    ));
    assert!(matches!(
        apply(&no_op).await,
        Err(MigrationError::EmptyPlan)
    ));
    for result in [
        plan(&wrong_target, &predecessor).await.err(),
        apply(&wrong_target).await.err(),
    ] {
        assert!(matches!(
            result,
            Some(MigrationError::SchemaFingerprintMismatch { declared, measured })
                if declared == fingerprint(8) && measured == target_fingerprint
        ));
    }

    migration
        .batch_execute(
            "ALTER TABLE registry_internal.registry_proposal_state ADD COLUMN fixture_drift text",
        )
        .await
        .unwrap();
    for result in [
        plan(&target, &predecessor).await.err(),
        apply(&target).await.err(),
    ] {
        assert!(matches!(
            result,
            Some(MigrationError::SchemaFingerprintMismatch { declared, .. })
                if declared == current.schema_fingerprint
        ));
    }
    migration
        .batch_execute(
            "ALTER TABLE registry_internal.registry_proposal_state DROP COLUMN fixture_drift;
         WITH proposal AS (
             INSERT INTO registry_internal.registry_proposal_state
                 (action_id, proposal_id, owner_reference, state, submission_version,
                  workflow_revision, input)
             VALUES ('correction', gen_random_uuid(), 'fixture-owner', 'applied', 1, 3,
                     '{\"field\":\"retained\"}')
             RETURNING action_id, proposal_id
         ), submission AS (
             INSERT INTO registry_internal.registry_proposal_submissions
                 (action_id, proposal_id, submission_version, input_revision,
                  contract_fingerprint, effect_digest, snapshot)
             SELECT action_id, proposal_id, 1, 1, 'sha256:' || repeat('1',64),
                    'sha256:' || repeat('2',64), '{}'
             FROM proposal RETURNING action_id, proposal_id, submission_version, effect_digest
         ), application AS (
             INSERT INTO registry_internal.registry_proposal_applications
                 (action_id, proposal_id, submission_version, application_id, effect_digest,
                  applied_by, applied_at)
             SELECT action_id, proposal_id, submission_version, gen_random_uuid(), effect_digest,
                    'fixture-operator', transaction_timestamp()
             FROM submission RETURNING application_id
         )
         INSERT INTO registry_internal.registry_proposal_evidence_uses
             (application_id, ordinal, retained, expires_at)
         SELECT application_id, 0, '{\"fixture\":\"evidence\"}',
                transaction_timestamp() + interval '1 day' FROM application",
        )
        .await
        .unwrap();
    let stored_rows = || async {
        migration
            .query_one(
                "SELECT p.input::text, p.workflow_revision, e.retained::text
             FROM registry_internal.registry_proposal_state p
             JOIN registry_internal.registry_proposal_applications a USING (action_id, proposal_id)
             JOIN registry_internal.registry_proposal_evidence_uses e USING (application_id)",
                &[],
            )
            .await
            .map(|row| {
                (
                    row.get::<_, String>(0),
                    row.get::<_, i64>(1),
                    row.get::<_, String>(2),
                )
            })
            .unwrap()
    };
    let entity = &registry.entities()["neutral-record"];
    let table = quote_identifier(&entity.physical_table);
    let code = quote_identifier(&entity.fields["code"].physical_name);
    let record_id = Uuid::new_v4();
    database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.{table} (record_id, {code}, active_package_revision)
                  VALUES ($1, 'keep', $2)"
            ),
            &[&record_id, &current.activation_id],
        )
        .await
        .unwrap();
    let stored_record = || async {
        database
            .admin
            .query_one(
                &format!("SELECT to_jsonb(r) FROM registry_data.{table} r WHERE record_id = $1"),
                &[&record_id],
            )
            .await
            .unwrap()
            .get::<_, Value>(0)
    };
    let retained = stored_rows().await;
    let retained_record = stored_record().await;
    let refusals = database.activation_audit_entries();
    assert_eq!(
        plan(&target, &predecessor).await.unwrap().activation,
        PlannedActivation::Successor
    );
    assert_eq!(status().await.unwrap().unwrap(), before);
    assert_eq!(database.activation_audit_entries(), refusals);
    assert_eq!(
        managed_schema_fingerprint(
            &migration,
            &database.runtime_role,
            &v051_predecessor_catalog_for_test(&registry)
        )
        .await
        .unwrap(),
        current.schema_fingerprint,
    );

    let activated = apply(&target).await.unwrap();
    assert_eq!(activated.package_digest, target.package_digest());
    assert_eq!(activated.schema_fingerprint, target_fingerprint);
    assert_eq!(
        managed_schema_fingerprint(&migration, &database.runtime_role, &catalog)
            .await
            .unwrap(),
        target_fingerprint,
    );
    let after = status().await.unwrap().unwrap();
    assert_eq!(after.identity, activated);
    assert_eq!(after.maintenance_status, "ready");
    assert_eq!(after.ledger.len(), 2);
    assert_eq!(
        after.active_entry().unwrap().migration_kind,
        "metadata-only"
    );
    assert_eq!(stored_rows().await, retained);
    assert_eq!(stored_record().await, retained_record);
    let pool = database.runtime_config.build_pool().unwrap();
    let mut runtime = pool.get_for_test().await.unwrap();
    let startup = prepare_startup(
        archive.root.path(),
        &archive.context(),
        DATABASE,
        &mut runtime,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .unwrap();
    assert_eq!(startup.expected_identity(), &activated);
    drop(runtime);
    drop(pool);
    task.abort();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconciliation_requires_the_sealed_v051_predecessor_catalog() {
    let database = TestDatabase::create(1).await;
    let (mut migration, task) = database.connect_migration().await;
    let fixture = prepare_proposal_store_package(fingerprint(1), None, |_| {});
    let registry = fixture.registry().clone();
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .unwrap();
    let (predecessor, current) =
        install_v051_predecessor(&mut migration, &database, &registry).await;
    let legacy = v051_predecessor_catalog_for_test(&registry);
    // A metadata-only successor has the same Registry DDL. Even when it
    // declares the legacy fingerprint, the target cannot use that inventory.
    let (target_archive, target) =
        metadata_only_successor(&predecessor, current.schema_fingerprint.clone());
    assert_eq!(v051_predecessor_catalog_for_test(target.registry()), legacy);
    let activation_id = pin_successor(&migration, &database, &predecessor, &target, "failed").await;

    let audit = database.activation_audit();
    let reconcile_with_predecessor = |current, archived, audit| {
        reconcile_failed_migration(ReconcileRequest {
            config: &database.migration_config,
            target_package: &target,
            current,
            current_catalog: ReconcileActiveCatalog::VerifiedPredecessor(archived),
            migration_role: &database.migration_role,
            runtime_role: &database.runtime_role,
            timeouts: ReconcileTimeouts::new(Duration::from_secs(1), Duration::from_secs(5))
                .unwrap(),
            audit,
            operator_reference: "legacy-assessment",
            events: registry_breg::proposal_events::ActivationEventCapture::new("reconcile-test"),
        })
    };
    let reconcile = |current, audit| reconcile_with_predecessor(current, &predecessor, audit);
    let assess = ReconcileAudit::Assess(audit.profile());
    let intact = reconcile(&current, assess).await.unwrap();
    assert_eq!(intact.outcome, ReconcileOutcome::Revertible);
    assert_eq!(
        intact.target_catalog_finding,
        Some("managed object ownership differs from the closed catalog"),
    );
    assert!(intact.active_catalog_finding.is_none());
    assert!(!intact.executed);

    // The pinned digest and both catalogs stay the same as the ledger identity differs.
    let update_ledger = |assignment: &str| {
        let migration = &migration;
        let sql = format!(
            "UPDATE registry_internal.registry_migrations SET {assignment}
             WHERE activation_id = $1"
        );
        async move {
            assert_eq!(migration.execute(&sql, &[&activation_id]).await.unwrap(), 1);
        }
    };
    let wrong_digest = fingerprint(4);
    let right_predecessor = format!(
        "predecessor_package_digest = '{}'",
        predecessor.package_digest()
    );
    let wrong_predecessor = format!("predecessor_package_digest = '{wrong_digest}'");
    let right_revision = format!("registry_revision = '{}'", target.registry().revision());
    let wrong_revision = format!("registry_revision = '{wrong_digest}'");
    let wrong_plan = format!(
        "migration_kind = 'compiled-additive', statement_checksums = ARRAY['{wrong_digest}']"
    );
    let right_role = format!("runtime_role = '{}'", database.runtime_role.as_str());
    for (change, restore) in [
        (wrong_predecessor.as_str(), right_predecessor.as_str()),
        (wrong_revision.as_str(), right_revision.as_str()),
        (
            "plan_kind = 'initial', predecessor_package_digest = NULL",
            &format!("plan_kind = 'successor', {right_predecessor}"),
        ),
        (
            wrong_plan.as_str(),
            "migration_kind = 'metadata-only', statement_checksums = ARRAY[]::text[]",
        ),
        ("role_mode = 'single'", "role_mode = 'split'"),
        ("runtime_role = 'different_role'", right_role.as_str()),
    ] {
        update_ledger(change).await;
        let refused = reconcile(&current, assess).await.unwrap();
        assert_eq!(refused.outcome, ReconcileOutcome::Unresolvable, "{change}");
        assert_eq!(
            refused.unresolvable_reason,
            Some(UNRESOLVABLE_LEDGER_DIFFERS)
        );
        assert!(refused.target_catalog_finding.is_none());
        assert!(refused.active_catalog_finding.is_none());
        assert!(!refused.executed);
        assert_eq!(
            reconcile(&current, ReconcileAudit::Execute(&audit))
                .await
                .unwrap(),
            refused
        );
        assert!(database.activation_audit_entries().is_empty());
        update_ledger(restore).await;
    }

    let other_archive =
        load_predecessor_package(target_archive.root.path(), &target_archive.context()).unwrap();
    assert_eq!(other_archive.package_id(), predecessor.package_id());
    assert_eq!(
        other_archive.schema_fingerprint(),
        predecessor.schema_fingerprint(),
    );
    assert_ne!(other_archive.package_digest(), predecessor.package_digest());
    let refused = reconcile_with_predecessor(&current, &other_archive, assess)
        .await
        .unwrap();
    assert_eq!(refused.outcome, ReconcileOutcome::Unresolvable);
    assert_eq!(
        refused.unresolvable_reason,
        Some(UNRESOLVABLE_IDENTITY_DIFFERS),
    );
    assert!(refused.target_catalog_finding.is_none());
    assert!(refused.active_catalog_finding.is_none());
    assert!(!refused.executed);

    let mismatched = ExpectedRegistryIdentity {
        schema_fingerprint: fingerprint(3),
        ..current.clone()
    };
    set_recorded_fingerprint(&migration, &mismatched.schema_fingerprint).await;
    let refused = reconcile(&mismatched, assess).await.unwrap();
    assert_eq!(refused.outcome, ReconcileOutcome::Unresolvable);
    assert_eq!(
        refused.unresolvable_reason,
        Some(UNRESOLVABLE_IDENTITY_DIFFERS)
    );
    set_recorded_fingerprint(&migration, &current.schema_fingerprint).await;

    let runtime_role = quote_identifier(database.runtime_role.as_str());
    for (change, restore, finding) in [
        (
            format!("GRANT SELECT (application_id) ON registry_internal.registry_proposal_evidence_uses TO {runtime_role}"),
            format!("REVOKE SELECT (application_id) ON registry_internal.registry_proposal_evidence_uses FROM {runtime_role}"),
            "managed column privileges differ from the closed catalog",
        ),
        (
            "ALTER TABLE registry_internal.registry_proposal_state ADD COLUMN fixture_drift text".to_owned(),
            "ALTER TABLE registry_internal.registry_proposal_state DROP COLUMN fixture_drift".to_owned(),
            "managed schema fingerprint differs from the expected package",
        ),
        (
            format!("GRANT SELECT ON registry_internal.registry_proposal_evidence_uses TO {runtime_role}"),
            format!("REVOKE SELECT ON registry_internal.registry_proposal_evidence_uses FROM {runtime_role}"),
            "managed object privileges differ from the closed catalog",
        ),
        (
            "CREATE TABLE registry_internal.registry_proposal_messages (fixture_id bigint)".to_owned(),
            "DROP TABLE registry_internal.registry_proposal_messages".to_owned(),
            "managed object ownership differs from the closed catalog",
        ),
    ] {
        migration.batch_execute(&change).await.unwrap();
        let refused = reconcile(&current, assess).await.unwrap();
        assert_eq!(refused.outcome, ReconcileOutcome::Unresolvable);
        assert_eq!(refused.active_catalog_finding, Some(finding));
        migration.batch_execute(&restore).await.unwrap();
    }

    let still_pinned = reconcile(&current, assess).await.unwrap();
    assert_eq!(still_pinned.outcome, ReconcileOutcome::Revertible);
    assert!(database.activation_audit_entries().is_empty());
    let reverted = reconcile(&current, ReconcileAudit::Execute(&audit))
        .await
        .unwrap();
    assert!(reverted.executed);
    assert_eq!(
        reconcile(&current, assess).await.unwrap().outcome,
        ReconcileOutcome::Ready
    );
    task.abort();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v051_proposal_store_successor_resumes_before_storage_install() {
    let database = TestDatabase::create(1).await;
    let (mut migration, task) = database.connect_migration().await;
    let fixture = prepare_proposal_store_package(fingerprint(1), None, |_| {});
    let registry = fixture.registry().clone();
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .unwrap();
    let target_catalog = ExpectedManagedCatalog::compiled(&registry);
    let target_fingerprint =
        managed_schema_fingerprint(&migration, &database.runtime_role, &target_catalog)
            .await
            .unwrap();
    let (predecessor, current) =
        install_v051_predecessor(&mut migration, &database, &registry).await;
    let (_archive, target) =
        proposal_store_only_successor(&predecessor, target_fingerprint.clone());

    // v0.52 could pin this metadata-only successor before installing Proposal storage.
    let activation_id = pin_successor(&migration, &database, &predecessor, &target, "applying")
        .await
        .to_string();
    let deployment = ActivationDeployment::new("local", INSTANCE, DATABASE);
    let roles = ApplyRoles::new(&database.migration_role, &database.runtime_role);
    let timeouts = ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(5)).unwrap();
    let history = predecessor.history_schema_descriptor();
    let status = || {
        read_activation_status(
            &database.migration_config,
            &database.migration_role,
            timeouts,
        )
    };
    let plan = || {
        plan_verified_package(
            ApplyVerifiedPackageRequest::plan(
                &database.migration_config,
                &target,
                deployment,
                ApplyPrecondition::Successor { current: &current },
                roles,
                timeouts,
            )
            .with_verified_predecessor(&predecessor)
            .with_predecessor_history_descriptor(&history),
        )
    };
    let pinned = status().await.unwrap().unwrap();
    assert_eq!(pinned.identity, current);
    assert_eq!(pinned.maintenance_status, "applying");
    assert_eq!(
        pinned.maintenance_target_package_digest.as_deref(),
        Some(target.package_digest()),
    );

    migration
        .batch_execute(
            "ALTER TABLE registry_internal.registry_proposal_state ADD COLUMN subject_reference text",
        )
        .await
        .unwrap();
    assert!(matches!(
        plan().await,
        Err(MigrationError::CatalogRefused(_))
    ));
    assert_eq!(status().await.unwrap().unwrap(), pinned);
    migration
        .batch_execute(
            "ALTER TABLE registry_internal.registry_proposal_state DROP COLUMN subject_reference",
        )
        .await
        .unwrap();

    let resumed = plan().await.unwrap();
    assert_eq!(resumed.activation, PlannedActivation::Successor);
    assert_eq!(
        resumed.resumes_activation_id.as_deref(),
        Some(activation_id.as_str())
    );
    assert_eq!(status().await.unwrap().unwrap(), pinned);
    assert!(database.activation_audit_entries().is_empty());
    assert_eq!(
        managed_schema_fingerprint(
            &migration,
            &database.runtime_role,
            &v051_predecessor_catalog_for_test(&registry),
        )
        .await
        .unwrap(),
        current.schema_fingerprint,
    );

    database.provision_policy_roles(target.registry()).await;
    let activated = apply_verified_package(
        ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            &target,
            deployment,
            ApplyPrecondition::Successor { current: &current },
            roles,
            timeouts,
            database.activation_audit(),
        )
        .with_verified_predecessor(&predecessor)
        .with_predecessor_history_descriptor(&history),
    )
    .await
    .unwrap();
    assert_eq!(activated.package_digest, target.package_digest());
    assert_eq!(activated.activation_id, activation_id);
    assert_eq!(activated.schema_fingerprint, target_fingerprint);
    assert_eq!(
        managed_schema_fingerprint(&migration, &database.runtime_role, &target_catalog)
            .await
            .unwrap(),
        target_fingerprint,
    );
    let ready = status().await.unwrap().unwrap();
    assert_eq!(ready.identity, activated);
    assert_eq!(ready.maintenance_status, "ready");
    assert!(ready.maintenance_target_package_digest.is_none());
    assert_eq!(ready.ledger.len(), 2);
    let applied = ready.active_entry().unwrap();
    assert_eq!(applied.migration_kind, "metadata-only");
    assert_eq!(applied.outcome, "applied");
    task.abort();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconciliation_completes_the_exact_target_of_a_v051_predecessor() {
    let database = TestDatabase::create(1).await;
    let (mut migration, task) = database.connect_migration().await;
    let fixture = prepare_proposal_store_package(fingerprint(1), None, |_| {});
    let registry = fixture.registry().clone();
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .unwrap();
    let target_catalog = ExpectedManagedCatalog::compiled(&registry);
    let target_fingerprint =
        managed_schema_fingerprint(&migration, &database.runtime_role, &target_catalog)
            .await
            .unwrap();
    let (predecessor, current) =
        install_v051_predecessor(&mut migration, &database, &registry).await;
    let (_archive, target) =
        proposal_store_only_successor(&predecessor, target_fingerprint.clone());
    let activation_id = pin_successor(&migration, &database, &predecessor, &target, "failed").await;

    // Model an interrupted activation after the supported storage upgrade
    // reached the target catalog but before its identity was made active.
    install_mutation_schema(&migration, &database.runtime_role)
        .await
        .unwrap();
    let audit = database.activation_audit();
    let operator_reference = "legacy-completion";
    let reconcile = |audit| {
        reconcile_failed_migration(ReconcileRequest {
            config: &database.migration_config,
            target_package: &target,
            current: &current,
            current_catalog: ReconcileActiveCatalog::VerifiedPredecessor(&predecessor),
            migration_role: &database.migration_role,
            runtime_role: &database.runtime_role,
            timeouts: ReconcileTimeouts::new(Duration::from_secs(1), Duration::from_secs(5))
                .unwrap(),
            audit,
            operator_reference,
            events: registry_breg::proposal_events::ActivationEventCapture::new("reconcile-test"),
        })
    };
    let status = || {
        read_activation_status(
            &database.migration_config,
            &database.migration_role,
            ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(5)).unwrap(),
        )
    };
    let assess = ReconcileAudit::Assess(audit.profile());
    let pinned = status().await.unwrap().unwrap();
    assert_eq!(pinned.identity, current);
    assert_eq!(pinned.maintenance_status, "failed");
    assert_eq!(
        pinned.maintenance_target_package_digest.as_deref(),
        Some(target.package_digest()),
    );

    migration
        .batch_execute(
            "ALTER TABLE registry_internal.registry_proposal_state ADD COLUMN fixture_drift text",
        )
        .await
        .unwrap();
    let drifted = reconcile(assess).await.unwrap();
    assert_eq!(drifted.outcome, ReconcileOutcome::Unresolvable);
    assert_eq!(
        drifted.unresolvable_reason,
        Some(UNRESOLVABLE_CATALOG_UNMATCHED),
    );
    assert_eq!(
        drifted.target_catalog_finding,
        Some("managed schema fingerprint differs from the expected package"),
    );
    assert!(!drifted.executed);
    migration
        .batch_execute(
            "ALTER TABLE registry_internal.registry_proposal_state DROP COLUMN fixture_drift",
        )
        .await
        .unwrap();

    let completable = reconcile(assess).await.unwrap();
    assert_eq!(completable.outcome, ReconcileOutcome::Completable);
    assert!(completable.target_catalog_finding.is_none());
    assert!(completable.active_catalog_finding.is_some());
    assert!(!completable.executed);
    let resume = plan_verified_package(
        ApplyVerifiedPackageRequest::plan(
            &database.migration_config,
            &target,
            ActivationDeployment::new("local", INSTANCE, DATABASE),
            ApplyPrecondition::Successor { current: &current },
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(5)).unwrap(),
        )
        .with_verified_predecessor(&predecessor),
    )
    .await
    .unwrap();
    assert_eq!(resume.activation, PlannedActivation::Successor);
    assert_eq!(
        resume.resumes_activation_id,
        Some(activation_id.to_string())
    );
    assert_eq!(status().await.unwrap().unwrap(), pinned);
    assert!(database.activation_audit_entries().is_empty());

    let completed = reconcile(ReconcileAudit::Execute(&audit)).await.unwrap();
    assert_eq!(completed.outcome, ReconcileOutcome::Completable);
    assert!(completed.executed);

    let activation_id = activation_id.to_string();
    let ready = status().await.unwrap().unwrap();
    assert_eq!(ready.maintenance_status, "ready");
    assert!(ready.maintenance_target_package_digest.is_none());
    assert_eq!(
        ready.identity,
        ExpectedRegistryIdentity {
            package_digest: target.package_digest().to_owned(),
            activation_id: activation_id.clone(),
            schema_fingerprint: target_fingerprint,
            ..current
        },
    );
    assert_eq!(ready.ledger.len(), 2);
    let applied = ready.active_entry().unwrap();
    assert_eq!(applied.outcome, "applied");
    assert!(applied.applied_at.is_some());
    assert_eq!(
        applied.predecessor_package_digest.as_deref(),
        Some(predecessor.package_digest()),
    );

    let entries = database.activation_audit_entries();
    let [request, response] = entries.as_slice() else {
        panic!("one reconciliation request and response must be recorded");
    };
    for (entry, phase, outcome) in [
        (request, "request", "started"),
        (response, "response", "committed"),
    ] {
        assert_eq!(entry["schema"], MIGRATION_RECONCILE_AUDIT_SCHEMA);
        assert_eq!(entry["correlation"], activation_id);
        assert_eq!(entry["phase"], phase);
        let record = &entry["record"];
        assert_eq!(record["outcome"], outcome);
        assert_eq!(record["action"], "completed");
        assert_eq!(record["packageDigest"], predecessor.package_digest());
        assert_eq!(record["targetPackageDigest"], target.package_digest());
        assert!(!entry.to_string().contains(operator_reference));
    }
    assert_eq!(response["record"]["targetCatalogVerified"], true);
    assert_eq!(response["record"]["activeCatalogVerified"], false);
    task.abort();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v059_predecessor_plans_and_applies_to_narrowed_hook_retention() {
    let fixture = V059PredecessorFixture::install().await;
    let before = fixture.assert_s0_ready().await;

    fixture
        .assert_clean_s0_plan(&before, "S0 plans successor cleanly")
        .await;

    let activated = fixture
        .apply()
        .await
        .expect("S0 applies successor cleanly to S3");
    assert_eq!(activated.package_digest, fixture.target.package_digest());
    assert_eq!(activated.schema_fingerprint, fixture.target_fingerprint);
    fixture
        .assert_s3_runtime_ready(&activated, "metadata-only")
        .await;
    fixture.finish().await;
}

/// A database that v0.60 activated has row policies for one runtime role. The
/// successor replaces them, whether it changes nothing, adds a Record type, or
/// adds a hierarchy with a boundary that reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v060_predecessor_moves_to_a_policy_role_for_each_profile() {
    for target in [
        PlanChoice::Schema,
        PlanChoice::SecondTable,
        PlanChoice::AreaTables,
    ] {
        let fixture = V059PredecessorFixture::install_sealed_by("0.60.0", target).await;
        let (before_layout, shared_policies) = fixture.policy_layout().await;
        assert_eq!(before_layout, "legacy");
        assert!(shared_policies > 0);
        let before = fixture.status().await;
        fixture.plan().await.expect("the v0.60 database plans");
        assert_eq!(fixture.status().await, before, "planning changes nothing");

        let activated = fixture.apply().await.expect("the v0.60 database upgrades");
        assert_eq!(activated.package_digest, fixture.target.package_digest());
        assert_eq!(activated.schema_fingerprint, fixture.target_fingerprint);
        assert_eq!(
            fixture.policy_layout().await,
            ("role-scoped".to_owned(), 0),
            "no permissive policy names PUBLIC or the runtime login"
        );
        fixture
            .assert_target_catalog_and_privileges("the upgrade ends at the compiled catalog")
            .await;
        fixture.finish().await;
    }
}

/// The policies and grants of the successor commit before its activation. An
/// upgrade that stops between the two leaves the v0.60 activation recorded and
/// the registry closed, and the same apply then finishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v060_predecessor_resumes_after_the_policy_roles_hold_their_grants() {
    for (target, kind) in [
        (PlanChoice::Schema, "metadata-only"),
        (PlanChoice::SecondTable, "compiled-additive"),
        (PlanChoice::AreaTables, "compiled-additive"),
    ] {
        let fixture = V059PredecessorFixture::install_sealed_by("0.60.0", target).await;
        assert_eq!(
            fixture
                .apply_until(
                    V059PredecessorFixture::timeouts(),
                    Some(ReviewedMigrationFaultPoint::BeforeActivation),
                )
                .await
                .err(),
            Some(MigrationError::ApplyFailed)
        );
        let (_, activation) = fixture
            .assert_unactivated_successor_status("failed", kind)
            .await;
        assert_eq!(
            fixture.policy_layout().await,
            ("legacy".to_owned(), 0),
            "the successor's policies are in place under the recorded v0.60 activation"
        );
        fixture
            .assert_target_catalog_and_privileges("the grants committed before the stop")
            .await;

        let planned = fixture.plan().await.expect("the stopped upgrade plans");
        assert_eq!(planned.resumes_activation_id.as_deref(), Some(&*activation));
        let resumed = fixture.apply().await.expect("the same apply resumes");
        assert_eq!(resumed.activation_id, activation);
        assert_eq!(resumed.schema_fingerprint, fixture.target_fingerprint);
        assert_eq!(fixture.policy_layout().await, ("role-scoped".to_owned(), 0));
        assert_eq!(fixture.status().await.maintenance_status, "ready");
        fixture
            .assert_target_catalog_and_privileges("the resumed upgrade keeps the target catalog")
            .await;
        fixture.finish().await;
    }
}

/// The earlier release compares its whole catalog at start, so a member that the
/// failed activation leaves behind keeps it from serving again. The way back
/// restores the exact catalog, and the same package can activate afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v060_predecessor_gets_its_exact_catalog_back_after_a_failed_activation() {
    for target in [PlanChoice::Schema, PlanChoice::SecondTable] {
        let fixture = V059PredecessorFixture::install_sealed_by("0.60.0", target).await;
        let before = managed_catalog(&fixture.database).await;
        assert!(!before.iter().any(|entry| entry.contains("policy_layout")));
        fixture.plan().await.expect("the v0.60 database plans");

        fixture
            .database
            .admin
            .batch_execute(
                "CREATE FUNCTION public.fixture_refuse_target_table() RETURNS event_trigger
                     LANGUAGE plpgsql SET search_path = pg_catalog AS $$
                 BEGIN
                     IF EXISTS (SELECT 1 FROM registry_internal.registry_state
                                 WHERE maintenance_status = 'applying') THEN
                         RAISE EXCEPTION 'the fixture refuses the target catalog';
                     END IF;
                 END
                 $$;
                 CREATE EVENT TRIGGER fixture_refuse_target_table ON ddl_command_end
                     WHEN TAG IN ('CREATE TABLE')
                     EXECUTE FUNCTION public.fixture_refuse_target_table();",
            )
            .await
            .expect("administrator installs the fault");
        fixture
            .apply()
            .await
            .expect_err("the first activation fails after maintenance began");
        assert_ne!(fixture.status().await.maintenance_status, "ready");
        fixture
            .database
            .admin
            .batch_execute(
                "DROP EVENT TRIGGER fixture_refuse_target_table;
                 DROP FUNCTION public.fixture_refuse_target_table();",
            )
            .await
            .expect("administrator removes the fault");

        let reverted = fixture
            .reconcile_execute("v060-way-back")
            .await
            .expect("nothing of the target committed, so the activation can go back");
        assert_eq!(reverted.outcome, ReconcileOutcome::Revertible);
        assert!(reverted.executed);
        let ready = fixture.status().await;
        assert_eq!(ready.maintenance_status, "ready");
        assert_eq!(ready.identity, fixture.current);
        assert_eq!(managed_catalog(&fixture.database).await, before);

        let activated = fixture
            .apply()
            .await
            .expect("the same package activates after the way back");
        assert_eq!(activated.schema_fingerprint, fixture.target_fingerprint);
        assert_eq!(fixture.policy_layout().await, ("role-scoped".to_owned(), 0));
        fixture.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v059_predecessor_refuses_unrelated_extra_grant() {
    let fixture = V059PredecessorFixture::install().await;
    let before = fixture.assert_s0_ready().await;
    fixture
        .assert_clean_s0_plan(&before, "clean S0 plans cleanly before drift")
        .await;

    let runtime_role = quote_identifier(fixture.database.runtime_role.as_str());
    fixture
        .migration
        .batch_execute(&format!(
            "GRANT SELECT ON registry_internal.registry_proposal_evidence_uses TO {runtime_role}"
        ))
        .await
        .unwrap();

    for result in [fixture.plan().await.err(), fixture.apply().await.err()] {
        assert!(matches!(
            result,
            Some(MigrationError::CatalogRefused(
                "managed object privileges differ from the closed catalog"
            ))
        ));
    }
    assert_eq!(fixture.status().await, before);
    assert_eq!(
        hook_retention_privileges(&fixture.database).await,
        HookRetentionPrivileges::S0,
        "refused S0 apply must leave hook privileges untouched"
    );

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v059_predecessor_reconciles_applying_s1_back_to_s0() {
    let fixture = V059PredecessorFixture::install().await;
    let (activation_id, pinned) = fixture.pin_applying().await;
    assert_eq!(
        hook_retention_privileges(&fixture.database).await,
        HookRetentionPrivileges::S0,
        "S1 must retain the v0.59 hook privileges before target DDL runs"
    );

    let operator_reference = "v059-s1-revert";
    let assessed = fixture.reconcile_assess(operator_reference).await.unwrap();
    fixture.assert_revertible_s0_report(&assessed, &pinned, false);
    assert_eq!(fixture.status().await, pinned);
    assert!(fixture.database.activation_audit_entries().is_empty());
    assert_eq!(
        hook_retention_privileges(&fixture.database).await,
        HookRetentionPrivileges::S0,
        "assessing S1 must leave hook privileges unchanged"
    );

    let reverted = fixture.reconcile_execute(operator_reference).await.unwrap();

    let activation_id = activation_id.to_string();
    let ready = fixture.status().await;
    fixture.assert_revertible_s0_report(&reverted, &ready, true);
    assert_eq!(ready.identity, fixture.current);
    assert_eq!(ready.maintenance_status, "ready");
    assert!(ready.maintenance_target_package_digest.is_none());
    assert_eq!(ready.ledger.len(), 2);
    assert_eq!(ready.active_entry().unwrap().outcome, "applied");
    let abandoned = ready
        .ledger
        .iter()
        .find(|entry| entry.activation_id == activation_id)
        .expect("reverted ledger entry must remain in the activation ledger");
    assert_eq!(abandoned.outcome, "reverted");
    assert!(abandoned.completed_at.is_some());
    assert!(abandoned.applied_at.is_none());
    assert_eq!(
        hook_retention_privileges(&fixture.database).await,
        HookRetentionPrivileges::S0,
        "reverting S1 must leave the database in S0"
    );
    fixture.assert_reconcile_audit(&activation_id, "reverted", operator_reference, false, true);
    assert_eq!(
        fixture
            .reconcile_assess(operator_reference)
            .await
            .unwrap()
            .outcome,
        ReconcileOutcome::Ready,
    );
    let replanned = fixture
        .plan()
        .await
        .expect("reverted S0 plans a fresh successor cleanly");
    assert_eq!(replanned.activation, PlannedActivation::Successor);
    assert!(replanned.resumes_activation_id.is_none());
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v059_predecessor_reconciles_applying_s2_to_s3() {
    let mut fixture = V059PredecessorFixture::install().await;
    let (activation_id, pinned) = fixture.pin_applying().await;
    // Model an interrupted activation after the target catalog transaction
    // committed the revoked DELETE and retention function, before activation.
    fixture.commit_target_catalog_in_transaction().await;
    assert_eq!(fixture.status().await, pinned);

    let operator_reference = "v059-s2-complete";
    let assessed = fixture.reconcile_assess(operator_reference).await.unwrap();
    fixture.assert_completable_s2_report(&assessed, &pinned, false);

    let resume = fixture
        .plan()
        .await
        .expect("S2 remains resumable by plan before completion");
    assert_eq!(resume.activation, PlannedActivation::Successor);
    assert_eq!(
        resume.resumes_activation_id,
        Some(activation_id.to_string())
    );
    assert_eq!(fixture.status().await, pinned);
    assert!(fixture.database.activation_audit_entries().is_empty());

    let completed = fixture.reconcile_execute(operator_reference).await.unwrap();

    let activation_id = activation_id.to_string();
    let expected_identity = ExpectedRegistryIdentity {
        package_digest: fixture.target.package_digest().to_owned(),
        activation_id: activation_id.clone(),
        schema_fingerprint: fixture.target_fingerprint.clone(),
        ..fixture.current.clone()
    };
    fixture.assert_reconcile_audit(&activation_id, "completed", operator_reference, true, false);
    let ready = fixture
        .assert_s3_runtime_ready(&expected_identity, "metadata-only")
        .await;
    fixture.assert_completable_s2_report(&completed, &ready, true);
    assert_eq!(
        fixture
            .reconcile_assess(operator_reference)
            .await
            .unwrap()
            .outcome,
        ReconcileOutcome::Ready,
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v059_predecessor_reconcile_refuses_mixed_function_and_runtime_delete() {
    let mut fixture = V059PredecessorFixture::install().await;
    let (_activation_id, pinned) = fixture.pin_applying().await;
    fixture.commit_target_catalog_in_transaction().await;
    grant_runtime_hook_delete(&fixture.migration, fixture.database.runtime_role.as_str()).await;
    assert_eq!(
        hook_retention_privileges(&fixture.database).await,
        HookRetentionPrivileges::MIXED,
        "tampered database must hold both the retention function and runtime DELETE on hook tables"
    );

    let operator_reference = "v059-mixed-refusal";
    let assessed = fixture.reconcile_assess(operator_reference).await.unwrap();
    assert_eq!(assessed.outcome, ReconcileOutcome::Unresolvable);
    assert_reconcile_report_identity(&assessed, &pinned, fixture.target.package_digest());
    assert_eq!(
        assessed.unresolvable_reason,
        Some(UNRESOLVABLE_CATALOG_UNMATCHED),
    );
    assert_eq!(
        assessed.target_catalog_finding,
        Some("managed object privileges differ from the closed catalog"),
    );
    assert_eq!(
        assessed.active_catalog_finding,
        Some("managed object ownership differs from the closed catalog"),
    );
    assert!(!assessed.executed);

    let refused = fixture.reconcile_execute(operator_reference).await;
    assert_eq!(
        refused,
        Err(ReconcileError::Unresolvable {
            reason: UNRESOLVABLE_CATALOG_UNMATCHED,
            target_catalog_finding: Some(
                "managed object privileges differ from the closed catalog",
            ),
            active_catalog_finding: Some(
                "managed object ownership differs from the closed catalog",
            ),
        }),
    );
    assert_eq!(fixture.status().await, pinned);
    assert!(fixture.database.activation_audit_entries().is_empty());
    assert_eq!(
        hook_retention_privileges(&fixture.database).await,
        HookRetentionPrivileges::MIXED,
        "refused reconciliation must not mutate database state or hook privileges"
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v059_predecessor_apply_interrupts_between_catalog_commit_and_activation() {
    let fixture = V059PredecessorFixture::install().await;
    fixture.assert_s0_ready().await;

    let (mut blocker, blocker_task) = fixture.database.connect_migration().await;
    let blocker_pid: i32 = blocker
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let held = blocker.transaction().await.unwrap();
    // Let successor apply pin the ledger and commit the target catalog and
    // hook privileges, then pause activation on the target history descriptor.
    held.batch_execute("LOCK TABLE registry_internal.registry_history_schemas IN SHARE MODE")
        .await
        .expect("test blocks descriptor writes while permitting reads");

    let apply_timeouts =
        ApplyTimeouts::new(Duration::from_secs(5), Duration::from_secs(10)).unwrap();
    let (pinned, pending_activation_id) = {
        let apply = fixture.apply_with_timeouts(apply_timeouts);
        tokio::pin!(apply);
        let pid = tokio::select! {
            result = &mut apply => panic!("apply exited before the descriptor write: {result:?}"),
            pid = wait_for_blocked_apply_backend(
                &fixture.database.admin,
                fixture.database.migration_role.as_str(),
                blocker_pid,
            ) => pid,
        };
        let (pinned, pending_activation_id) = fixture
            .assert_unactivated_successor_status("applying", "metadata-only")
            .await;
        assert!(
            retained_history_descriptor(&fixture.database, &pending_activation_id)
                .await
                .is_none(),
            "activation must pause before committing the target history descriptor"
        );
        fixture
            .assert_target_catalog_and_privileges(
                "committed target catalog and hook privileges must be visible outside the apply transaction",
            )
            .await;
        assert!(fixture
            .database
            .admin
            .query_one("SELECT pg_terminate_backend($1)", &[&pid])
            .await
            .expect("test interrupts its own blocked apply backend")
            .get::<_, bool>(0));
        assert_eq!(apply.await.err(), Some(MigrationError::ApplyFailed));
        (pinned, pending_activation_id)
    };
    held.rollback()
        .await
        .expect("test releases descriptor write lock");
    drop(blocker);
    blocker_task.abort();

    assert_eq!(fixture.status().await, pinned);
    assert!(
        retained_history_descriptor(&fixture.database, &pending_activation_id)
            .await
            .is_none()
    );
    fixture
        .assert_target_catalog_and_privileges(
            "interrupted S2 must retain revoked runtime DELETE and granted EXECUTE on the hook function",
        )
        .await;

    let audit_before_assess = fixture.database.activation_audit_entries();
    let assessed = fixture
        .reconcile_assess("v059-interrupted-s2-assess")
        .await
        .unwrap();
    fixture.assert_completable_s2_report(&assessed, &pinned, false);
    assert_eq!(fixture.status().await, pinned);
    assert_eq!(
        fixture.database.activation_audit_entries(),
        audit_before_assess
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v059_predecessor_metadata_apply_rolls_back_hook_privileges_and_function() {
    let fixture = V059PredecessorFixture::install().await;
    let before = fixture.assert_s0_ready().await;

    // After live metadata-only apply revokes runtime DELETE and creates the
    // hook retention function inside reconcile_exact_target_catalog, inject an
    // isolated catalog constraint so verify_managed_catalog fails before commit.
    // The sequence advance survives transaction rollback and proves live apply
    // reached function creation after revoking DELETE.
    fixture.install_hook_retention_rollback_fault(None).await;

    fixture
        .assert_clean_s0_plan(
            &before,
            "planning S0 must succeed without tripping the live-apply fault",
        )
        .await;
    assert!(
        !fixture.hook_retention_fault_triggered().await,
        "rehearsal during plan must not reach hook retention function creation"
    );

    fixture
        .assert_apply_fails_catalog_mismatch(
            "live metadata-only apply must fail catalog verification before commit",
        )
        .await;

    fixture
        .assert_rolled_back_apply_state(
            "metadata-only",
            "v059-rolled-back-metadata-apply",
            "reconcile_exact_target_catalog",
        )
        .await;
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v059_predecessor_compiled_ddl_apply_rolls_back_hook_privileges_and_function() {
    let fixture = V059PredecessorFixture::install_compiled_additive().await;
    let second_table = format!(
        "registry_data.{}",
        quote_identifier(&fixture.target.registry().entities()["second-record"].physical_table),
    );
    assert!(
        !fixture
            .target
            .manifest()
            .migration_plan
            .statements
            .is_empty(),
        "compiled additive successor must carry package DDL statements"
    );
    assert_eq!(
        regclass_name(&fixture.database, &second_table).await,
        None,
        "S0 must omit the compiled additive target table before apply"
    );
    let before = fixture.assert_s0_ready().await;

    // Live compiled-DDL apply first probes reconcile_exact_target_catalog
    // before the additive table exists, rolls that probe back, and then runs
    // execute_successor_package_ddl to execute the compiled DDL, revoke runtime
    // DELETE, create the hook retention function, and verify the target catalog
    // in one transaction. Requiring the new table to exist gates the fault to
    // execute_successor_package_ddl after both compiled DDL and privilege
    // narrowing ran, never during planning or the earlier catalog probe.
    fixture
        .install_hook_retention_rollback_fault(Some(&second_table))
        .await;

    fixture
        .assert_clean_s0_plan(
            &before,
            "planning S0 compiled additive successor must succeed without tripping the live-apply fault",
        )
        .await;
    assert!(
        !fixture.hook_retention_fault_triggered().await,
        "rehearsal during plan must not reach hook retention function creation"
    );
    assert_eq!(
        regclass_name(&fixture.database, &second_table).await,
        None,
        "planning S0 must not create the compiled additive target table"
    );

    fixture
        .assert_apply_fails_catalog_mismatch(
            "live compiled-DDL apply must fail catalog verification before commit",
        )
        .await;

    fixture
        .assert_rolled_back_apply_state(
            "compiled-additive",
            "v059-rolled-back-compiled-ddl-apply",
            "execute_successor_package_ddl",
        )
        .await;
    assert_eq!(
        regclass_name(&fixture.database, &second_table).await,
        None,
        "independent admin connection must observe the compiled additive table rolled back"
    );
    let ledger = migration_ledger_snapshot(&fixture.database.admin).await;
    let [_, (_, package_digest, _, statement_checksums, outcome, _, _)] = ledger.as_slice() else {
        panic!("migration ledger must hold the active predecessor and failed successor");
    };
    assert_eq!(package_digest.as_str(), fixture.target.package_digest());
    assert_eq!(
        statement_checksums.len(),
        fixture.target.manifest().migration_plan.statements.len(),
        "failed compiled-additive ledger entry must record the package DDL statement checksums"
    );
    assert!(!statement_checksums.is_empty());
    assert_eq!(outcome.as_str(), "failed");
    fixture.finish().await;
}

/// A reviewed plan without steps closes and commits nothing of the target, so
/// a failure of the transaction that installs the target catalog leaves the
/// active package's catalog and the way back to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v059_predecessor_reviewed_plan_without_steps_fails_and_goes_back() {
    let fixture = V059PredecessorFixture::install_reviewed(PlanChoice::Schema).await;
    assert!(fixture
        .target
        .manifest()
        .migration_plan
        .statements
        .is_empty());
    let before = fixture.assert_s0_ready().await;
    fixture.install_hook_retention_rollback_fault(None).await;
    fixture
        .assert_clean_s0_plan(
            &before,
            "planning S0 must succeed without tripping the fault",
        )
        .await;

    fixture
        .assert_apply_fails_catalog_mismatch(
            "the closed plan must fail in the transaction that installs the target catalog",
        )
        .await;
    fixture
        .assert_rolled_back_apply_state(
            "reviewed",
            "v059-reviewed-without-steps-assess",
            "reconcile_exact_target_catalog",
        )
        .await;
    assert_eq!(
        delivery_table_changes(&fixture.database).await,
        (0, false),
        "a closed plan without a committed step leaves the delivery tables alone"
    );

    let reverted = fixture
        .reconcile_execute("v059-reviewed-without-steps-revert")
        .await
        .expect("a reviewed plan without a committed step can go back");
    let ready = fixture.status().await;
    fixture.assert_revertible_s0_report(&reverted, &ready, true);
    assert_eq!(reverted.plan_kind, "reviewed");
    assert_eq!(reverted.reviewed_plan_closed, Some(true));
    assert_eq!(reverted.durable_step_progress, Some(false));
    assert_eq!(ready.identity, fixture.current);
    assert_eq!(ready.maintenance_status, "ready");
    assert!(ready.maintenance_target_package_digest.is_none());
    assert_eq!(ready.ledger.len(), 2);
    let abandoned = ready
        .ledger
        .iter()
        .find(|entry| entry.package_digest == fixture.target.package_digest())
        .expect("the abandoned activation stays in the ledger");
    assert_eq!(abandoned.outcome, "reverted");
    let replanned = fixture
        .plan()
        .await
        .expect("the active package plans the successor again");
    assert!(replanned.resumes_activation_id.is_none());
    fixture.finish().await;
}

/// A committed compiler statement leaves no way back, and reconciliation never
/// installs engine tables. A closed plan whose last transaction failed on the
/// engine tables of an earlier release therefore ends only through the same
/// apply.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v059_predecessor_closed_reviewed_plan_finishes_through_the_same_apply() {
    let fixture = V059PredecessorFixture::install_reviewed(PlanChoice::SecondTable).await;
    assert!(!fixture
        .target
        .manifest()
        .migration_plan
        .statements
        .is_empty());
    let second_table = format!(
        "registry_data.{}",
        quote_identifier(&fixture.target.registry().entities()["second-record"].physical_table),
    );
    fixture.assert_s0_ready().await;
    fixture
        .install_hook_retention_rollback_fault(Some(&second_table))
        .await;
    fixture
        .assert_apply_fails_catalog_mismatch(
            "the closed plan must fail in the transaction that installs the target catalog",
        )
        .await;
    assert!(fixture.hook_retention_fault_triggered().await);
    let (failed, activation_id) = fixture
        .assert_unactivated_successor_status("failed", "reviewed")
        .await;

    // The committed steps and the delivery tables closed with them stay. The
    // other engine tables of this release are still missing.
    assert!(regclass_name(&fixture.database, &second_table)
        .await
        .is_some());
    assert_eq!(delivery_table_changes(&fixture.database).await, (2, true));
    assert_eq!(
        regclass_name(&fixture.database, PREPARED_INDEXES_TABLE).await,
        None
    );
    assert_eq!(
        hook_retention_privileges(&fixture.database).await,
        HookRetentionPrivileges::S0,
    );

    let ownership = Some("managed object ownership differs from the closed catalog");
    let assessed = fixture
        .reconcile_assess("v059-closed-plan-assess")
        .await
        .unwrap();
    assert_reconcile_report_identity(&assessed, &failed, fixture.target.package_digest());
    assert_eq!(assessed.outcome, ReconcileOutcome::Unresolvable);
    assert_eq!(
        assessed.unresolvable_reason,
        Some(UNRESOLVABLE_CATALOG_UNMATCHED)
    );
    assert_eq!(assessed.target_catalog_finding, ownership);
    assert_eq!(assessed.active_catalog_finding, ownership);
    assert_eq!(assessed.reviewed_plan_closed, Some(true));
    assert_eq!(assessed.durable_step_progress, Some(true));
    assert_eq!(
        fixture.reconcile_execute("v059-closed-plan-execute").await,
        Err(ReconcileError::Unresolvable {
            reason: UNRESOLVABLE_CATALOG_UNMATCHED,
            target_catalog_finding: ownership,
            active_catalog_finding: ownership,
        }),
    );
    assert_eq!(fixture.status().await, failed);

    fixture.remove_hook_retention_rollback_fault().await;
    let activated = fixture
        .apply()
        .await
        .expect("the same apply finishes the closed plan");
    assert_eq!(activated.activation_id, activation_id);
    fixture
        .assert_s3_runtime_ready(&activated, "reviewed")
        .await;
    assert_eq!(delivery_table_changes(&fixture.database).await, (2, true));
    fixture.finish().await;
}

/// A database without the ledger of prepared indexes cannot rebuild an index
/// before the activation, so an unusable index under the name of the queue
/// index is refused by name before maintenance begins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v059_predecessor_refuses_an_invalid_queue_index_before_maintenance() {
    let fixture = V059PredecessorFixture::install().await;
    let before = fixture.assert_s0_ready().await;
    fixture
        .migration
        .batch_execute(&delivery_schema::queue_index_spec("registry_internal").statement)
        .await
        .expect("an index takes the name of the queue index");
    fixture
        .database
        .admin
        .batch_execute(&format!(
            "SET allow_system_table_mods = on;
             UPDATE pg_catalog.pg_index SET indisvalid = false
             WHERE indexrelid = '{QUEUE_INDEX}'::regclass;"
        ))
        .await
        .expect("the index becomes invalid, as a cancelled build leaves it");

    for refusal in [fixture.plan().await.err(), fixture.apply().await.err()] {
        assert!(
            matches!(
                &refusal,
                Some(MigrationError::IndexInvalid { index, .. }) if index == QUEUE_INDEX
            ),
            "{refusal:?}"
        );
    }
    assert_eq!(fixture.status().await, before);
    assert_eq!(
        hook_retention_privileges(&fixture.database).await,
        HookRetentionPrivileges::S0,
    );

    fixture
        .migration
        .batch_execute(&format!("DROP INDEX {QUEUE_INDEX}"))
        .await
        .expect("the migration role removes the unusable index");
    let activated = fixture
        .apply()
        .await
        .expect("the activation builds the queue index itself");
    fixture
        .assert_s3_runtime_ready(&activated, "metadata-only")
        .await;
    assert_eq!(delivery_table_changes(&fixture.database).await, (2, true));
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reproduced_seal_plans_and_applies_a_distinct_successor() {
    let fixture = V059PredecessorFixture::install_reproduced().await;
    let before = fixture.status().await;
    let audit = fixture.database.activation_audit_entries();
    let plan = fixture
        .plan()
        .await
        .expect("the installed catalog matches the active seal");
    assert_eq!(plan.activation, PlannedActivation::Successor);
    assert!(plan.resumes_activation_id.is_none());
    assert!(plan.active_catalog_finding.is_none());
    let reasons = registry_breg::unattended::unattended_reasons(
        &plan,
        &fixture.target,
        Some(&fixture.predecessor),
    );
    assert!(reasons
        .iter()
        .any(|reason| reason.code == "breg.unattended.engine-schema-change"));
    fixture
        .assert_before_target_ddl(&before, HookRetentionPrivileges::S3)
        .await;
    assert_eq!(fixture.database.activation_audit_entries(), audit);

    let activated = fixture
        .apply()
        .await
        .expect("the additive successor applies");
    assert_eq!(activated.package_digest, fixture.target.package_digest());
    assert_eq!(activated.schema_fingerprint, fixture.target_fingerprint);
    let ready = fixture.status().await;
    assert_eq!(ready.identity, activated);
    assert_eq!(ready.maintenance_status, "ready");
    assert!(ready.maintenance_target_package_digest.is_none());
    let applied = ready.active_entry().unwrap();
    assert_eq!(applied.migration_kind, "compiled-additive");
    assert_eq!(applied.outcome, "applied");
    assert_eq!(
        applied.predecessor_package_digest.as_deref(),
        Some(fixture.predecessor.package_digest())
    );
    fixture
        .assert_target_catalog_and_privileges("runtime retains only function access for pruning")
        .await;
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reproduced_seal_reverts_an_interruption_before_target_ddl() {
    let fixture = V059PredecessorFixture::install_reproduced().await;
    let (activation_id, pinned) = fixture.pin_applying_with_kind("compiled-additive").await;
    let audit = fixture.database.activation_audit_entries();
    let reference = "reproduced-seal-revert";
    let assessed = fixture.reconcile_assess(reference).await.unwrap();
    fixture.assert_revertible_s0_report(&assessed, &pinned, false);
    assert_eq!(assessed.plan_kind, "compiled-additive");
    fixture
        .assert_before_target_ddl(&pinned, HookRetentionPrivileges::S3)
        .await;
    assert_eq!(fixture.database.activation_audit_entries(), audit);

    let reverted = fixture.reconcile_execute(reference).await.unwrap();
    let ready = fixture.status().await;
    fixture.assert_revertible_s0_report(&reverted, &ready, true);
    assert_eq!(ready.identity, fixture.current);
    assert_eq!(ready.maintenance_status, "ready");
    assert!(ready.maintenance_target_package_digest.is_none());
    assert_eq!(ready.ledger.len(), 2);
    assert_eq!(ready.ledger[0], pinned.ledger[0]);
    let abandoned = &ready.ledger[1];
    assert_eq!(abandoned.activation_id, activation_id.to_string());
    assert_eq!(abandoned.outcome, "reverted");
    assert!(abandoned.completed_at.is_some());
    assert!(abandoned.applied_at.is_none());
    fixture
        .assert_before_target_ddl(&ready, HookRetentionPrivileges::S3)
        .await;
    assert_eq!(
        fixture.policy_layout().await.0,
        "role-scoped",
        "a way back never removes the layout a registry already uses"
    );
    let entries = fixture.database.activation_audit_entries();
    let [request, response] = &entries[audit.len()..] else {
        panic!("one reconciliation request and response must follow initial activation");
    };
    assert_eq!(request["correlation"], abandoned.activation_id);
    assert_eq!(response["correlation"], abandoned.activation_id);
    assert_eq!(response["record"]["action"], "reverted");
    assert_eq!(response["record"]["activeCatalogVerified"], true);
    assert_eq!(response["record"]["targetCatalogVerified"], false);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reproduced_seal_refuses_runtime_delete_alongside_the_retention_function() {
    let fixture = V059PredecessorFixture::install_reproduced().await;
    let before = fixture.status().await;
    let initial_audit = fixture.database.activation_audit_entries();
    grant_runtime_hook_delete(&fixture.migration, fixture.database.runtime_role.as_str()).await;
    // Neither inventory matches. Keep the historical ownership finding for
    // the extra function. The target also lacks its second table here.
    let finding = "managed object ownership differs from the closed catalog";
    assert_eq!(
        fixture.plan().await.err(),
        Some(MigrationError::CatalogRefused(finding))
    );
    fixture
        .assert_before_target_ddl(&before, HookRetentionPrivileges::MIXED)
        .await;
    assert_eq!(fixture.database.activation_audit_entries(), initial_audit);
    assert_eq!(
        fixture.apply().await.err(),
        Some(MigrationError::CatalogRefused(finding))
    );
    fixture
        .assert_before_target_ddl(&before, HookRetentionPrivileges::MIXED)
        .await;
    let audit = fixture.database.activation_audit_entries();
    let [request, response] = &audit[initial_audit.len()..] else {
        panic!("the refused apply must answer its audit request");
    };
    assert_eq!(request["record"]["outcome"], "started");
    assert_eq!(request["correlation"], response["correlation"]);
    assert_eq!(
        response["record"]["packageDigest"],
        fixture.target.package_digest()
    );
    assert_eq!(response["record"]["outcome"], "failed");

    let (_, pinned) = fixture.pin_applying_with_kind("compiled-additive").await;
    let reference = "reproduced-seal-mixed";
    let assessed = fixture.reconcile_assess(reference).await.unwrap();
    assert_reconcile_report_identity(&assessed, &pinned, fixture.target.package_digest());
    assert_eq!(assessed.outcome, ReconcileOutcome::Unresolvable);
    assert_eq!(
        assessed.unresolvable_reason,
        Some(UNRESOLVABLE_CATALOG_UNMATCHED)
    );
    assert_eq!(assessed.active_catalog_finding, Some(finding));
    assert_eq!(assessed.target_catalog_finding, Some(finding));
    assert!(!assessed.executed);
    assert_eq!(
        fixture.reconcile_execute(reference).await,
        Err(ReconcileError::Unresolvable {
            reason: UNRESOLVABLE_CATALOG_UNMATCHED,
            target_catalog_finding: Some(finding),
            active_catalog_finding: Some(finding),
        }),
    );
    fixture
        .assert_before_target_ddl(&pinned, HookRetentionPrivileges::MIXED)
        .await;
    assert_eq!(fixture.database.activation_audit_entries(), audit);
    fixture.finish().await;
}

struct V059PredecessorFixture {
    database: TestDatabase,
    migration: Client,
    migration_task: tokio::task::JoinHandle<()>,
    registry: registry_breg::CompiledRegistry,
    target_fingerprint: String,
    _predecessor_archive: PackageFixture,
    predecessor: VerifiedPredecessorPackage,
    current: ExpectedRegistryIdentity,
    target_archive: PackageFixture,
    target: VerifiedPackage,
}

impl V059PredecessorFixture {
    async fn install_reproduced() -> Self {
        let database = TestDatabase::create(1).await;
        let initial = prepare_proposal_store_package(fingerprint(1), None, |_| {});
        let active_fingerprint = measure_fresh_compiled_schema(&database, initial.registry()).await;
        let registry = prepare_proposal_store_package_for_plan(
            PlanChoice::SecondTable,
            fingerprint(1),
            None,
            |_| {},
        )
        .registry()
        .clone();
        let target_fingerprint = measure_fresh_compiled_schema(&database, &registry).await;
        assert_ne!(active_fingerprint, target_fingerprint);

        // Only the seal predates hook retention. Install the reproduced package
        // through initial apply so the current engine owns the actual catalog.
        let predecessor_archive = sealed_proposal_package(active_fingerprint, "0.58.0");
        let root = predecessor_archive.root.path();
        let context = predecessor_archive.context();
        let initial = load_package(root, &context).unwrap();
        let predecessor = load_predecessor_package(root, &context).unwrap();
        assert_eq!(predecessor.compiler_release(), Some("0.58.0"));
        let current = apply_package(
            &database,
            &initial,
            ApplyPrecondition::InitialActivation,
            Duration::from_secs(1),
            Duration::from_secs(5),
        )
        .await
        .expect("this release installs the reproduced package");
        assert_eq!(current.package_digest, predecessor.package_digest());
        assert_eq!(current.schema_fingerprint, predecessor.schema_fingerprint());
        assert_eq!(
            hook_retention_privileges(&database).await,
            HookRetentionPrivileges::S3
        );
        let (target_archive, target) = compiled_additive_successor(
            &predecessor,
            PlanChoice::SecondTable,
            target_fingerprint.clone(),
        );
        let (migration, migration_task) = database.connect_migration().await;
        Self {
            database,
            migration,
            migration_task,
            registry,
            target_fingerprint,
            _predecessor_archive: predecessor_archive,
            predecessor,
            current,
            target_archive,
            target,
        }
    }

    async fn assert_before_target_ddl(
        &self,
        expected: &ActivationStatus,
        privileges: HookRetentionPrivileges,
    ) {
        assert_eq!(&self.status().await, expected);
        assert_eq!(hook_retention_privileges(&self.database).await, privileges);
        let table = format!(
            "registry_data.{}",
            quote_identifier(&self.target.registry().entities()["second-record"].physical_table),
        );
        assert_eq!(regclass_name(&self.database, &table).await, None);
    }

    async fn install() -> Self {
        Self::install_sealed_by("0.59.0", PlanChoice::Schema).await
    }

    async fn install_compiled_additive() -> Self {
        Self::install_sealed_by("0.59.0", PlanChoice::SecondTable).await
    }

    /// The same predecessor under a target that also changes what a profile
    /// may filter by, so its plan is a reviewed one.
    async fn install_reviewed(target_plan: PlanChoice) -> Self {
        let mut fixture = Self::install_sealed_by("0.59.0", target_plan).await;
        (fixture.target_archive, fixture.target) =
            reviewed_access_successor(&fixture.predecessor, target_plan).await;
        fixture.registry = fixture.target.registry().clone();
        fixture
            .target_fingerprint
            .clone_from(&fixture.target.manifest().schema_fingerprint);
        fixture
    }

    /// `release` is 0.59.0 or 0.60.0, the last two whose row policies name one
    /// runtime role.
    async fn install_sealed_by(release: &str, target_plan: PlanChoice) -> Self {
        let database = TestDatabase::create(1).await;
        let target_prepared =
            prepare_proposal_store_package_for_plan(target_plan, fingerprint(1), None, |_| {});
        let target_registry = target_prepared.registry().clone();
        let target_fingerprint = measure_fresh_compiled_schema(&database, &target_registry).await;

        let (migration, migration_task) = database.connect_migration().await;
        let predecessor_prepared = prepare_proposal_store_package(fingerprint(1), None, |_| {});
        let predecessor_registry = predecessor_prepared.registry().clone();
        database.provision_policy_roles(&predecessor_registry).await;
        install_compiled_schema(&migration, &predecessor_registry, &database.runtime_role)
            .await
            .unwrap();
        let predecessor_target_catalog = ExpectedManagedCatalog::compiled(&predecessor_registry);

        let provisional_fingerprint = fingerprint(9);
        let predecessor_archive = sealed_proposal_package(provisional_fingerprint.clone(), release);
        let provisional_predecessor = load_predecessor_package(
            predecessor_archive.root.path(),
            &predecessor_archive.context(),
        )
        .unwrap();
        assert_eq!(provisional_predecessor.compiler_release(), Some(release));

        let mut current = initialize_compiled_registry_state_for_test(
            &migration,
            &database.runtime_role,
            &predecessor_registry,
            RegistryStateTestIdentity {
                package_id: provisional_predecessor.package_id(),
                database_id: DATABASE,
                label: provisional_predecessor.package_digest(),
            },
        )
        .await
        .unwrap();

        migration
            .batch_execute(
                "DROP TABLE registry_internal.registry_prepared_indexes;
                 DROP TABLE registry_internal.registry_action_continuations;",
            )
            .await
            .unwrap();
        if release == "0.59.0" {
            restore_v059_hook_privileges(&migration, database.runtime_role.as_str()).await;
        }
        downgrade_to_legacy_policy_layout(
            &migration,
            &predecessor_registry,
            &database.runtime_role,
        )
        .await;
        database.reinstall_earlier_delivery_tables().await;
        assert!(matches!(
            managed_schema_fingerprint(
                &migration,
                &database.runtime_role,
                &predecessor_target_catalog
            )
            .await,
            Err(registry_breg::postgres::PostgresKernelError::CatalogInvariant(_)),
        ));

        // Measure S0's exact fingerprint through the real predecessor-catalog
        // rehearsal path without introducing a test-only catalog seam.
        set_recorded_fingerprint(&migration, &provisional_fingerprint).await;
        current
            .schema_fingerprint
            .clone_from(&provisional_fingerprint);
        let (_provisional_target_archive, provisional_target) =
            proposal_store_only_successor(&provisional_predecessor, target_fingerprint.clone());
        let provisional_history = provisional_predecessor.history_schema_descriptor();
        database
            .provision_policy_roles(provisional_target.registry())
            .await;
        let s0_fingerprint = match plan_verified_package(
            ApplyVerifiedPackageRequest::plan(
                &database.migration_config,
                &provisional_target,
                ActivationDeployment::new("local", INSTANCE, DATABASE),
                ApplyPrecondition::Successor { current: &current },
                ApplyRoles::new(&database.migration_role, &database.runtime_role),
                ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(5)).unwrap(),
            )
            .with_verified_predecessor(&provisional_predecessor)
            .with_predecessor_history_descriptor(&provisional_history),
        )
        .await
        {
            Err(MigrationError::SchemaFingerprintMismatch { declared, measured }) => {
                assert_eq!(declared, provisional_fingerprint);
                measured
            }
            other => panic!(
                "{release} predecessor catalog must verify S0 and report its measured fingerprint, got {other:?}"
            ),
        };
        assert_ne!(s0_fingerprint, target_fingerprint);

        rewrite_unsigned(predecessor_archive.root.path(), |manifest| {
            manifest.compiler.release = Some(release.to_owned());
            manifest.schema_fingerprint.clone_from(&s0_fingerprint);
        });
        let predecessor = load_predecessor_package(
            predecessor_archive.root.path(),
            &predecessor_archive.context(),
        )
        .unwrap();
        assert_eq!(predecessor.compiler_release(), Some(release));
        assert_eq!(predecessor.schema_fingerprint(), s0_fingerprint.as_str());

        current.package_digest = predecessor.package_digest().to_owned();
        current.schema_fingerprint = s0_fingerprint;
        assert_eq!(
            migration
                .execute(
                    "UPDATE registry_internal.registry_state
                        SET active_package_digest = $1, schema_fingerprint = $2
                      WHERE singleton",
                    &[&current.package_digest, &current.schema_fingerprint],
                )
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            migration
                .execute(
                    "UPDATE registry_internal.registry_migrations
                        SET package_digest = $1
                      WHERE activation_id = $2::text::uuid",
                    &[&current.package_digest, &current.activation_id],
                )
                .await
                .unwrap(),
            1
        );

        let (target_archive, target) = if matches!(target_plan, PlanChoice::Schema) {
            proposal_store_only_successor(&predecessor, target_fingerprint.clone())
        } else {
            compiled_additive_successor(&predecessor, target_plan, target_fingerprint.clone())
        };
        assert!(!successor_plan_is_empty_with_predecessor(
            &target,
            &predecessor
        ));

        Self {
            database,
            migration,
            migration_task,
            registry: target_registry,
            target_fingerprint,
            _predecessor_archive: predecessor_archive,
            predecessor,
            current,
            target_archive,
            target,
        }
    }

    async fn install_hook_retention_rollback_fault(&self, required_table: Option<&str>) {
        let migration_role = quote_identifier(self.database.migration_role.as_str());
        let runtime_role_literal = self.database.runtime_role.as_str().replace('\'', "''");
        let target_digest_literal = self.target.package_digest().replace('\'', "''");
        let required_table_guard = required_table.map_or_else(String::new, |table| {
            let table_literal = table.replace('\'', "''");
            format!("\n                 AND pg_catalog.to_regclass('{table_literal}') IS NOT NULL")
        });
        self.database
            .admin
            .batch_execute(&format!(
                "CREATE SEQUENCE public.fixture_hook_function_creations;
                 GRANT USAGE ON SEQUENCE public.fixture_hook_function_creations TO {migration_role};
                 CREATE FUNCTION public.fixture_fault_after_hook_retention_function() RETURNS event_trigger
                     LANGUAGE plpgsql SET search_path = pg_catalog AS $$
                 BEGIN
                     IF EXISTS (
                         SELECT 1
                         FROM pg_catalog.pg_event_trigger_ddl_commands()
                         WHERE command_tag = 'CREATE FUNCTION'
                           AND objid = pg_catalog.to_regprocedure(
                               '{HOOK_RETENTION_FUNCTION}'
                           )::oid
                     ) AND EXISTS (
                         SELECT 1
                         FROM registry_internal.registry_state
                         WHERE singleton
                           AND maintenance_status = 'applying'
                           AND maintenance_target_package_digest = '{target_digest_literal}'
                     ) AND NOT pg_catalog.has_table_privilege(
                         '{runtime_role_literal}'::name,
                         'registry_internal.registry_outbox'::text,
                         'DELETE'::text
                     ) AND NOT pg_catalog.has_table_privilege(
                         '{runtime_role_literal}'::name,
                         'registry_internal.registry_webhook_deliveries'::text,
                         'DELETE'::text
                     ) AND NOT pg_catalog.has_table_privilege(
                         '{runtime_role_literal}'::name,
                         'registry_internal.registry_webhook_delivery_state'::text,
                         'DELETE'::text
                     ){required_table_guard} THEN
                         ALTER TABLE registry_internal.registry_state
                             ADD CONSTRAINT fixture_epoch_check CHECK (epoch >= 0);
                         PERFORM pg_catalog.nextval('public.fixture_hook_function_creations');
                     END IF;
                 END
                 $$;
                 CREATE EVENT TRIGGER fixture_fault_after_hook_retention_function ON ddl_command_end
                     WHEN TAG IN ('CREATE FUNCTION')
                     EXECUTE FUNCTION public.fixture_fault_after_hook_retention_function();",
            ))
            .await
            .expect("administrator installs the live-apply hook-retention fault trigger");
    }

    async fn remove_hook_retention_rollback_fault(&self) {
        self.database
            .admin
            .batch_execute(
                "DROP EVENT TRIGGER fixture_fault_after_hook_retention_function;
                 DROP FUNCTION public.fixture_fault_after_hook_retention_function();
                 DROP SEQUENCE public.fixture_hook_function_creations;",
            )
            .await
            .expect("administrator removes the live-apply fault trigger");
    }

    async fn hook_retention_fault_triggered(&self) -> bool {
        self.database
            .admin
            .query_one(
                "SELECT is_called FROM public.fixture_hook_function_creations",
                &[],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn assert_rolled_back_apply_state(
        &self,
        expected_migration_kind: &str,
        operator_reference: &str,
        path_label: &str,
    ) {
        let fault_state = self
            .database
            .admin
            .query_one(
                "SELECT seq.is_called,
                        seq.last_value,
                        EXISTS (
                            SELECT 1
                            FROM pg_catalog.pg_constraint
                            WHERE conrelid = pg_catalog.to_regclass('registry_internal.registry_state')
                              AND conname = 'fixture_epoch_check'
                        )
                 FROM public.fixture_hook_function_creations AS seq",
                &[],
            )
            .await
            .unwrap();
        assert!(
            fault_state.get::<_, bool>(0),
            "live apply must reach hook retention function creation inside {path_label}"
        );
        assert_eq!(
            fault_state.get::<_, i64>(1),
            1,
            "live apply must create the hook retention function once before catalog rollback"
        );
        assert!(
            !fault_state.get::<_, bool>(2),
            "the catalog constraint injected inside {path_label} must roll back"
        );

        assert_eq!(
            hook_retention_privileges(&self.database).await,
            HookRetentionPrivileges::S0,
            "independent admin connection must observe S0 runtime DELETE and no retention function after rollback"
        );
        let pool = self.database.runtime_config.build_pool().unwrap();
        let runtime = pool.get_for_test().await.unwrap();
        for table in HOOK_DELIVERY_TABLES {
            assert_eq!(
                runtime
                    .execute(&format!("DELETE FROM {table} WHERE false"), &[])
                    .await
                    .expect(
                        "independent runtime connection must keep direct DELETE on hook tables in S0",
                    ),
                0,
            );
        }
        let missing_function = runtime
            .query_one(
                "SELECT registry_internal.prune_terminal_hook_deliveries($1, $2)",
                &[&7_i32, &7_i32],
            )
            .await
            .expect_err(
                "independent runtime connection must not see the rolled-back retention function",
            );
        assert_eq!(
            missing_function.code().map(SqlState::code),
            Some("42883"),
            "calling the rolled-back hook retention function must fail with SQLSTATE 42883"
        );
        drop(runtime);
        drop(pool);

        let (after, failed_activation_id) = self
            .assert_unactivated_successor_status("failed", expected_migration_kind)
            .await;
        // A reviewed plan retains the target descriptor together with its
        // preconditions. Every other plan retains it with the activation.
        assert_eq!(
            retained_history_descriptor(&self.database, &failed_activation_id)
                .await
                .is_some(),
            expected_migration_kind == "reviewed",
            "failed catalog reconciliation must not itself commit a target history descriptor"
        );

        let audit_before_assess = self.database.activation_audit_entries();
        let [request, response] = audit_before_assess.as_slice() else {
            panic!("failed apply must record one activation request and one failed response");
        };
        assert_eq!(request["correlation"], failed_activation_id);
        assert_eq!(request["phase"], "request");
        assert_eq!(request["record"]["outcome"], "started");
        assert_eq!(response["correlation"], failed_activation_id);
        assert_eq!(response["phase"], "response");
        assert_eq!(response["record"]["outcome"], "failed");

        let assessed = self.reconcile_assess(operator_reference).await.unwrap();
        self.assert_revertible_s0_report(&assessed, &after, false);
        assert_eq!(assessed.plan_kind, expected_migration_kind);
        assert_eq!(self.status().await, after);
        assert_eq!(
            self.database.activation_audit_entries(),
            audit_before_assess
        );
    }

    async fn assert_s0_ready(&self) -> ActivationStatus {
        assert_eq!(
            hook_retention_privileges(&self.database).await,
            HookRetentionPrivileges::S0,
            "S0 must hold runtime DELETE on the three hook tables and omit the retention function"
        );
        let status = self.status().await;
        assert_eq!(status.identity, self.current);
        assert_eq!(status.maintenance_status, "ready");
        assert_eq!(status.ledger.len(), 1);
        assert!(self.database.activation_audit_entries().is_empty());
        status
    }

    async fn assert_clean_s0_plan(&self, before: &ActivationStatus, message: &str) {
        let planned = self.plan().await.expect(message);
        assert_eq!(planned.activation, PlannedActivation::Successor);
        assert_eq!(planned.role_mode, "split");
        assert!(planned.resumes_activation_id.is_none());
        assert!(planned.active_catalog_finding.is_none());
        assert_eq!(&self.status().await, before);
        assert!(self.database.activation_audit_entries().is_empty());
        assert_eq!(
            hook_retention_privileges(&self.database).await,
            HookRetentionPrivileges::S0,
            "planning S0 must leave privileges and function presence unchanged"
        );
    }

    async fn assert_apply_fails_catalog_mismatch(&self, message: &str) {
        let refusal = self.apply().await.expect_err(message);
        let MigrationError::SchemaFingerprintMismatchAfterMaintenance { declared, measured } =
            refusal
        else {
            panic!("expected catalog mismatch after maintenance, got {refusal:?}");
        };
        assert_eq!(declared, self.target_fingerprint);
        assert_ne!(measured, declared);
    }

    async fn assert_unactivated_successor_status(
        &self,
        expected_status: &str,
        expected_migration_kind: &str,
    ) -> (ActivationStatus, String) {
        let status = self.status().await;
        assert_eq!(status.identity, self.current);
        assert_ne!(status.identity.package_digest, self.target.package_digest());
        assert_eq!(status.maintenance_status, expected_status);
        assert_eq!(
            status.maintenance_target_package_digest.as_deref(),
            Some(self.target.package_digest()),
        );
        let [active, pending] = status.ledger.as_slice() else {
            panic!(
                "ledger must record the active predecessor and one {expected_status} {expected_migration_kind} successor"
            );
        };
        assert_eq!(active.activation_id, self.current.activation_id);
        assert_eq!(active.package_digest, self.predecessor.package_digest());
        assert_eq!(active.outcome, "applied");
        assert_eq!(
            status
                .active_entry()
                .map(|entry| entry.activation_id.as_str()),
            Some(self.current.activation_id.as_str()),
        );
        assert_eq!(pending.package_digest, self.target.package_digest());
        assert_eq!(
            pending.predecessor_package_digest.as_deref(),
            Some(self.predecessor.package_digest()),
        );
        assert_eq!(pending.migration_kind, expected_migration_kind);
        assert_eq!(pending.outcome, expected_status);
        if expected_status == "failed" {
            assert!(pending.completed_at.is_some());
        } else {
            assert_eq!(expected_status, "applying");
            assert!(pending.completed_at.is_none());
        }
        assert!(pending.applied_at.is_none());
        let pending_activation_id = pending.activation_id.clone();
        (status, pending_activation_id)
    }

    fn timeouts() -> ApplyTimeouts {
        ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(5)).unwrap()
    }

    /// The recorded policy layout, and how many permissive row policies name
    /// PUBLIC or the runtime login.
    async fn policy_layout(&self) -> (String, i64) {
        let row = self
            .database
            .admin
            .query_one(
                "SELECT coalesce(to_jsonb(registry_state) ->> 'policy_layout', 'legacy'),
                        (SELECT count(*) FROM pg_catalog.pg_policies
                          WHERE schemaname = 'registry_data' AND permissive = 'PERMISSIVE'
                            AND roles && ARRAY['public', $1]::name[])
                   FROM registry_internal.registry_state WHERE singleton",
                &[&self.database.runtime_role.as_str()],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    }

    async fn status(&self) -> ActivationStatus {
        read_activation_status(
            &self.database.migration_config,
            &self.database.migration_role,
            Self::timeouts(),
        )
        .await
        .unwrap()
        .unwrap()
    }

    async fn plan(&self) -> Result<ActivationPlan, MigrationError> {
        let history = self.predecessor.history_schema_descriptor();
        self.database
            .provision_policy_roles(self.target.registry())
            .await;
        plan_verified_package(
            ApplyVerifiedPackageRequest::plan(
                &self.database.migration_config,
                &self.target,
                ActivationDeployment::new("local", INSTANCE, DATABASE),
                ApplyPrecondition::Successor {
                    current: &self.current,
                },
                ApplyRoles::new(&self.database.migration_role, &self.database.runtime_role),
                Self::timeouts(),
            )
            .with_verified_predecessor(&self.predecessor)
            .with_predecessor_history_descriptor(&history),
        )
        .await
    }

    async fn apply(&self) -> Result<ExpectedRegistryIdentity, MigrationError> {
        self.apply_with_timeouts(Self::timeouts()).await
    }

    async fn apply_with_timeouts(
        &self,
        timeouts: ApplyTimeouts,
    ) -> Result<ExpectedRegistryIdentity, MigrationError> {
        self.apply_until(timeouts, None).await
    }

    async fn apply_until(
        &self,
        timeouts: ApplyTimeouts,
        fault: Option<ReviewedMigrationFaultPoint>,
    ) -> Result<ExpectedRegistryIdentity, MigrationError> {
        let history = self.predecessor.history_schema_descriptor();
        self.database
            .provision_policy_roles(self.target.registry())
            .await;
        let mut request = ApplyVerifiedPackageRequest::new(
            &self.database.migration_config,
            &self.target,
            ActivationDeployment::new("local", INSTANCE, DATABASE),
            ApplyPrecondition::Successor {
                current: &self.current,
            },
            ApplyRoles::new(&self.database.migration_role, &self.database.runtime_role),
            timeouts,
            self.database.activation_audit(),
        )
        .with_verified_predecessor(&self.predecessor)
        .with_predecessor_history_descriptor(&history);
        if let Some(fault) = fault {
            request = request.with_fault_for_test(fault);
        }
        apply_verified_package(request).await
    }

    async fn pin_applying(&self) -> (Uuid, ActivationStatus) {
        self.pin_applying_with_kind("metadata-only").await
    }

    async fn pin_applying_with_kind(&self, expected_kind: &str) -> (Uuid, ActivationStatus) {
        let activation_id = pin_successor(
            &self.migration,
            &self.database,
            &self.predecessor,
            &self.target,
            "applying",
        )
        .await;
        let (pinned, open_activation_id) = self
            .assert_unactivated_successor_status("applying", expected_kind)
            .await;
        assert_eq!(open_activation_id, activation_id.to_string());
        (activation_id, pinned)
    }

    async fn commit_target_catalog_in_transaction(&mut self) {
        self.database.provision_policy_roles(&self.registry).await;
        let transaction = self.migration.transaction().await.unwrap();
        install_mutation_schema(&transaction, &self.database.runtime_role)
            .await
            .unwrap();
        registry_breg::postgres::reconcile_compiled_runtime_acl_for_test(
            &transaction,
            &self.registry,
            &self.database.runtime_role,
        )
        .await
        .unwrap();
        delivery_schema::widen_attempt_limits(&transaction, "registry_internal")
            .await
            .unwrap();
        transaction
            .batch_execute(&delivery_schema::queue_index_spec("registry_internal").statement)
            .await
            .unwrap();
        transaction.commit().await.unwrap();
        self.assert_target_catalog_and_privileges(
            "committed target catalog must revoke runtime DELETE and grant EXECUTE on the hook function",
        )
        .await;
    }

    async fn assert_target_catalog_and_privileges(&self, message: &str) {
        assert_eq!(
            managed_schema_fingerprint(
                &self.migration,
                &self.database.runtime_role,
                &ExpectedManagedCatalog::compiled(&self.registry),
            )
            .await
            .unwrap(),
            self.target_fingerprint,
        );
        assert_eq!(
            hook_retention_privileges(&self.database).await,
            HookRetentionPrivileges::S3,
            "{message}"
        );
    }

    async fn reconcile(
        &self,
        audit: ReconcileAudit<'_>,
        operator_reference: &str,
    ) -> Result<ReconcileReport, ReconcileError> {
        reconcile_failed_migration(ReconcileRequest {
            config: &self.database.migration_config,
            target_package: &self.target,
            current: &self.current,
            current_catalog: ReconcileActiveCatalog::VerifiedPredecessor(&self.predecessor),
            migration_role: &self.database.migration_role,
            runtime_role: &self.database.runtime_role,
            timeouts: ReconcileTimeouts::new(Duration::from_secs(1), Duration::from_secs(5))
                .unwrap(),
            audit,
            operator_reference,
            events: registry_breg::proposal_events::ActivationEventCapture::new("reconcile-test"),
        })
        .await
    }

    async fn reconcile_assess(
        &self,
        operator_reference: &str,
    ) -> Result<ReconcileReport, ReconcileError> {
        let audit = self.database.activation_audit();
        self.reconcile(ReconcileAudit::Assess(audit.profile()), operator_reference)
            .await
    }

    async fn reconcile_execute(
        &self,
        operator_reference: &str,
    ) -> Result<ReconcileReport, ReconcileError> {
        let audit = self.database.activation_audit();
        self.reconcile(ReconcileAudit::Execute(&audit), operator_reference)
            .await
    }

    async fn assert_s3_runtime_ready(
        &self,
        expected: &ExpectedRegistryIdentity,
        expected_migration_kind: &str,
    ) -> ActivationStatus {
        let ready = self.status().await;
        assert_eq!(&ready.identity, expected);
        assert_eq!(ready.maintenance_status, "ready");
        assert!(ready.maintenance_target_package_digest.is_none());
        assert_eq!(ready.ledger.len(), 2);
        let applied = ready.active_entry().unwrap();
        assert_eq!(applied.activation_id, expected.activation_id);
        assert_eq!(applied.migration_kind, expected_migration_kind);
        assert_eq!(applied.outcome, "applied");
        assert!(applied.applied_at.is_some());
        assert_eq!(
            applied.predecessor_package_digest.as_deref(),
            Some(self.predecessor.package_digest()),
        );

        self.assert_target_catalog_and_privileges(
            "S3 must revoke runtime DELETE on all three hook tables and grant EXECUTE only to runtime",
        )
        .await;

        let pool = self.database.runtime_config.build_pool().unwrap();
        let mut runtime = pool.get_for_test().await.unwrap();
        let startup = prepare_startup(
            self.target_archive.root.path(),
            &self.target_archive.context(),
            DATABASE,
            &mut runtime,
            &self.database.migration_role,
            &self.database.runtime_role,
        )
        .await
        .expect("0.60 runtime starts cleanly against S3");
        assert_eq!(startup.expected_identity(), expected);

        for table in HOOK_DELIVERY_TABLES {
            let error = runtime
                .execute(&format!("DELETE FROM {table} WHERE false"), &[])
                .await
                .expect_err("runtime must not hold direct DELETE on hook tables in S3");
            assert_eq!(
                error.code().map(SqlState::code),
                Some("42501"),
                "direct DELETE on {table} must fail with SQLSTATE 42501 in S3"
            );
        }
        let pruned: i64 = runtime
            .query_one(
                "SELECT registry_internal.prune_terminal_hook_deliveries($1, $2)",
                &[&7_i32, &7_i32],
            )
            .await
            .expect("runtime can execute the hook retention function in S3")
            .get(0);
        assert_eq!(pruned, 0);

        drop(runtime);
        drop(pool);
        ready
    }

    fn assert_revertible_s0_report(
        &self,
        report: &ReconcileReport,
        status: &ActivationStatus,
        executed: bool,
    ) {
        assert_eq!(report.outcome, ReconcileOutcome::Revertible);
        assert_reconcile_report_identity(report, status, self.target.package_digest());
        assert_eq!(
            report.target_catalog_finding,
            Some("managed object ownership differs from the closed catalog"),
        );
        assert!(report.active_catalog_finding.is_none());
        assert!(report.unresolvable_reason.is_none());
        assert_eq!(report.executed, executed);
    }

    fn assert_completable_s2_report(
        &self,
        report: &ReconcileReport,
        status: &ActivationStatus,
        executed: bool,
    ) {
        assert_eq!(report.outcome, ReconcileOutcome::Completable);
        assert_reconcile_report_identity(report, status, self.target.package_digest());
        assert!(report.target_catalog_finding.is_none());
        assert_eq!(
            report.active_catalog_finding,
            Some("managed object ownership differs from the closed catalog"),
        );
        assert!(report.unresolvable_reason.is_none());
        assert_eq!(report.executed, executed);
    }

    fn assert_reconcile_audit(
        &self,
        activation_id: &str,
        action: &str,
        operator_reference: &str,
        target_verified: bool,
        active_verified: bool,
    ) {
        let entries = self.database.activation_audit_entries();
        let [request, response] = entries.as_slice() else {
            panic!("one reconciliation request and response must be recorded");
        };
        for (entry, phase, outcome) in [
            (request, "request", "started"),
            (response, "response", "committed"),
        ] {
            assert_eq!(entry["schema"], MIGRATION_RECONCILE_AUDIT_SCHEMA);
            assert_eq!(entry["correlation"], activation_id);
            assert_eq!(entry["phase"], phase);
            let record = &entry["record"];
            assert_eq!(record["outcome"], outcome);
            assert_eq!(record["action"], action);
            assert_eq!(record["packageDigest"], self.predecessor.package_digest());
            assert_eq!(record["targetPackageDigest"], self.target.package_digest());
            assert!(!entry.to_string().contains(operator_reference));
        }
        assert_eq!(response["record"]["targetCatalogVerified"], target_verified);
        assert_eq!(response["record"]["activeCatalogVerified"], active_verified);
    }

    async fn finish(self) {
        drop(self.migration);
        self.migration_task.abort();
        self.database.cleanup().await;
    }
}

fn sealed_proposal_package(schema_fingerprint: String, release: &str) -> PackageFixture {
    let archive = PackageFixture {
        root: TempRoot::create(),
    };
    prepare_proposal_store_package(schema_fingerprint, None, |_| {})
        .publish_to_directory(archive.root.path())
        .unwrap();
    let manifest_path = archive.root.path().join("package.json");
    let mut envelope: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    record_release(archive.root.path(), &mut envelope["manifest"], release);
    write_json(&manifest_path, &envelope);
    refresh_shared_package_envelope(archive.root.path());
    archive
}

async fn restore_v059_hook_privileges(migration: &impl GenericClient, runtime_role: &str) {
    migration
        .batch_execute(&format!("DROP FUNCTION {HOOK_RETENTION_FUNCTION};"))
        .await
        .unwrap();
    grant_runtime_hook_delete(migration, runtime_role).await;
}

async fn downgrade_to_legacy_policy_layout(
    migration: &impl GenericClient,
    registry: &registry_breg::CompiledRegistry,
    runtime_role: &registry_breg::postgres::SqlIdentifier,
) {
    let runtime = quote_identifier(runtime_role.as_str());
    let bbox_tables: std::collections::BTreeSet<&str> = registry
        .ddl()
        .tables
        .iter()
        .filter(|table| !table.spatial_bbox_privileges.is_empty())
        .map(|table| table.physical_name.as_str())
        .collect();
    let policies = migration
        .query(
            "SELECT tablename, policyname
               FROM pg_catalog.pg_policies
              WHERE schemaname = 'registry_data'
              ORDER BY tablename, policyname",
            &[],
        )
        .await
        .unwrap();
    for row in policies {
        let table: String = row.get(0);
        let policy: String = row.get(1);
        if policy.starts_with("registry_proposal_") {
            migration
                .batch_execute(&format!(
                    "DROP POLICY {} ON registry_data.{};",
                    quote_identifier(&policy),
                    quote_identifier(&table),
                ))
                .await
                .unwrap();
            continue;
        }
        let target = if policy.starts_with("registry_membership_")
            || policy.starts_with("registry_consent_")
            || policy.starts_with("record_timer_")
            || bbox_tables.contains(table.as_str())
        {
            runtime.as_str()
        } else {
            "PUBLIC"
        };
        migration
            .batch_execute(&format!(
                "ALTER POLICY {} ON registry_data.{} TO {target};
                 COMMENT ON POLICY {} ON registry_data.{} IS NULL;",
                quote_identifier(&policy),
                quote_identifier(&table),
                quote_identifier(&policy),
                quote_identifier(&table),
            ))
            .await
            .unwrap();
    }
    for entity in registry.entities().values() {
        let physical = entity.physical_table.as_str();
        let target = if bbox_tables.contains(physical) {
            runtime.as_str()
        } else {
            "PUBLIC"
        };
        for policy in
            registry_breg::generated_ddl::legacy_proposal_policies(entity, registry.actions())
        {
            let using_clause = if policy.using_expression.is_some() {
                " USING (false)"
            } else {
                ""
            };
            let check_clause = if policy.check_expression.is_some() {
                " WITH CHECK (false)"
            } else {
                ""
            };
            migration
                .batch_execute(&format!(
                    "CREATE POLICY {} ON registry_data.{} FOR {} TO {target}{using_clause}{check_clause};",
                    quote_identifier(&policy.name),
                    quote_identifier(physical),
                    policy.command.as_sql(),
                ))
                .await
                .unwrap();
        }
    }
    let derived = registry_breg::postgres::list_derived_policy_roles(migration, runtime_role)
        .await
        .unwrap();
    for role in derived {
        let role = quote_identifier(&role);
        migration
            .batch_execute(&format!(
                "REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA registry_data, registry_source, registry_derived, registry_context, registry_internal FROM {role};
                 REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA registry_data, registry_source, registry_derived, registry_context, registry_internal FROM {role};
                 REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA registry_data, registry_source, registry_derived, registry_context, registry_internal FROM {role};
                 REVOKE USAGE ON SCHEMA registry_data, registry_source, registry_derived, registry_context, registry_internal FROM {role};"
            ))
            .await
            .unwrap();
    }
    for table in &registry.ddl().tables {
        let physical = quote_identifier(&table.physical_name);
        if !table.runtime_privileges.is_empty() {
            let privileges = table
                .runtime_privileges
                .iter()
                .map(|p| p.as_sql())
                .collect::<Vec<_>>()
                .join(", ");
            migration
                .batch_execute(&format!(
                    "GRANT {privileges} ON TABLE registry_data.{physical} TO {runtime};"
                ))
                .await
                .unwrap();
        }
        if table.runtime_lock_column {
            migration
                .batch_execute(&format!(
                    "GRANT UPDATE (record_id) ON TABLE registry_data.{physical} TO {runtime};"
                ))
                .await
                .unwrap();
        }
    }
    for view in &registry.ddl().views {
        if !view.runtime_privileges.is_empty() {
            let privileges = view
                .runtime_privileges
                .iter()
                .map(|p| p.as_sql())
                .collect::<Vec<_>>()
                .join(", ");
            migration
                .batch_execute(&format!(
                    "GRANT {privileges} ON TABLE {}.{} TO {runtime};",
                    quote_identifier(&view.schema),
                    quote_identifier(&view.name),
                ))
                .await
                .unwrap();
        }
    }
    for function in &registry.ddl().functions {
        if function.runtime_execute {
            migration
                .batch_execute(&format!(
                    "GRANT EXECUTE ON FUNCTION {}.{}( {} ) TO {runtime};",
                    quote_identifier(&function.schema),
                    quote_identifier(&function.name),
                    function.arguments,
                ))
                .await
                .unwrap();
        }
    }
    migration
        .batch_execute(
            "ALTER TABLE registry_internal.registry_state DROP COLUMN policy_layout;
             ALTER TABLE registry_internal.registry_migrations DROP COLUMN policy_layout;",
        )
        .await
        .unwrap();
}

async fn grant_runtime_hook_delete(migration: &impl GenericClient, runtime_role: &str) {
    let role = quote_identifier(runtime_role);
    let tables = HOOK_DELIVERY_TABLES.join(", ");
    migration
        .batch_execute(&format!("GRANT DELETE ON TABLE {tables} TO {role};"))
        .await
        .unwrap();
}

#[derive(Debug, Eq, PartialEq)]
struct HookRetentionPrivileges {
    outbox_delete: bool,
    deliveries_delete: bool,
    state_delete: bool,
    function_exists: bool,
    runtime_execute: bool,
    public_execute: bool,
}

impl HookRetentionPrivileges {
    const S0: Self = Self {
        outbox_delete: true,
        deliveries_delete: true,
        state_delete: true,
        function_exists: false,
        runtime_execute: false,
        public_execute: false,
    };

    const S3: Self = Self {
        outbox_delete: false,
        deliveries_delete: false,
        state_delete: false,
        function_exists: true,
        runtime_execute: true,
        public_execute: false,
    };

    const MIXED: Self = Self {
        outbox_delete: true,
        deliveries_delete: true,
        state_delete: true,
        function_exists: true,
        runtime_execute: true,
        public_execute: false,
    };
}

async fn regclass_name(database: &TestDatabase, qualified_table: &str) -> Option<String> {
    database
        .admin
        .query_one(
            "SELECT pg_catalog.to_regclass($1)::text",
            &[&qualified_table],
        )
        .await
        .expect("candidate table existence reads")
        .get(0)
}

/// How many of the two attempt limits this release raised, and whether the
/// queue index stands.
async fn delivery_table_changes(database: &TestDatabase) -> (i64, bool) {
    let raised_limits = database
        .admin
        .query_one(
            "SELECT count(*) FROM pg_catalog.pg_constraint
             WHERE conname IN ('registry_webhook_deliveries_maximum_attempts_bounded_v2',
                               'registry_webhook_delivery_state_attempt_bounded_v2')",
            &[],
        )
        .await
        .expect("delivery constraints read")
        .get(0);
    (
        raised_limits,
        regclass_name(database, QUEUE_INDEX).await.is_some(),
    )
}

/// Every relation, column, constraint, index, trigger, policy, function, comment and privilege in the
/// managed schemas, as text.
async fn managed_catalog(database: &TestDatabase) -> Vec<String> {
    database
        .admin
        .query(
            "WITH space AS (SELECT oid FROM pg_catalog.pg_namespace WHERE nspname LIKE 'registry\\_%'),
                  relation AS (SELECT c.* FROM pg_catalog.pg_class c JOIN space ON space.oid = c.relnamespace)
             SELECT concat_ws(' ', 'relation', oid::regclass, relkind, relowner::regrole, relrowsecurity,
                              relforcerowsecurity, relacl, reloptions,
                              CASE WHEN relkind = 'v' THEN pg_get_viewdef(oid) END) AS entry FROM relation
             UNION ALL
             SELECT concat_ws(' ', 'schema', oid::regnamespace, nspowner::regrole, nspacl)
               FROM pg_catalog.pg_namespace WHERE oid IN (SELECT oid FROM space)
             UNION ALL
             SELECT concat_ws(' ', 'trigger', tgrelid::regclass, tgenabled, pg_get_triggerdef(t.oid))
               FROM pg_catalog.pg_trigger t JOIN relation ON relation.oid = tgrelid WHERE NOT tgisinternal
             UNION ALL
             SELECT concat_ws(' ', 'comment', classoid::regclass, objoid, objsubid, description)
               FROM pg_catalog.pg_description
              WHERE objoid IN (SELECT oid FROM relation)
                 OR objoid IN (SELECT p.oid FROM pg_catalog.pg_policy p JOIN relation ON relation.oid = p.polrelid)
             UNION ALL
             SELECT concat_ws(' ', 'column', a.attrelid::regclass, a.attname,
                              format_type(a.atttypid, a.atttypmod), a.attnotnull, a.attacl,
                              pg_get_expr(d.adbin, d.adrelid))
               FROM pg_catalog.pg_attribute a JOIN relation ON relation.oid = a.attrelid
               LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
              WHERE a.attnum > 0 AND NOT a.attisdropped
             UNION ALL
             SELECT concat_ws(' ', 'constraint', c.conrelid::regclass, c.conname, c.convalidated,
                              pg_get_constraintdef(c.oid))
               FROM pg_catalog.pg_constraint c JOIN relation ON relation.oid = c.conrelid
             UNION ALL
             SELECT concat_ws(' ', 'index', i.indisvalid, pg_get_indexdef(i.indexrelid))
               FROM pg_catalog.pg_index i JOIN relation ON relation.oid = i.indexrelid
             UNION ALL
             SELECT concat_ws(' ', 'policy', p) FROM pg_catalog.pg_policies p
              WHERE schemaname LIKE 'registry\\_%'
             UNION ALL
             SELECT concat_ws(' ', 'function', p.oid::regprocedure, p.proowner::regrole, p.proacl,
                              md5(p.prosrc), p.prosecdef, p.provolatile,
                              p.proconfig)
               FROM pg_catalog.pg_proc p JOIN space ON space.oid = p.pronamespace
             ORDER BY entry",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect()
}

async fn hook_retention_privileges(database: &TestDatabase) -> HookRetentionPrivileges {
    let row = database
        .admin
        .query_one(
            "SELECT pg_catalog.has_table_privilege($1, 'registry_internal.registry_outbox', 'DELETE'),
                    pg_catalog.has_table_privilege($1, 'registry_internal.registry_webhook_deliveries', 'DELETE'),
                    pg_catalog.has_table_privilege($1, 'registry_internal.registry_webhook_delivery_state', 'DELETE'),
                    pg_catalog.to_regprocedure($2) IS NOT NULL,
                    COALESCE(
                        pg_catalog.has_function_privilege(
                            $1,
                            pg_catalog.to_regprocedure($2)::oid,
                            'EXECUTE'
                        ),
                        false
                    ),
                    COALESCE(
                        pg_catalog.has_function_privilege(
                            'public',
                            pg_catalog.to_regprocedure($2)::oid,
                            'EXECUTE'
                        ),
                        false
                    )",
            &[&database.runtime_role.as_str(), &HOOK_RETENTION_FUNCTION],
        )
        .await
        .unwrap();
    HookRetentionPrivileges {
        outbox_delete: row.get(0),
        deliveries_delete: row.get(1),
        state_delete: row.get(2),
        function_exists: row.get(3),
        runtime_execute: row.get(4),
        public_execute: row.get(5),
    }
}

async fn install_v051_predecessor(
    migration: &mut Client,
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
) -> (VerifiedPredecessorPackage, ExpectedRegistryIdentity) {
    // Measure the archived shape without disturbing initialization of the
    // empty history baseline that a real predecessor activation would have.
    let measure = migration.transaction().await.unwrap();
    restore_v051_proposal_storage(&measure).await;
    let legacy = v051_predecessor_catalog_for_test(registry);
    let sealed = managed_schema_fingerprint(&measure, &database.runtime_role, &legacy)
        .await
        .expect("the reconstructed v0.51 catalog verifies");
    assert!(matches!(
        managed_schema_fingerprint(
            &measure,
            &database.runtime_role,
            &ExpectedManagedCatalog::compiled(registry),
        )
        .await,
        Err(registry_breg::postgres::PostgresKernelError::CatalogInvariant(_)),
    ));
    measure.rollback().await.unwrap();

    let archive = archived_proposal_package(sealed.clone());
    let predecessor = load_predecessor_package(archive.root.path(), &archive.context()).unwrap();
    let mut current = initialize_compiled_registry_state_for_test(
        migration,
        &database.runtime_role,
        registry,
        RegistryStateTestIdentity {
            package_id: predecessor.package_id(),
            database_id: DATABASE,
            label: predecessor.package_digest(),
        },
    )
    .await
    .unwrap();
    restore_v051_proposal_storage(migration).await;
    assert_eq!(
        managed_schema_fingerprint(migration, &database.runtime_role, &legacy)
            .await
            .unwrap(),
        sealed,
    );
    set_recorded_fingerprint(migration, &sealed).await;
    current.schema_fingerprint = sealed;
    (predecessor, current)
}

async fn restore_v051_proposal_storage(migration: &impl GenericClient) {
    migration
        .batch_execute(
            "DROP TABLE registry_internal.registry_prepared_indexes;
             DROP TABLE registry_internal.registry_action_continuations;
             DROP TABLE registry_internal.registry_proposal_review_ask_form_entries;
             DROP TABLE registry_internal.registry_proposal_form_entries;
             DROP TABLE registry_internal.registry_proposal_messages;
             ALTER TABLE registry_internal.registry_proposal_state
                 DROP COLUMN subject_reference,
                 DROP COLUMN party_read_position,
                 DROP COLUMN official_read_position;",
        )
        .await
        .unwrap();
}

fn proposal_store_only_successor(
    predecessor: &VerifiedPredecessorPackage,
    schema_fingerprint: String,
) -> (PackageFixture, VerifiedPackage) {
    let archive = PackageFixture {
        root: TempRoot::create(),
    };
    prepare_proposal_store_package(schema_fingerprint, Some(predecessor), |_| {})
        .publish_to_directory(archive.root.path())
        .unwrap();
    let target = load_package(archive.root.path(), &archive.context()).unwrap();
    assert!(target.manifest().migration_plan.statements.is_empty());
    assert!(target.manifest().migration_plan.changes.is_empty());
    assert!(target
        .manifest()
        .migration_plan
        .prior_schema_fingerprint
        .is_none());
    assert_eq!(
        &target.manifest().engine_features,
        &predecessor.migration_baseline().engine_features,
    );
    (archive, target)
}

fn compiled_additive_successor(
    predecessor: &VerifiedPredecessorPackage,
    plan: PlanChoice,
    schema_fingerprint: String,
) -> (PackageFixture, VerifiedPackage) {
    let archive = PackageFixture {
        root: TempRoot::create(),
    };
    prepare_proposal_store_package_for_plan(plan, schema_fingerprint, Some(predecessor), |_| {})
        .publish_to_directory(archive.root.path())
        .unwrap();
    let target = load_package(archive.root.path(), &archive.context()).unwrap();
    assert!(
        !target.manifest().migration_plan.statements.is_empty(),
        "compiled additive successor must carry compiled DDL statements"
    );
    assert!(
        !target.manifest().migration_plan.changes.is_empty(),
        "compiled additive successor must record additive schema changes"
    );
    assert!(target
        .manifest()
        .migration_plan
        .reviewed_descriptors
        .is_empty());
    assert!(target
        .manifest()
        .migration_plan
        .prior_schema_fingerprint
        .is_none());
    assert_eq!(
        &target.manifest().engine_features,
        &predecessor.migration_baseline().engine_features,
    );
    (archive, target)
}

async fn reviewed_access_successor(
    predecessor: &VerifiedPredecessorPackage,
    plan: PlanChoice,
) -> (PackageFixture, VerifiedPackage) {
    let reader = r#""operations":["get","list"],"readableFields":["code"]"#;
    let module_text = String::from_utf8(module_bytes(plan)).unwrap();
    assert_eq!(module_text.matches(reader).count(), 1);
    let module_bytes = module_text
        .replace(reader, &format!(r#"{reader},"filterableFields":["code"]"#))
        .into_bytes();
    let module = parse_module_yaml(&module_bytes).unwrap();
    let project_bytes = serde_json::to_vec(&proposal_store_project(&module_bytes)).unwrap();
    let registry = compile_project(
        &parse_project_yaml(&project_bytes).unwrap(),
        &[module],
        CompileProfile::Production,
    )
    .unwrap();
    let fresh = TestDatabase::create(1).await;
    let schema_fingerprint = measure_fresh_compiled_schema(&fresh, &registry).await;
    fresh.cleanup().await;

    let baseline = predecessor.migration_baseline();
    let change_set = compiled_registry_change_set_from_baseline(
        baseline,
        &registry,
        predecessor.package_digest(),
    );
    let review = metadata_only_review_source(
        &change_set.changes,
        predecessor.package_digest(),
        predecessor.schema_fingerprint(),
        &schema_fingerprint,
    );
    let archive = PackageFixture {
        root: TempRoot::create(),
    };
    prepare_package(build_request(BuildRequestParts {
        prior_revision: Some(predecessor.package_digest()),
        schema_fingerprint,
        project_bytes,
        module_bytes,
        migration_plan: PackageMigrationPlanInput::ReviewedSuccessorFromBaseline {
            prior_baseline: Box::new(baseline.clone()),
            prior_schema_fingerprint: predecessor.schema_fingerprint().to_owned(),
            migrations: vec![review],
        },
    }))
    .unwrap()
    .publish_to_directory(archive.root.path())
    .unwrap();
    let target = load_package(archive.root.path(), &archive.context()).unwrap();
    assert_eq!(
        target.manifest().migration_plan.reviewed_descriptors.len(),
        1
    );
    (archive, target)
}

fn metadata_only_successor(
    predecessor: &VerifiedPredecessorPackage,
    schema_fingerprint: String,
) -> (PackageFixture, VerifiedPackage) {
    let archive = PackageFixture {
        root: TempRoot::create(),
    };
    prepare_proposal_store_package(schema_fingerprint, Some(predecessor), |project| {
        project["recipients"] = json!({
            "organizations": [{
                "id": "fixture",
                "name": "Fixture organization",
                "contact": "contact@example.test",
                "clients": ["fixture-portal"]
            }]
        });
    })
    .publish_to_directory(archive.root.path())
    .unwrap();
    let target = load_package(archive.root.path(), &archive.context()).unwrap();
    assert!(target.manifest().migration_plan.statements.is_empty());
    assert!(!successor_plan_is_empty_with_predecessor(
        &target,
        predecessor
    ));
    (archive, target)
}

fn prepare_proposal_store_package(
    schema_fingerprint: String,
    predecessor: Option<&VerifiedPredecessorPackage>,
    edit_project: impl FnOnce(&mut Value),
) -> PreparedPackage {
    prepare_proposal_store_package_for_plan(
        PlanChoice::Schema,
        schema_fingerprint,
        predecessor,
        edit_project,
    )
}

fn prepare_proposal_store_package_for_plan(
    plan: PlanChoice,
    schema_fingerprint: String,
    predecessor: Option<&VerifiedPredecessorPackage>,
    edit_project: impl FnOnce(&mut Value),
) -> PreparedPackage {
    let module_bytes = module_bytes(plan);
    let mut project = proposal_store_project(&module_bytes);
    edit_project(&mut project);
    prepare_package(build_request(BuildRequestParts {
        prior_revision: predecessor.map(VerifiedPredecessorPackage::package_digest),
        schema_fingerprint,
        project_bytes: serde_json::to_vec(&project).unwrap(),
        module_bytes,
        migration_plan: predecessor.map_or(
            PackageMigrationPlanInput::InitialCompiledDdl,
            |prior| PackageMigrationPlanInput::SuccessorFromBaseline {
                prior_baseline: Box::new(prior.migration_baseline().clone()),
            },
        ),
    }))
    .unwrap()
}

fn proposal_store_project(module_bytes: &[u8]) -> Value {
    let module = parse_module_yaml(module_bytes).unwrap();
    let mut project: Value =
        serde_json::from_slice(&project_bytes(&module_digest(&module))).unwrap();
    project["actions"] = json!({"correction": {
        "execution": {"mode": "proposal", "proposal": {
            "review": {"type": "none"}, "retention": {"mode": "retain"}
        }},
        "inputs": [{"id": "code", "type": "string", "required": true,
            "maximumLength": 8, "classification": "internal"}],
        "plan": {"type": "fixed", "effects": [{"id": "created",
            "target": {"recordType": "neutral-record"}, "operation": "create",
            "set": {"code": {"fromInput": "code"}}}]}
    }});
    let targets = json!([{"recordType": "neutral-record", "rowBoundaries": "unrestricted"}]);
    project["accessProfiles"] = json!({
        "submitter": {"principalClaim": "principal", "requiredScopes": ["proposals:submit"],
            "permissions": {
                "actions": [{"action": "correction", "operations": ["start"], "targets": targets}],
                "proposals": [{"action": "correction", "operations": ["get", "submit"],
                    "party": "owner", "readableInputs": ["code"], "targets": targets}]
            }},
        "observer": {"principalClaim": "principal", "requiredScopes": ["proposals:observe"],
            "permissions": {"proposals": [{"action": "correction", "operations": ["list"],
                "targets": targets}]}}
    });
    project
}

fn archived_proposal_package(schema_fingerprint: String) -> PackageFixture {
    let archive = PackageFixture {
        root: TempRoot::create(),
    };
    let prepared = prepare_proposal_store_package(schema_fingerprint, None, |_| {});
    prepared.publish_to_directory(archive.root.path()).unwrap();
    write_signed_files(
        archive.root.path(),
        [
            (
                "effective-model.json",
                historical_proposal_ownership(
                    &prepared,
                    "effective-model.json",
                    "/actionInventory",
                ),
            ),
            (
                "inventories/actions.json",
                historical_proposal_ownership(&prepared, "inventories/actions.json", ""),
            ),
        ],
    );
    archive
}

fn historical_proposal_ownership(
    prepared: &PreparedPackage,
    path: &str,
    inventory: &str,
) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(&prepared.file_bytes()[path]).unwrap();
    let grants = value
        .pointer_mut(&format!(
            "{inventory}/actions/0/execution/proposal/permissions"
        ))
        .unwrap()
        .as_array_mut()
        .unwrap();
    assert_eq!(grants.len(), 2);
    for grant in grants {
        // v0.51.0's generated minimal and facility inventories use caller and null.
        let members = grant.as_object_mut().unwrap();
        let ownership = match (members["profileId"].as_str().unwrap(), members.get("party")) {
            ("submitter", Some(party)) if party == "owner" => json!("caller"),
            ("observer", None) => Value::Null,
            _ => panic!("the fixture must cover both historical ownership values"),
        };
        members.remove("party");
        members.insert("ownership".to_owned(), ownership);
    }
    canonicalize_json(&value).unwrap()
}

async fn pin_successor(
    migration: &impl GenericClient,
    database: &TestDatabase,
    predecessor: &VerifiedPredecessorPackage,
    target: &VerifiedPackage,
    status: &str,
) -> Uuid {
    let activation_id = Uuid::new_v4();
    let checksums = target
        .manifest()
        .migration_plan
        .statements
        .iter()
        .map(|statement| format!("sha256:{}", hex(&Sha256::digest(statement.sql.as_bytes()))))
        .collect::<Vec<_>>();
    let migration_kind = if checksums.is_empty() {
        "metadata-only"
    } else {
        "compiled-additive"
    };
    // Seed the durable state directly so the test controls which DDL has run.
    migration
        .execute(
            "INSERT INTO registry_internal.registry_migrations (
                 activation_id, apply_order, package_digest, predecessor_package_digest,
                 registry_revision, plan_kind, migration_kind, statement_checksums,
                 artifact_paths, artifact_checksums, outcome, completed_at, role_mode,
                 runtime_role, posture
             ) VALUES ($1, 2, $2, $3, $4, 'successor', $7, $8,
                       ARRAY[]::text[], ARRAY[]::text[], $6,
                       CASE WHEN $6 = 'failed' THEN transaction_timestamp() END,
                       'split', $5, 'production')",
            &[
                &activation_id,
                &target.package_digest(),
                &predecessor.package_digest(),
                &target.registry().revision(),
                &database.runtime_role.as_str(),
                &status,
                &migration_kind,
                &checksums,
            ],
        )
        .await
        .unwrap();
    migration
        .execute(
            "UPDATE registry_internal.registry_state SET maintenance_status = $2,
                 maintenance_target_package_digest = $1",
            &[&target.package_digest(), &status],
        )
        .await
        .unwrap();
    activation_id
}

async fn set_recorded_fingerprint(migration: &impl GenericClient, fingerprint: &str) {
    assert_eq!(
        migration
            .execute(
                "UPDATE registry_internal.registry_state SET schema_fingerprint = $1",
                &[&fingerprint],
            )
            .await
            .unwrap(),
        1,
    );
}
