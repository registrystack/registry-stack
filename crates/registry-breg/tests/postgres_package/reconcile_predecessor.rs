// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_breg::migration::{read_activation_status, successor_plan_is_empty_with_predecessor};
use registry_breg::migration_reconcile::{
    reconcile_failed_migration, v051_predecessor_catalog_for_test, ReconcileActiveCatalog,
    ReconcileAudit, ReconcileOutcome, ReconcileRequest, ReconcileTimeouts,
    MIGRATION_RECONCILE_AUDIT_SCHEMA, UNRESOLVABLE_CATALOG_UNMATCHED,
    UNRESOLVABLE_IDENTITY_DIFFERS, UNRESOLVABLE_LEDGER_DIFFERS,
};
use registry_breg::mutation::install_mutation_schema;
use registry_breg::package::{PreparedPackage, VerifiedPackage, VerifiedPredecessorPackage};
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, RegistryStateTestIdentity,
};
use tokio_postgres::Client;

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
            proposal_activation_compatibility_inventory: None,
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
            proposal_activation_compatibility_inventory: None,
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
            "DROP TABLE registry_internal.registry_proposal_review_ask_form_entries;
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
    let module_bytes = module_bytes(PlanChoice::Schema);
    let module = parse_module_yaml(&module_bytes).unwrap();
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
    // Seed the durable state directly so the test controls which DDL has run.
    migration
        .execute(
            "INSERT INTO registry_internal.registry_migrations (
                 activation_id, apply_order, package_digest, predecessor_package_digest,
                 registry_revision, plan_kind, migration_kind, statement_checksums,
                 artifact_paths, artifact_checksums, outcome, completed_at, role_mode,
                 runtime_role, posture
             ) VALUES ($1, 2, $2, $3, $4, 'successor', 'metadata-only', ARRAY[]::text[],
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
