// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_breg::migration::read_activation_status;
use registry_breg::migration_reconcile::{
    reconcile_failed_migration, v051_predecessor_catalog_for_test, ReconcileActiveCatalog,
    ReconcileAudit, ReconcileOutcome, ReconcileRequest, ReconcileTimeouts,
    MIGRATION_RECONCILE_AUDIT_SCHEMA, UNRESOLVABLE_CATALOG_UNMATCHED,
    UNRESOLVABLE_IDENTITY_DIFFERS, UNRESOLVABLE_LEDGER_DIFFERS,
};
use registry_breg::mutation::install_mutation_schema;
use registry_breg::package::{VerifiedPackage, VerifiedPredecessorPackage};
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, RegistryStateTestIdentity,
};
use tokio_postgres::Client;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconciliation_requires_the_sealed_v051_predecessor_catalog() {
    let database = TestDatabase::create(1).await;
    let (mut migration, task) = database.connect_migration().await;
    let registry = compile_fixture_registry(PlanChoice::Schema);
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .unwrap();
    let (predecessor, current) =
        install_v051_predecessor(&mut migration, &database, &registry).await;
    let legacy = v051_predecessor_catalog_for_test(&registry);
    // A metadata-only successor has the same Registry DDL. Even when it
    // declares the legacy fingerprint, the target cannot use that inventory.
    let (target_archive, target) =
        metadata_only_successor(&predecessor, current.schema_fingerprint.clone(), registry);
    assert_eq!(v051_predecessor_catalog_for_test(target.registry()), legacy);
    let activation_id = pin_failed_successor(&migration, &database, &predecessor, &target).await;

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
async fn reconciliation_completes_the_exact_target_of_a_v051_predecessor() {
    let database = TestDatabase::create(1).await;
    let (mut migration, task) = database.connect_migration().await;
    let registry = compile_fixture_registry(PlanChoice::Schema);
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
        metadata_only_successor(&predecessor, target_fingerprint.clone(), registry);
    let activation_id = pin_failed_successor(&migration, &database, &predecessor, &target).await;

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

    let archive = PackageFixture::build(None, sealed.clone(), PlanChoice::Schema);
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

fn metadata_only_successor(
    predecessor: &VerifiedPredecessorPackage,
    schema_fingerprint: String,
    registry: registry_breg::CompiledRegistry,
) -> (PackageFixture, VerifiedPackage) {
    let archive = PackageFixture {
        root: TempRoot::create(),
    };
    let module_bytes = module_bytes(PlanChoice::Schema);
    let module = parse_module_yaml(&module_bytes).unwrap();
    let mut project: Value =
        serde_json::from_slice(&project_bytes(&module_digest(&module))).unwrap();
    project["recipients"] = json!({
        "organizations": [{
            "id": "fixture",
            "name": "Fixture organization",
            "contact": "contact@example.test",
            "clients": ["fixture-portal"]
        }]
    });
    prepare_package(build_request(BuildRequestParts {
        prior_revision: Some(predecessor.package_digest()),
        schema_fingerprint,
        project_bytes: serde_json::to_vec(&project).unwrap(),
        module_bytes,
        migration_plan: PackageMigrationPlanInput::Successor {
            prior_registry: Box::new(registry),
        },
    }))
    .unwrap()
    .publish_to_directory(archive.root.path())
    .unwrap();
    let target = load_package(archive.root.path(), &archive.context()).unwrap();
    assert!(target.manifest().migration_plan.statements.is_empty());
    (archive, target)
}

async fn pin_failed_successor(
    migration: &impl GenericClient,
    database: &TestDatabase,
    predecessor: &VerifiedPredecessorPackage,
    target: &VerifiedPackage,
) -> Uuid {
    let activation_id = Uuid::new_v4();
    // Seed a pinned attempt directly so these tests isolate reconciliation
    // from the successor apply transaction and exercise no unfinished DDL.
    migration
        .execute(
            "INSERT INTO registry_internal.registry_migrations (
                 activation_id, apply_order, package_digest, predecessor_package_digest,
                 registry_revision, plan_kind, migration_kind, statement_checksums,
                 artifact_paths, artifact_checksums, outcome, completed_at, role_mode,
                 runtime_role, posture
             ) VALUES ($1, 2, $2, $3, $4, 'successor', 'metadata-only', ARRAY[]::text[],
                       ARRAY[]::text[], ARRAY[]::text[], 'failed', transaction_timestamp(),
                       'split', $5, 'production')",
            &[
                &activation_id,
                &target.package_digest(),
                &predecessor.package_digest(),
                &target.registry().revision(),
                &database.runtime_role.as_str(),
            ],
        )
        .await
        .unwrap();
    migration
        .execute(
            "UPDATE registry_internal.registry_state SET maintenance_status = 'failed',
                 maintenance_target_package_digest = $1",
            &[&target.package_digest()],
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
