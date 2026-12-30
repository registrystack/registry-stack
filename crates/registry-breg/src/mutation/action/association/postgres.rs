// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::postgres::posture_test_support as harness;
use zeroize::Zeroizing;

#[path = "native.rs"]
mod native;

#[tokio::test]
async fn owner_upgrade_can_be_repeated() {
    let db = harness::TestDatabase::create(3).await;
    let (mut migration, task) = db.connect_migration().await;
    crate::mutation::install_mutation_schema(&migration, &db.runtime_role)
        .await
        .unwrap();
    // Upgrade an already-spent native key. Neither the private row shape
    // nor another installation may invalidate or manufacture its receipt.
    let binding = bound(&claims(), "existing", 7);
    let held = prevented_action_response().unwrap();
    let metadata = StoredResultMetadata::ImmediateAction { result_count: 0 };
    let transaction = migration.transaction().await.unwrap();
    insert_result(&transaction, &binding, &metadata, &held)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    for _ in 0..2 {
        let transaction = migration.transaction().await.unwrap();
        schema::install(&transaction).await.unwrap();
        let receipt = lock_and_load(&transaction, &binding)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(receipt.metadata, metadata);
        assert_eq!(receipt.response, held);
        transaction.commit().await.unwrap();
    }
    drop(migration);
    task.abort();
    db.cleanup().await;
}

use crate::postgres::{
    begin_action_transaction_for_write, catalog_drift_objects,
    initialize_compiled_registry_state_for_test, install_compiled_schema,
    managed_schema_fingerprint, verify_catalog_identity_for_catalog, ExpectedManagedCatalog,
    RegistryStateTestIdentity,
};

fn registry() -> CompiledRegistry {
    let source = crate::contract::parse_project_yaml(include_bytes!("actions.yaml")).unwrap();
    crate::compiler::compile_project(&source, &[], crate::compiler::CompileProfile::Authoring)
        .unwrap()
}

fn owner_audit_profile() -> AuditProfile {
    let mut key = Zeroizing::new(vec![0; 32]);
    getrandom::fill(key.as_mut_slice()).expect("generate an audit key for this owner fixture");
    AuditProfile::production_from_secret_bytes(key).expect("valid keyed owner audit profile")
}

#[test]
fn independent_owner_fixtures_use_distinct_keyed_audit_profiles() {
    let first = owner_audit_profile();
    let second = owner_audit_profile();
    assert!(crate::audit::profile_is_keyed(&first));
    assert!(crate::audit::profile_is_keyed(&second));
    assert!(first.key_hasher().hash("actor") != second.key_hasher().hash("actor"));
}

#[tokio::test]
async fn owner_install_competing_native_terminals_restart_and_separate_closure() {
    let registry = registry();
    let db = harness::TestDatabase::create(4).await;
    db.provision_policy_roles(&registry).await;
    let (mut migration, task) = db.connect_migration().await;
    install_compiled_schema(&migration, &registry, &db.runtime_role)
        .await
        .unwrap();
    let ordinary = ExpectedManagedCatalog::compiled(&registry);
    let original = managed_schema_fingerprint(&migration, &db.runtime_role, &ordinary)
        .await
        .unwrap();
    let transaction = migration.transaction().await.unwrap();
    schema::install(&transaction).await.unwrap();
    transaction.rollback().await.unwrap();
    assert_eq!(
        original,
        managed_schema_fingerprint(&migration, &db.runtime_role, &ordinary)
            .await
            .unwrap()
    );
    let transaction = migration.transaction().await.unwrap();
    schema::install(&transaction).await.unwrap();
    transaction.commit().await.unwrap();
    let catalog = ordinary.clone().with_test_indexes(schema::INDEXES);
    let difference = catalog_drift_objects(&migration, &registry, &ordinary)
        .await
        .unwrap();
    assert_eq!(difference.len(), schema::INDEXES.len(), "{difference:?}");
    assert!(catalog_drift_objects(&migration, &registry, &catalog)
        .await
        .unwrap()
        .is_empty());
    let expected = initialize_compiled_registry_state_for_test(
        &migration,
        &db.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: "association-test",
            database_id: "association-test",
            label: "first",
        },
    )
    .await
    .unwrap();
    assert_ne!(expected.schema_fingerprint, original);
    verify_catalog_identity_for_catalog(
        &migration,
        &expected,
        &catalog,
        &db.migration_role,
        &db.runtime_role,
    )
    .await
    .unwrap();
    let stale = crate::postgres::ExpectedRegistryIdentity {
        schema_fingerprint: original,
        ..expected.clone()
    };
    assert!(verify_catalog_identity_for_catalog(
        &migration,
        &stale,
        &ordinary,
        &db.migration_role,
        &db.runtime_role
    )
    .await
    .is_err());
    let key = RegistryLockKey::derive("association-test").unwrap();
    use registry_platform_audit::{AuditDestination, AuditWriter, FileDestination};
    let directory = tempfile::tempdir().unwrap();
    let destination =
        AuditDestination::File(FileDestination::new(directory.path().join("owner.jsonl")).unwrap());
    let profile = owner_audit_profile();
    let open = async || {
        let writer = AuditWriter::open(
            destination.clone(),
            registry_platform_config::Posture::Production,
        )
        .await
        .unwrap();
        MutationTransaction::new(
            key,
            Duration::from_secs(30),
            expected.clone(),
            "local",
            RegistryAudit::new(profile.clone(), writer),
        )
    };
    native::run(&db, &registry, open).await;
    // The old reader requires a non-null HTTP status. An attempted return
    // to that shape must fail while any private witness remains.
    let transaction = migration.transaction().await.unwrap();
    let refusal = transaction.batch_execute(
        "ALTER TABLE registry_internal.registry_idempotency ALTER COLUMN response_status SET NOT NULL"
    ).await.unwrap_err();
    assert_eq!(
        refusal.code(),
        Some(&tokio_postgres::error::SqlState::NOT_NULL_VIOLATION)
    );
    transaction.rollback().await.unwrap();
    verify_catalog_identity_for_catalog(
        &migration,
        &expected,
        &catalog,
        &db.migration_role,
        &db.runtime_role,
    )
    .await
    .unwrap();
    drop(migration);
    task.abort();
    db.cleanup().await;
}
