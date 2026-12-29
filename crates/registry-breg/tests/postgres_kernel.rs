// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "postgres-test")]

#[path = "support/postgres_harness.rs"]
mod postgres_harness;

#[path = "support/performance.rs"]
mod performance;

use std::time::{Duration, Instant};

use postgres_harness::TestDatabase;
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::postgres::{
    begin_record_transaction, begin_record_transaction_as_role_for_test,
    initialize_compiled_registry_state_for_test, install_compiled_schema, test_activation_id,
    test_package_digest, verify_btree_gist, verify_catalog_identity_for_catalog,
    verify_migration_role, ClaimContext, DedicatedApplyConnection, ExpectedManagedCatalog,
    ExpectedRegistryIdentity, PostgresKernelError, RegistryLockKey, RegistryStateTestIdentity,
    RowBoundaryContext,
};

const RECORD_ALPHA: &str = "00000000-0000-0000-0000-000000000001";
const PACKAGE_ID: &str = "catalog-proof";
const DATABASE_ID: &str = "catalog-proof-database";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn field_encryption_catalog_enforces_key_state_and_runtime_authority() {
    let registry = compiled_registry();
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    database
        .admin
        .execute("CREATE EXTENSION btree_gist", &[])
        .await
        .expect("compiled temporal prerequisite installs");
    let (migration, migration_task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("migration role installs field-encryption catalog objects");

    for (table, privilege, expected) in [
        (
            "registry_internal.registry_field_encryption_keys",
            "INSERT",
            false,
        ),
        (
            "registry_internal.registry_field_encryption_flips",
            "SELECT",
            true,
        ),
        (
            "registry_internal.registry_field_encryption_flips",
            "INSERT",
            false,
        ),
    ] {
        let granted: bool = database
            .admin
            .query_one(
                "SELECT has_table_privilege($1, $2, $3)",
                &[&database.runtime_role.as_str(), &table, &privilege],
            )
            .await
            .expect("field-encryption privilege reads")
            .get(0);
        assert_eq!(
            granted, expected,
            "runtime {privilege} privilege on {table}"
        );
    }

    for (key_version, provider_kind, transit_key_version) in [
        (2_i32, "transit_datakey", Some(1_i32)),
        (1_i32, "local_datakey_file", None),
        (1_i32, "transit_datakey", None),
    ] {
        let invalid = migration
            .execute(
                "INSERT INTO registry_internal.registry_field_encryption_keys (
                     key_version, provider_kind, algorithm, key_identifier, wrapped_dek,
                     transit_key_version, activated_package_revision
                 ) VALUES ($1, $2, 'aes-256-gcm',
                           'sha256:4242424242424242424242424242424242424242424242424242424242424242',
                           'wrapped', $3, 'package-1')",
                &[&key_version, &provider_kind, &transit_key_version],
            )
            .await;
        assert!(
            invalid.is_err(),
            "invalid Phase 1 key state must be refused by PostgreSQL"
        );
    }

    migration
        .execute(
            "INSERT INTO registry_internal.registry_field_encryption_keys (
                 key_version, provider_kind, algorithm, key_identifier, wrapped_dek,
                 transit_key_version, activated_package_revision
             ) VALUES (1, 'transit_datakey', 'aes-256-gcm',
                       'sha256:4242424242424242424242424242424242424242424242424242424242424242',
                       'wrapped', 1, 'package-1')",
            &[],
        )
        .await
        .expect("the exact Phase 1 Transit key row is admitted");

    let runtime = database
        .runtime_config
        .build_pool()
        .expect("runtime pool builds")
        .get_for_test()
        .await
        .expect("runtime connection is available");
    assert!(
        runtime
            .batch_execute(
                "INSERT INTO registry_internal.registry_field_encryption_flips (
                     entity_id, field_id, boundary_package_revision, history_choice,
                     history_commit_position,
                     sealed_row_count, sealed_journal_row_count,
                     accepted_plaintext_journal_row_count, accepted_proposal_target_row_count,
                     accepted_proposal_submission_row_count, accepted_idempotency_row_count,
                     accepted_outbox_row_count
                 ) VALUES ('asset', 'secret', 'package-1', 'retain-plaintext-history',
                           1, 0, 0, 0, 0, 0, 0, 0)"
            )
            .await
            .is_err(),
        "runtime cannot forge a reviewed field-encryption flip boundary"
    );

    drop(runtime);
    migration_task.abort();
    database.cleanup().await;
}

/// Run with `cargo test --locked --release -p registry-breg --features postgres-test,tooling
/// --test database_records benchmark_record_transaction -- --ignored --nocapture`.
/// Requires the same disposable PostgreSQL administrator as the kernel tests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "opt-in PostgreSQL performance measurement"]
async fn benchmark_record_transaction() {
    let registry = compiled_registry();
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    database
        .admin
        .execute("CREATE EXTENSION btree_gist", &[])
        .await
        .expect("benchmark prerequisite installs");
    let (migration, migration_task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("benchmark compiled registry installs");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: PACKAGE_ID,
            database_id: DATABASE_ID,
            label: "package-1",
        },
    )
    .await
    .expect("benchmark identity initializes");
    migration_task.abort();
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let contexts = [claims(&registry, "alpha"), claims(&registry, "beta")];
    // Include pool checkout and alternate authority on the same connection.
    // Setup and the first 100 transactions are excluded from the measurements.
    for sample in 0..=5 {
        let count = if sample == 0 { 100 } else { 1000 };
        let mut durations = Vec::with_capacity(count);
        for index in 0..count {
            let started = Instant::now();
            let mut client = pool.get_for_test().await.expect("pool checkout succeeds");
            let transaction = begin_record_transaction(
                &mut client,
                lock_key,
                Duration::from_secs(1),
                &identity,
                &contexts[index % contexts.len()],
            )
            .await
            .expect("guarded transaction begins");
            transaction
                .rollback()
                .await
                .expect("transaction rolls back");
            drop(client);
            durations.push(started.elapsed());
        }
        if sample != 0 {
            performance::report_latency("record_transaction", sample, &durations);
        }
    }
    assert_pool_context_clean(&pool).await;
    drop(pool);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_postgres_kernel_proves_roles_rls_interlock_and_pool_isolation() {
    let registry = compiled_registry();
    let catalog = ExpectedManagedCatalog::compiled(&registry);
    let entity = &registry.entities()["entry"];
    let table = format!("registry_data.{}", quote(&entity.physical_table));
    let authority = quote(&entity.fields["authority"].physical_name);
    let payload = quote(&entity.fields["payload"].physical_name);
    let valid_from = quote(&entity.fields["valid-from"].physical_name);
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    let (migration, migration_task) = database.connect_migration().await;

    let missing_extension =
        install_compiled_schema(&migration, &registry, &database.runtime_role).await;
    assert!(matches!(
        missing_extension,
        Err(PostgresKernelError::CatalogInvariant(_))
    ));
    let state: Option<String> = migration
        .query_one(
            "SELECT pg_catalog.to_regclass('registry_internal.registry_state')::text",
            &[],
        )
        .await
        .expect("catalog remains inspectable after prerequisite refusal")
        .get(0);
    assert!(
        state.is_none(),
        "missing prerequisite is refused before managed state is installed"
    );
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the declared prerequisite");
    verify_btree_gist(&migration)
        .await
        .expect("migration preflight sees administrator-installed btree_gist");
    verify_migration_role(&migration, &database.migration_role)
        .await
        .expect("migration role owns schemas without administrative database authority");
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("migration role installs the compiled registry");
    let initial = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: PACKAGE_ID,
            database_id: DATABASE_ID,
            label: "package-1",
        },
    )
    .await
    .expect("migration role initializes exact Registry identity");
    migration_task.abort();

    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded verified-recycling pool builds");
    let server_tls: String = database
        .admin
        .query_one("SHOW ssl", &[])
        .await
        .expect("test server reports its TLS posture")
        .get(0);
    assert_eq!(server_tls, "off", "the pinned test service is plaintext");
    let tls_pool = database
        .tls_runtime_config
        .build_pool()
        .expect("strict TLS pool configuration builds");
    assert!(
        tls_pool.get_for_test().await.is_err(),
        "required TLS must not downgrade against a plaintext server"
    );
    let runtime = pool
        .get_for_test()
        .await
        .expect("runtime connection is available");
    assert!(runtime
        .batch_execute("CREATE TABLE registry_data.forbidden (id integer)")
        .await
        .is_err());
    assert!(runtime
        .batch_execute("CREATE EXTENSION hstore")
        .await
        .is_err());
    assert!(runtime
        .batch_execute("UPDATE registry_internal.registry_state SET maintenance_status = 'failed'")
        .await
        .is_err());
    verify_catalog_identity_for_catalog(
        &**runtime,
        &initial,
        &catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("runtime verifies exact package and catalog identity");
    database
        .admin
        .batch_execute(&format!(
            "GRANT USAGE ON SCHEMA registry_data TO \"{}\";\n\
             GRANT SELECT ON {table} TO \"{}\";",
            database.intruder_role.as_str(),
            database.intruder_role.as_str(),
        ))
        .await
        .expect("test administrator can seed unexpected ACL drift");
    let acl_drift = verify_catalog_identity_for_catalog(
        &**runtime,
        &initial,
        &catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await;
    assert!(matches!(
        acl_drift,
        Err(PostgresKernelError::CatalogInvariant(_))
            | Err(PostgresKernelError::RegistryUnavailable)
    ));
    database
        .admin
        .batch_execute(&format!(
            "REVOKE SELECT ON {table} FROM \"{}\";\n\
             REVOKE USAGE ON SCHEMA registry_data FROM \"{}\";",
            database.intruder_role.as_str(),
            database.intruder_role.as_str(),
        ))
        .await
        .expect("test administrator can remove seeded ACL drift");
    verify_catalog_identity_for_catalog(
        &**runtime,
        &initial,
        &catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("exact ACL restoration returns the catalog to its package identity");

    for (reason, drift, restore) in [
        (
            "excess runtime table privilege",
            format!(
                "GRANT TRUNCATE ON {table} TO {}",
                quote(database.runtime_role.as_str())
            ),
            format!(
                "REVOKE TRUNCATE ON {table} FROM {}",
                quote(database.runtime_role.as_str())
            ),
        ),
        (
            "disabled row security",
            format!("ALTER TABLE {table} DISABLE ROW LEVEL SECURITY"),
            format!("ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"),
        ),
        (
            "schema fingerprint drift",
            format!("ALTER TABLE {table} ADD COLUMN unexpected_value text"),
            format!("ALTER TABLE {table} DROP COLUMN unexpected_value"),
        ),
    ] {
        database
            .admin
            .batch_execute(&drift)
            .await
            .expect("administrator seeds catalog drift");
        let refusal = verify_catalog_identity_for_catalog(
            &**runtime,
            &initial,
            &catalog,
            &database.migration_role,
            &database.runtime_role,
        )
        .await;
        if reason == "schema fingerprint drift" {
            assert!(
                matches!(
                    refusal,
                    Err(PostgresKernelError::SchemaFingerprintMismatch { .. })
                ),
                "fingerprint drift must retain its named refusal: {refusal:?}",
            );
        } else {
            assert!(
                matches!(
                    refusal,
                    Err(PostgresKernelError::CatalogInvariant(_))
                        | Err(PostgresKernelError::RegistryUnavailable)
                ),
                "{reason} must refuse exact catalog verification"
            );
        }
        database
            .admin
            .batch_execute(&restore)
            .await
            .expect("administrator removes catalog drift");
        verify_catalog_identity_for_catalog(
            &**runtime,
            &initial,
            &catalog,
            &database.migration_role,
            &database.runtime_role,
        )
        .await
        .expect("restored compiled catalog verifies");
    }

    let invisible: i64 = runtime
        .query_one(&format!("SELECT count(*) FROM {table}"), &[])
        .await
        .expect("missing context remains a valid empty RLS view")
        .get(0);
    assert_eq!(invisible, 0);
    assert!(runtime
        .execute(
            &format!(
                "INSERT INTO {table}
             (record_id, {authority}, {payload}, {valid_from}, active_package_revision)
             VALUES (CAST($1::text AS uuid), 'alpha', 'secret', DATE '2026-01-01', $2)"
            ),
            &[&RECORD_ALPHA, &initial.package_digest],
        )
        .await
        .is_err());
    drop(runtime);

    let lock_key =
        RegistryLockKey::derive(PACKAGE_ID).expect("bounded Registry id derives a lock key");
    let alpha = claims(&registry, "alpha");
    let beta = claims(&registry, "beta");

    let mut client = pool
        .get_for_test()
        .await
        .expect("pooled client is available");
    let transaction = begin_record_transaction(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &initial,
        &alpha,
    )
    .await
    .expect("matching package and complete claims pass the record gate");
    let alpha_role = registry_breg::postgres::policy_role_name(
        &database.runtime_role,
        registry_breg::postgres::PolicyRoleKind::Record,
        alpha.access_profile(),
    );
    transaction
        .transaction_for_test()
        .batch_execute(&format!("SET LOCAL ROLE \"{}\"", alpha_role.as_str()))
        .await
        .expect("kernel test switches to record policy role");
    transaction
        .transaction_for_test()
        .execute(
            &format!(
                "INSERT INTO {table}
             (record_id, {authority}, {payload}, {valid_from}, active_package_revision)
             VALUES (CAST($1::text AS uuid), 'alpha', 'secret', DATE '2026-01-01', $2)"
            ),
            &[&RECORD_ALPHA, &initial.package_digest],
        )
        .await
        .expect("RLS permits the matching authority");
    let dynamic = transaction
        .transaction_for_test()
        .query_one(
            &format!(
                "SELECT record_id::text, {authority} AS authority, {payload} AS payload
             FROM {table} WHERE record_id = CAST($1::text AS uuid)"
            ),
            &[&RECORD_ALPHA],
        )
        .await
        .expect("dynamic result query succeeds");
    let dynamic_columns: Vec<&str> = dynamic
        .columns()
        .iter()
        .map(tokio_postgres::Column::name)
        .collect();
    assert_eq!(dynamic_columns, ["record_id", "authority", "payload"]);
    assert_eq!(
        dynamic.try_get::<_, String>(1).expect("authority is text"),
        "alpha"
    );
    transaction
        .commit()
        .await
        .expect("record transaction commits");
    drop(client);
    assert_pool_context_clean(&pool).await;

    let mut client = pool
        .get_for_test()
        .await
        .expect("same-size pool remains available");
    let transaction = begin_record_transaction_as_role_for_test(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &initial,
        &beta,
    )
    .await
    .expect("a second authority obtains a fresh transaction");
    let count: i64 = transaction
        .transaction_for_test()
        .query_one(&format!("SELECT count(*) FROM {table}"), &[])
        .await
        .expect("RLS query succeeds")
        .get(0);
    assert_eq!(count, 0, "alpha authority must not leak to beta");
    transaction
        .rollback()
        .await
        .expect("explicit rollback succeeds");
    drop(client);
    assert_pool_context_clean(&pool).await;

    sql_error_does_not_leak(&pool, lock_key, &initial, &alpha).await;
    query_cancellation_does_not_leak(&pool, lock_key, &initial, &alpha).await;
    task_cancellation_does_not_leak(&pool, lock_key, &initial, &alpha).await;
    panic_does_not_leak(&pool, lock_key, &initial, &alpha).await;
    forced_disconnect_is_recycled(&database, &pool).await;

    let target = ExpectedRegistryIdentity {
        package_id: initial.package_id.clone(),
        database_id: initial.database_id.clone(),
        package_digest: test_package_digest("package-2"),
        activation_id: test_activation_id("package-2"),
        schema_fingerprint: initial.schema_fingerprint.clone(),
    };
    let mut apply = DedicatedApplyConnection::acquire(
        &database.migration_config,
        lock_key,
        Duration::from_secs(2),
    )
    .await
    .expect("dedicated migration connection acquires exclusive lock");
    apply
        .mark_applying(&initial, &target.package_digest)
        .await
        .expect("maintenance is durably committed while lock remains held");
    let pool_for_blocked_record = pool.clone();
    let old_for_blocked_record = initial.clone();
    let blocked_context = alpha.clone();
    let blocked = tokio::spawn(async move {
        let mut client = pool_for_blocked_record
            .get_for_test()
            .await
            .expect("pool get succeeds");
        begin_record_transaction(
            &mut client,
            lock_key,
            Duration::from_millis(100),
            &old_for_blocked_record,
            &blocked_context,
        )
        .await
        .map(|_| ())
    })
    .await
    .expect("blocked record task joins");
    assert!(matches!(
        blocked,
        Err(PostgresKernelError::RegistryUnavailable)
    ));
    database
        .admin
        .batch_execute(&format!(
            "ALTER TABLE {table} OWNER TO \"{}\";\n\
             ALTER TABLE registry_internal.registry_state OWNER TO \"{}\";\n\
             ALTER SCHEMA registry_data OWNER TO \"{}\";\n\
             ALTER SCHEMA registry_internal OWNER TO \"{}\";",
            database.intruder_role.as_str(),
            database.intruder_role.as_str(),
            database.intruder_role.as_str(),
            database.intruder_role.as_str(),
        ))
        .await
        .expect("test administrator can seed coherent ownership drift");
    let owner_drift = apply
        .activate_for_catalog(
            &target,
            &catalog,
            &database.migration_role,
            &database.runtime_role,
        )
        .await;
    assert!(matches!(
        owner_drift,
        Err(PostgresKernelError::CatalogInvariant(_))
    ));
    let maintenance_status: String = database
        .admin
        .query_one(
            "SELECT maintenance_status FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("maintenance state remains readable")
        .get(0);
    assert_eq!(maintenance_status, "applying");
    database
        .admin
        .batch_execute(&format!(
            "ALTER TABLE {table} OWNER TO \"{}\";\n\
             ALTER TABLE registry_internal.registry_state OWNER TO \"{}\";\n\
             ALTER SCHEMA registry_data OWNER TO \"{}\";\n\
             ALTER SCHEMA registry_internal OWNER TO \"{}\";",
            database.migration_role.as_str(),
            database.migration_role.as_str(),
            database.migration_role.as_str(),
            database.migration_role.as_str(),
        ))
        .await
        .expect("test administrator restores exact migration ownership");
    apply
        .activate_for_catalog(
            &target,
            &catalog,
            &database.migration_role,
            &database.runtime_role,
        )
        .await
        .expect("target activates atomically");
    apply
        .release()
        .await
        .expect("exclusive apply lock releases");

    let mut client = pool
        .get_for_test()
        .await
        .expect("pool recovers after activation");
    {
        let old_runtime = begin_record_transaction(
            &mut client,
            lock_key,
            Duration::from_secs(1),
            &initial,
            &alpha,
        )
        .await;
        assert!(matches!(
            old_runtime,
            Err(PostgresKernelError::RegistryUnavailable)
        ));
    }
    let current_runtime = begin_record_transaction(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &target,
        &alpha,
    )
    .await;
    current_runtime
        .expect("runtime loaded with the activated package becomes usable")
        .rollback()
        .await
        .expect("final rollback succeeds");
    drop(client);

    let failed_target = ExpectedRegistryIdentity {
        package_digest: test_package_digest("package-3"),
        activation_id: test_activation_id("package-3"),
        ..target.clone()
    };
    let mut apply = DedicatedApplyConnection::acquire(
        &database.migration_config,
        lock_key,
        Duration::from_secs(2),
    )
    .await
    .expect("second apply obtains the exclusive lock");
    apply
        .mark_applying(&target, &failed_target.package_digest)
        .await
        .expect("second maintenance transition commits");
    apply
        .mark_failed()
        .await
        .expect("failed maintenance is durable");
    apply
        .release()
        .await
        .expect("failed apply releases its lock");
    let mut client = pool
        .get_for_test()
        .await
        .expect("pool is reachable after failed apply");
    {
        let unavailable = begin_record_transaction(
            &mut client,
            lock_key,
            Duration::from_secs(1),
            &target,
            &alpha,
        )
        .await;
        assert!(matches!(
            unavailable,
            Err(PostgresKernelError::RegistryUnavailable)
        ));
    }
    drop(client);

    let mut recovery = DedicatedApplyConnection::acquire(
        &database.migration_config,
        lock_key,
        Duration::from_secs(2),
    )
    .await
    .expect("recovery obtains the exclusive Registry lock");
    recovery
        .activate_for_catalog(
            &failed_target,
            &catalog,
            &database.migration_role,
            &database.runtime_role,
        )
        .await
        .expect("failed maintenance clears only through reconciled activation");
    recovery
        .release()
        .await
        .expect("recovery releases the Registry lock");
    let mut client = pool
        .get_for_test()
        .await
        .expect("pool remains available after recovery");
    begin_record_transaction(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &failed_target,
        &alpha,
    )
    .await
    .expect("reconciled package is record-ready")
    .rollback()
    .await
    .expect("recovery proof rollback succeeds");
    drop(client);

    let crash_lock = DedicatedApplyConnection::acquire(
        &database.migration_config,
        lock_key,
        Duration::from_secs(2),
    )
    .await
    .expect("dedicated apply connection acquires a final lock");
    drop(crash_lock);
    let recovered_lock = DedicatedApplyConnection::acquire(
        &database.migration_config,
        lock_key,
        Duration::from_secs(2),
    )
    .await
    .expect("connection loss releases the session advisory lock");
    recovered_lock
        .release()
        .await
        .expect("recovered apply lock releases cleanly");

    database.cleanup().await;
}

fn compiled_registry() -> registry_breg::CompiledRegistry {
    let source = parse_project_json(br#"{
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{"id":"catalog-proof","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://catalog-proof.example.test","timezone":"UTC"},
        "datasets":{"entries": {}},
        "recordTypes":{"entry": {"primaryDataset":"entries","route":"entries",
            "mutationMode":"mutable","classification":"internal",
            "fields":[
                {"id":"authority","type":"string","minimumLength":1,"maximumLength":64,"required":true,"classification":"internal"},
                {"id":"payload","type":"string","maximumLength":128,"required":true,"classification":"internal"},
                {"id":"valid-from","type":"date","required":true,"classification":"internal"},
                {"id":"valid-to","type":"date","classification":"internal"}
            ],
            "temporal":{"startField":"valid-from","endField":"valid-to"},
            "constraints":[{"type":"temporal-non-overlap","scopeFields":["authority"]}]
        }},
        "accessProfiles":{"operator": {"default":true,"principalClaim":"principal",
            "requiredScopes":["records:write"],"requiredPurposes":["registry-administration"],
            "permissions":{"records":[{"recordType":"entry","operations":["create","get","list","patch"],
                "readableFields":["authority","payload","valid-from","valid-to"],
                "writableFields":["authority","payload","valid-from","valid-to"],
                "rowBoundaries":[{"field":"authority","claim":"authority","operator":"equals"}]}]}
        }}
    }"#).expect("native catalog proof fixture parses");
    compile_project(&source, &[], CompileProfile::Authoring)
        .expect("native catalog proof fixture compiles")
}

fn quote(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

fn claims(registry: &registry_breg::CompiledRegistry, authority: &str) -> ClaimContext {
    ClaimContext::for_compiled(
        registry,
        "entry",
        Some(format!("principal-{authority}")),
        "operator",
        Some("registry-administration".to_owned()),
        vec![RowBoundaryContext::Equals {
            field: "authority".to_owned(),
            value: authority.to_owned(),
        }],
    )
    .expect("test claims match the compiled native profile")
}

async fn assert_pool_context_clean(pool: &registry_breg::postgres::RuntimePool) {
    let client = pool
        .get_for_test()
        .await
        .expect("pool returns a connection");
    let clean: bool = client
        .query_one(
            "SELECT NULLIF(current_setting('registry.principal', true), '') IS NULL
                 AND NULLIF(current_setting('registry.access_profile', true), '') IS NULL
                 AND NULLIF(current_setting('registry.purpose', true), '') IS NULL
                 AND NULLIF(current_setting('registry.row_boundaries', true), '') IS NULL
                 AND NULLIF(current_setting('registry.active_package_revision', true), '') IS NULL",
            &[],
        )
        .await
        .expect("context probe succeeds")
        .get(0);
    assert!(
        clean,
        "transaction-local claims must not survive pool return"
    );
}

async fn sql_error_does_not_leak(
    pool: &registry_breg::postgres::RuntimePool,
    lock_key: RegistryLockKey,
    identity: &ExpectedRegistryIdentity,
    context: &ClaimContext,
) {
    let mut client = pool
        .get_for_test()
        .await
        .expect("pool returns a connection");
    let transaction = begin_record_transaction(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        identity,
        context,
    )
    .await
    .expect("record transaction starts");
    assert!(transaction
        .transaction_for_test()
        .query_one("SELECT 'not-an-integer'::integer", &[])
        .await
        .is_err());
    drop(transaction);
    drop(client);
    assert_pool_context_clean(pool).await;
}

async fn query_cancellation_does_not_leak(
    pool: &registry_breg::postgres::RuntimePool,
    lock_key: RegistryLockKey,
    identity: &ExpectedRegistryIdentity,
    context: &ClaimContext,
) {
    let mut client = pool
        .get_for_test()
        .await
        .expect("pool returns a connection");
    let transaction = begin_record_transaction(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        identity,
        context,
    )
    .await
    .expect("record transaction starts");
    let cancellation = transaction.transaction_for_test().client().cancel_token();
    {
        let query = transaction
            .transaction_for_test()
            .query_one("SELECT pg_sleep(10)", &[]);
        tokio::pin!(query);
        tokio::select! {
            result = &mut query => panic!("sleep query completed before cancellation: {result:?}"),
            () = tokio::time::sleep(Duration::from_millis(25)) => {
                cancellation
                    .cancel_query(tokio_postgres::NoTls)
                    .await
                    .expect("query cancellation reaches the same test server");
            }
        }
        assert!(query.await.is_err(), "cancelled query must fail");
    }
    drop(transaction);
    drop(client);
    assert_pool_context_clean(pool).await;
}

async fn task_cancellation_does_not_leak(
    pool: &registry_breg::postgres::RuntimePool,
    lock_key: RegistryLockKey,
    identity: &ExpectedRegistryIdentity,
    context: &ClaimContext,
) {
    let task_pool = pool.clone();
    let identity = identity.clone();
    let context = context.clone();
    let (ready, started) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut client = task_pool
            .get_for_test()
            .await
            .expect("pool returns a connection");
        let _transaction = begin_record_transaction(
            &mut client,
            lock_key,
            Duration::from_secs(1),
            &identity,
            &context,
        )
        .await
        .expect("record transaction starts");
        ready
            .send(())
            .expect("cancellation proof receiver remains available");
        std::future::pending::<()>().await;
    });
    started
        .await
        .expect("cancellation proof reaches the guarded transaction");
    task.abort();
    let _ = task.await;
    assert_pool_context_clean(pool).await;
}

async fn panic_does_not_leak(
    pool: &registry_breg::postgres::RuntimePool,
    lock_key: RegistryLockKey,
    identity: &ExpectedRegistryIdentity,
    context: &ClaimContext,
) {
    let task_pool = pool.clone();
    let identity = identity.clone();
    let context = context.clone();
    let task = tokio::spawn(async move {
        let mut client = task_pool
            .get_for_test()
            .await
            .expect("pool returns a connection");
        let _transaction = begin_record_transaction(
            &mut client,
            lock_key,
            Duration::from_secs(1),
            &identity,
            &context,
        )
        .await
        .expect("record transaction starts");
        panic!("intentional pool-isolation proof panic");
    });
    assert!(task
        .await
        .expect_err("task intentionally panics")
        .is_panic());
    assert_pool_context_clean(pool).await;
}

async fn forced_disconnect_is_recycled(
    database: &TestDatabase,
    pool: &registry_breg::postgres::RuntimePool,
) {
    let client = pool
        .get_for_test()
        .await
        .expect("pool returns a connection");
    let process_id: i32 = client
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("backend pid is available")
        .get(0);
    database
        .admin
        .execute("SELECT pg_terminate_backend($1)", &[&process_id])
        .await
        .expect("test administrator can terminate the isolated runtime backend");
    drop(client);
    assert_pool_context_clean(pool).await;
}

/// A pooled runtime session names its process and carries the idle-in-transaction
/// bound as a connection-start default, so neither a recycled checkout nor a
/// session-wide `RESET ALL` or `DISCARD ALL` can drop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_sessions_are_named_and_bounded_across_recycling() {
    let database = TestDatabase::create(1).await;
    let pool = database
        .runtime_config
        .clone()
        .with_idle_in_transaction_session_timeout(Duration::from_secs(120))
        .expect("the bound is a positive whole number of milliseconds")
        .build_pool()
        .expect("bounded pool builds");
    let mut backends = Vec::new();
    for reset in ["RESET ALL", "DISCARD ALL"] {
        let client = pool
            .get_for_test()
            .await
            .expect("pool returns a connection");
        client.batch_execute(reset).await.expect("session resets");
        let row = client
            .query_one(
                "SELECT pg_backend_pid(),
                        pg_catalog.current_setting('application_name'),
                        setting,
                        source
                 FROM pg_catalog.pg_settings
                 WHERE name = 'idle_in_transaction_session_timeout'",
                &[],
            )
            .await
            .expect("session settings are readable");
        backends.push(row.get::<_, i32>(0));
        assert_eq!(row.get::<_, String>(1), "breg");
        assert_eq!(row.get::<_, String>(2), "120000");
        assert_eq!(row.get::<_, String>(3), "client");
        drop(client);
    }
    assert_eq!(
        backends[0], backends[1],
        "the second checkout is the recycled first session"
    );
    let unbounded = database
        .runtime_config
        .build_pool()
        .expect("unbounded pool builds");
    let client = unbounded
        .get_for_test()
        .await
        .expect("pool returns a connection");
    let row = client
        .query_one(
            "SELECT pg_catalog.current_setting('application_name'),
                    pg_catalog.current_setting('idle_in_transaction_session_timeout')",
            &[],
        )
        .await
        .expect("session settings are readable");
    assert_eq!(row.get::<_, String>(0), "breg");
    assert_eq!(
        row.get::<_, String>(1),
        "0",
        "only a configuration that asks for the bound carries it"
    );
    drop(client);
    database.cleanup().await;
}

/// The server ends a session left idle inside a transaction. The owner sees an
/// ordinary database failure, nothing it wrote commits, and the pool replaces
/// the terminated session on the next checkout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_in_transaction_bound_rolls_back_and_the_pool_recovers() {
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute(&format!(
            "CREATE TABLE public.idle_probe (id integer NOT NULL);
             GRANT SELECT, INSERT ON public.idle_probe TO \"{}\";",
            database.runtime_role.as_str()
        ))
        .await
        .expect("administrator creates the probe table");
    let pool = database
        .runtime_config
        .clone()
        .with_idle_in_transaction_session_timeout(Duration::from_millis(500))
        .expect("the bound is a positive whole number of milliseconds")
        .build_pool()
        .expect("bounded pool builds");
    let mut client = pool
        .get_for_test()
        .await
        .expect("pool returns a connection");
    let transaction = client.transaction().await.expect("transaction opens");
    transaction
        .execute("INSERT INTO public.idle_probe (id) VALUES (1)", &[])
        .await
        .expect("the write succeeds inside the transaction");
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(
        transaction.commit().await.is_err(),
        "a transaction the server ended cannot commit"
    );
    drop(client);
    let rows: i64 = database
        .admin
        .query_one("SELECT count(*) FROM public.idle_probe", &[])
        .await
        .expect("administrator counts probe rows")
        .get(0);
    assert_eq!(rows, 0, "nothing the idle transaction wrote committed");
    let client = pool
        .get_for_test()
        .await
        .expect("the pool replaces the terminated session");
    client
        .execute("INSERT INTO public.idle_probe (id) VALUES (2)", &[])
        .await
        .expect("the replacement session writes");
    drop(client);
    database.cleanup().await;
}

/// The activation fence acquires `pg_advisory_xact_lock_shared` and then reads
/// `registry_state`. Every guarded transaction must therefore pin
/// `READ COMMITTED` even when the runtime role defaults to `REPEATABLE READ`,
/// so a maintenance or activation update that commits while the fence waits is
/// visible to the post-lock identity check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activation_fence_pins_read_committed_despite_role_default_isolation() {
    let registry = compiled_registry();
    let database = TestDatabase::create(2).await;
    database.provision_policy_roles(&registry).await;
    database
        .admin
        .batch_execute(&format!(
            "CREATE EXTENSION btree_gist;
             ALTER ROLE {} SET default_transaction_isolation = 'repeatable read';",
            quote(database.runtime_role.as_str())
        ))
        .await
        .expect("administrator installs prerequisite and sets repeatable-read role default");
    let (mut migration, migration_task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("migration role installs compiled registry");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: PACKAGE_ID,
            database_id: DATABASE_ID,
            label: "package-1",
        },
    )
    .await
    .expect("migration role initializes registry state");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let context = claims(&registry, "alpha");
    let pool = database
        .runtime_config
        .build_pool()
        .expect("runtime pool builds");

    // 1. Direct isolation check on a guarded transaction that does not lock membership.
    {
        let mut client = pool
            .get_for_test()
            .await
            .expect("pool returns a runtime connection");
        let default_isolation: String = client
            .query_one("SHOW default_transaction_isolation", &[])
            .await
            .expect("role default isolation is readable")
            .get(0);
        assert_eq!(default_isolation, "repeatable read");
        let guarded = begin_record_transaction(
            &mut client,
            lock_key,
            Duration::from_secs(5),
            &identity,
            &context,
        )
        .await
        .expect("guarded record transaction opens");
        let tx_isolation: String = guarded
            .transaction_for_test()
            .query_one("SELECT current_setting('transaction_isolation')", &[])
            .await
            .expect("transaction isolation is readable")
            .get(0);
        assert_eq!(
            tx_isolation, "read committed",
            "activation-fenced transaction must pin READ COMMITTED despite role default"
        );
        guarded.rollback().await.expect("transaction rolls back");
    }

    // 2. Concurrent activation-fence race: hold the exclusive registry lock on
    // the migration connection, start a guarded runtime transaction that blocks
    // on the shared lock, commit a successor activation on the migration
    // connection, and prove the waiting runtime transaction observes the
    // committed successor identity and refuses.
    let migration_tx = migration
        .transaction()
        .await
        .expect("migration transaction starts");
    migration_tx
        .execute("SELECT pg_advisory_xact_lock($1)", &[&lock_key.get()])
        .await
        .expect("migration holds exclusive registry lock");

    let task_pool = pool.clone();
    let task_identity = identity.clone();
    let task_context = context.clone();
    let runtime_task = tokio::spawn(async move {
        let mut client = task_pool
            .get_for_test()
            .await
            .expect("pool returns a runtime connection");
        begin_record_transaction(
            &mut client,
            lock_key,
            Duration::from_secs(5),
            &task_identity,
            &task_context,
        )
        .await
        .map(|_| ())
    });

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let waiting: bool = database
            .admin
            .query_one(
                "SELECT EXISTS (
                     SELECT 1
                       FROM pg_catalog.pg_locks AS lock
                       JOIN pg_catalog.pg_stat_activity AS activity
                         ON activity.pid = lock.pid
                      WHERE lock.locktype = 'advisory'
                        AND NOT lock.granted
                        AND activity.usename = $1
                 )",
                &[&database.runtime_role.as_str()],
            )
            .await
            .expect("lock waiter check succeeds")
            .get(0);
        if waiting {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "runtime transaction never blocked on the shared registry advisory lock"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let successor_activation = test_activation_id("package-2");
    let successor_digest = test_package_digest("package-2");
    migration_tx
        .execute(
            "UPDATE registry_internal.registry_state
                SET active_activation_id = $1::text::uuid,
                    active_package_digest = $2
              WHERE singleton",
            &[&successor_activation, &successor_digest],
        )
        .await
        .expect("migration activates successor package");
    migration_tx
        .commit()
        .await
        .expect("migration commits and releases exclusive advisory lock");

    let outcome = runtime_task
        .await
        .expect("runtime task completes without panicking");
    assert!(
        matches!(outcome, Err(PostgresKernelError::RegistryUnavailable)),
        "post-lock identity check must see committed successor activation instead of stale REPEATABLE READ snapshot: {outcome:?}"
    );

    drop(pool);
    migration_task.abort();
    database.cleanup().await;
}

/// Every activation-fenced transaction pins `TimeZone=UTC` transaction-locally
/// even when the connection has no `-c TimeZone=UTC` startup option and the
/// session runs in a non-UTC time zone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activation_fence_pins_utc_timezone_transaction_locally_without_startup_option() {
    let registry = compiled_registry();
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    database
        .admin
        .batch_execute(&format!(
            "CREATE EXTENSION btree_gist;
             ALTER ROLE {} SET timezone TO 'America/New_York';",
            quote(database.runtime_role.as_str())
        ))
        .await
        .expect("administrator installs prerequisite and sets non-UTC role timezone");
    let (migration, migration_task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("migration role installs compiled registry");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: PACKAGE_ID,
            database_id: DATABASE_ID,
            label: "package-1",
        },
    )
    .await
    .expect("migration role initializes registry state");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let context = claims(&registry, "alpha");
    let pool = database
        .runtime_config
        .build_pool()
        .expect("runtime pool builds");

    let mut client = pool
        .get_for_test()
        .await
        .expect("pool returns a runtime connection");
    let role_timezone: String = client
        .query_one("SHOW TimeZone", &[])
        .await
        .expect("session timezone is readable")
        .get(0);
    assert_eq!(
        role_timezone, "America/New_York",
        "runtime connection startup must not pin TimeZone=UTC"
    );

    client
        .batch_execute("SET TIME ZONE 'Asia/Bangkok'")
        .await
        .expect("session timezone changes explicitly");
    let explicit_timezone: String = client
        .query_one("SHOW TimeZone", &[])
        .await
        .expect("explicit session timezone is readable")
        .get(0);
    assert_eq!(explicit_timezone, "Asia/Bangkok");

    let guarded = begin_record_transaction(
        &mut client,
        lock_key,
        Duration::from_secs(5),
        &identity,
        &context,
    )
    .await
    .expect("guarded record transaction opens");
    let tx_timezone: String = guarded
        .transaction_for_test()
        .query_one("SHOW TimeZone", &[])
        .await
        .expect("transaction timezone is readable")
        .get(0);
    assert_eq!(
        tx_timezone, "UTC",
        "activation-fenced transaction must observe TimeZone=UTC"
    );
    guarded.rollback().await.expect("transaction rolls back");

    let after_timezone: String = client
        .query_one("SHOW TimeZone", &[])
        .await
        .expect("session timezone after rollback is readable")
        .get(0);
    assert_eq!(
        after_timezone, "Asia/Bangkok",
        "transaction-local UTC pin must not alter session timezone after transaction end"
    );

    drop(client);
    drop(pool);
    migration_task.abort();
    database.cleanup().await;
}
