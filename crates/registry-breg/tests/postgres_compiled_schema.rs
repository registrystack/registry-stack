// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "postgres-test")]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::time::Duration;

use postgres_harness::TestDatabase;
use registry_breg::compiler::{compile_project, compile_project_with_assets, CompileProfile};
use registry_breg::contract::{parse_project_json, parse_project_yaml, ModuleAssetSource};
use registry_breg::generated_ddl::PolicyRoleKind;
use registry_breg::package::{
    change_set_to_applicable_migration_plan, compiled_registry_change_set,
    CompiledRegistryChangeClass, CompiledRegistryChangeCode,
};
use registry_breg::postgres::{
    begin_record_transaction_as_role_for_test, catalog_drift_objects,
    initialize_registry_state_for_catalog_test, install_compiled_schema,
    managed_schema_fingerprint, verify_catalog_identity_for_catalog, ClaimContext,
    ExpectedManagedCatalog, RegistryLockKey, RegistryStateTestIdentity, RowBoundaryContext,
};

const RECORD_ALPHA: &str = "00000000-0000-0000-0000-000000000201";
const RECORD_BETA: &str = "00000000-0000-0000-0000-000000000202";
const RECORD_GAMMA: &str = "00000000-0000-0000-0000-000000000205";
const PACKAGE_ID: &str = "compiled-registry";
const DATABASE_ID: &str = "compiled-database";
const PRIOR_REVISION: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compiled_postgres_schema_enforces_context_rls_and_exact_catalog() {
    let registry = compiled_registry();
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the declared prerequisite");
    database.provision_policy_roles(&registry).await;
    let (migration, migration_task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("one product installer applies the exact compiled inventory");
    let catalog = ExpectedManagedCatalog::compiled(&registry);
    let identity = initialize_registry_state_for_catalog_test(
        &migration,
        &database.runtime_role,
        &catalog,
        RegistryStateTestIdentity {
            package_id: PACKAGE_ID,
            database_id: DATABASE_ID,
            label: "compiled-package-1",
        },
    )
    .await
    .expect("compiled catalog binds the active Registry identity");
    verify_catalog_identity_for_catalog(
        &migration,
        &identity,
        &catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the exact installed catalog passes startup verification");

    let entity = &registry.entities()["entry"];
    let table = quote_identifier(&entity.physical_table);
    let tenant = quote_identifier(&entity.fields["tenant"].physical_name);
    let region = quote_identifier(&entity.fields["region"].physical_name);
    let label = quote_identifier(&entity.fields["label"].physical_name);
    let event_table = &registry.entities()["event"].physical_table;
    migration_task.abort();

    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let runtime = pool
        .get_for_test()
        .await
        .expect("runtime connection is available");
    for schema in ["registry_source", "registry_derived", "registry_context"] {
        let usage: bool = runtime
            .query_one(
                "SELECT has_schema_privilege(current_user, $1, 'USAGE')
                    AND NOT has_schema_privilege(current_user, $1, 'CREATE')",
                &[&schema],
            )
            .await
            .expect("runtime schema privilege probe succeeds")
            .get(0);
        assert!(usage, "runtime has only USAGE on {schema}");
    }
    // Neither the login nor the writer's own policy role reaches a row
    // without the claims of a request. The writes and reads below succeed
    // under the same role with them.
    let writer = database.set_policy_role(PolicyRoleKind::Record, "writer");
    for role in ["SELECT 1", writer.as_str()] {
        runtime
            .batch_execute(&format!("BEGIN; {role}"))
            .await
            .expect("the runtime login may switch to its policy role");
        let missing: i64 = runtime
            .query_one(&format!("SELECT count(*) FROM registry_data.{table}"), &[])
            .await
            .expect("missing context is an empty RLS view")
            .get(0);
        assert_eq!(missing, 0, "{role}");
        assert!(
            runtime
                .execute(
                    &format!(
                        "INSERT INTO registry_data.{table} (record_id, {tenant}, {region}, {label})
                         VALUES ($1::text::uuid, $2, $3, $4)"
                    ),
                    &[&RECORD_ALPHA, &"tenant-a", &"north", &"forbidden"],
                )
                .await
                .is_err(),
            "{role}"
        );
        runtime
            .batch_execute("ROLLBACK")
            .await
            .expect("the refused transaction rolls back");
    }
    runtime
        .batch_execute(&format!("BEGIN; {writer}"))
        .await
        .expect("the runtime login may switch to its policy role");
    let privileges = runtime
        .query_one(
            "SELECT has_table_privilege(current_user, $1, 'INSERT'),
                    has_table_privilege(current_user, $1, 'UPDATE')",
            &[&format!("registry_data.{event_table}")],
        )
        .await
        .expect("create-only privilege probe succeeds");
    assert!(privileges.get::<_, bool>(0), "the writer creates events");
    assert!(
        !privileges.get::<_, bool>(1),
        "create-only tables omit UPDATE privilege"
    );
    runtime
        .batch_execute("ROLLBACK")
        .await
        .expect("the privilege probe rolls back");
    drop(runtime);

    let lock_key = RegistryLockKey::derive("compiled-schema-test").expect("lock key is bounded");
    let alpha = context(
        &registry,
        "writer",
        "operations",
        "tenant-a",
        &["north", "south"],
    );
    let beta = context(&registry, "writer", "operations", "tenant-b", &["north"]);
    let reviewer = context(&registry, "reviewer", "review", "tenant-b", &["north"]);
    assert!(ClaimContext::for_compiled(
        &registry,
        "entry",
        Some("principal".to_owned()),
        "writer",
        Some("wrong-purpose".to_owned()),
        boundaries("tenant-a", &["north"]),
    )
    .is_err());

    let mut client = pool
        .get_for_test()
        .await
        .expect("pooled runtime client is available");
    insert_row(
        &mut client,
        lock_key,
        &identity,
        &alpha,
        entity,
        RECORD_ALPHA,
        "tenant-a",
    )
    .await;
    insert_row(
        &mut client,
        lock_key,
        &identity,
        &beta,
        entity,
        RECORD_BETA,
        "tenant-b",
    )
    .await;

    let transaction = begin_record_transaction_as_role_for_test(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &identity,
        &alpha,
    )
    .await
    .expect("exact writer context starts");
    let visible: Vec<String> = transaction
        .transaction_for_test()
        .query(
            &format!("SELECT record_id::text FROM registry_data.{table} ORDER BY record_id"),
            &[],
        )
        .await
        .expect("matching read succeeds")
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(visible, [RECORD_ALPHA]);
    assert!(transaction
        .transaction_for_test()
        .execute(
            &format!(
                "INSERT INTO registry_data.{table} (record_id, {tenant}, {region}, {label})
                 VALUES ('00000000-0000-0000-0000-000000000203', 'tenant-b', 'north', 'denied')"
            ),
            &[],
        )
        .await
        .is_err());
    transaction
        .rollback()
        .await
        .expect("WITH CHECK refusal transaction rolls back");

    let transaction = begin_record_transaction_as_role_for_test(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &identity,
        &alpha,
    )
    .await
    .expect("matching update context starts");
    let updated = transaction
        .transaction_for_test()
        .execute(
            &format!(
                "UPDATE registry_data.{table}
                 SET {label} = 'updated', updated_at = transaction_timestamp()
                 WHERE record_id = $1::text::uuid"
            ),
            &[&RECORD_ALPHA],
        )
        .await
        .expect("matching update succeeds");
    assert_eq!(updated, 1);
    transaction.commit().await.expect("update commits");

    let transaction = begin_record_transaction_as_role_for_test(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &identity,
        &reviewer,
    )
    .await
    .expect("read-only profile context starts");
    assert!(transaction
        .transaction_for_test()
        .execute(
            &format!(
                "INSERT INTO registry_data.{table} (record_id, {tenant}, {region}, {label})
                 VALUES ('00000000-0000-0000-0000-000000000204', 'tenant-b', 'north', 'denied')"
            ),
            &[],
        )
        .await
        .is_err());
    transaction
        .rollback()
        .await
        .expect("wrong-profile INSERT refusal rolls back");

    for denied in [&reviewer, &beta] {
        let transaction = begin_record_transaction_as_role_for_test(
            &mut client,
            lock_key,
            Duration::from_secs(1),
            &identity,
            denied,
        )
        .await
        .expect("complete but nonmatching context starts");
        let count: i64 = transaction
            .transaction_for_test()
            .query_one(
                &format!(
                    "SELECT count(*) FROM registry_data.{table} WHERE record_id = $1::text::uuid"
                ),
                &[&RECORD_ALPHA],
            )
            .await
            .expect("nonmatching context receives an empty view")
            .get(0);
        assert_eq!(count, 0);
        transaction.rollback().await.expect("read proof rolls back");
    }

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
        .expect("pool context probe succeeds")
        .get(0);
    assert!(
        clean,
        "transaction-local generic context is clean after reuse"
    );
    client
        .batch_execute(&format!(
            "BEGIN;
             {};
             SELECT set_config('registry.principal', 'principal', true);
             SELECT set_config('registry.access_profile', 'writer', true);
             SELECT set_config('registry.purpose', 'operations', true);
             SELECT set_config('registry.row_boundaries', '{{malformed', true);",
            database.set_policy_role(PolicyRoleKind::Record, "writer")
        ))
        .await
        .expect("malformed context can be seeded only by the database credential holder");
    assert!(client
        .query_one(&format!("SELECT count(*) FROM registry_data.{table}"), &[])
        .await
        .is_err());
    client
        .batch_execute("ROLLBACK")
        .await
        .expect("malformed context transaction rolls back");
    drop(client);

    assert_catalog_drift_is_rejected(&database, &registry, &catalog, &identity, &table).await;
    database.cleanup().await;

    install_derived_view_fixture().await;
    install_asset_fixture().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn immediate_action_catalog_localizes_its_conditional_internal_index() {
    let registry = compiled_action_registry();
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    let (migration, migration_task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("the Action-bearing Registry installs its exact catalog");
    let catalog = ExpectedManagedCatalog::compiled(&registry);

    assert_eq!(
        catalog_drift_objects(&database.admin, &registry, &catalog)
            .await
            .unwrap(),
        Vec::<String>::new(),
        "an Action-bearing pristine catalog has no named drift"
    );
    database
        .admin
        .batch_execute(
            "BEGIN;
             DROP INDEX registry_internal.registry_immediate_action_results_target_idx",
        )
        .await
        .expect("the test administrator removes the conditional Action index");
    let named_drift = catalog_drift_objects(&database.admin, &registry, &catalog)
        .await
        .unwrap();
    database
        .admin
        .batch_execute("ROLLBACK")
        .await
        .expect("the test administrator restores the conditional Action index");
    assert_eq!(
        named_drift,
        ["registry_internal.registry_immediate_action_results_target_idx".to_owned()]
    );
    assert_eq!(
        catalog_drift_objects(&database.admin, &registry, &catalog)
            .await
            .unwrap(),
        Vec::<String>::new(),
        "the restored Action-bearing catalog has no named drift"
    );

    database
        .admin
        .batch_execute(
            "BEGIN;
             DROP INDEX registry_internal.registry_proposal_input_targets",
        )
        .await
        .expect("the test administrator removes the Proposal input target index");
    let named_drift = catalog_drift_objects(&database.admin, &registry, &catalog)
        .await
        .unwrap();
    database.admin.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(
        named_drift,
        ["registry_internal.registry_proposal_input_targets".to_owned()]
    );

    migration_task.abort();
    database.cleanup().await;
}

/// A revision read finds the Proposal that wrote each revision on its page
/// by target record and revision, so the Proposal results table carries an
/// index in that order, and the managed catalog names it when it is missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proposal_results_catalog_localizes_its_target_revision_index() {
    let registry = compiled_action_registry();
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    let (migration, migration_task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("the Action-bearing Registry installs its exact catalog");
    let catalog = ExpectedManagedCatalog::compiled(&registry);

    let definition: Option<String> = database
        .admin
        .query_opt(
            "SELECT pg_catalog.pg_get_indexdef(c.oid)
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'registry_internal'
               AND c.relname = 'registry_proposal_results_by_target'",
            &[],
        )
        .await
        .expect("the test administrator reads the index catalog")
        .map(|row| row.get(0));
    assert_eq!(
        definition.as_deref(),
        Some(
            "CREATE INDEX registry_proposal_results_by_target \
             ON registry_internal.registry_proposal_results \
             USING btree (target_entity_id, target_record_id, target_revision)"
        ),
        "the Proposal results table is indexed by target record and revision"
    );
    assert_eq!(
        catalog_drift_objects(&database.admin, &registry, &catalog)
            .await
            .unwrap(),
        Vec::<String>::new(),
        "a pristine catalog with the Proposal results index has no named drift"
    );
    database
        .admin
        .batch_execute(
            "BEGIN;
             DROP INDEX registry_internal.registry_proposal_results_by_target",
        )
        .await
        .expect("the test administrator removes the Proposal results index");
    let named_drift = catalog_drift_objects(&database.admin, &registry, &catalog)
        .await
        .unwrap();
    database
        .admin
        .batch_execute("ROLLBACK")
        .await
        .expect("the test administrator restores the Proposal results index");
    assert_eq!(
        named_drift,
        ["registry_internal.registry_proposal_results_by_target".to_owned()]
    );

    migration_task.abort();
    database.cleanup().await;
}

/// The source view is not a barrier view, so the planner flattens it and may
/// evaluate a caller predicate before the lifecycle condition of the view.
/// Row security does not rest on that order: PostgreSQL applies the policies
/// of the table before any predicate that is not leakproof, and every read
/// policy of this entity carries the lifecycle condition itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_view_never_shows_a_predicate_a_record_that_row_security_hides() {
    let registry = compiled_registry();
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs the declared prerequisite");
    database.provision_policy_roles(&registry).await;
    let (migration, migration_task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("one product installer applies the exact compiled inventory");
    let catalog = ExpectedManagedCatalog::compiled(&registry);
    let identity = initialize_registry_state_for_catalog_test(
        &migration,
        &database.runtime_role,
        &catalog,
        RegistryStateTestIdentity {
            package_id: PACKAGE_ID,
            database_id: DATABASE_ID,
            label: "compiled-package-1",
        },
    )
    .await
    .expect("compiled catalog binds the active Registry identity");
    migration_task.abort();

    let entity = &registry.entities()["entry"];
    let table = quote_identifier(&entity.physical_table);
    let view = format!(
        "registry_source.{}",
        quote_identifier(&entity.source_relation.sql_name)
    );
    let options: Vec<String> = database
        .admin
        .query_one(
            "SELECT reloptions FROM pg_catalog.pg_class WHERE oid = $1::text::regclass",
            &[&view],
        )
        .await
        .expect("source view options are readable")
        .get(0);
    assert_eq!(options, ["security_invoker=true"]);

    // The probe is cheaper than any other predicate, so the planner runs it as
    // early as row security allows, and it is not leakproof.
    database
        .admin
        .batch_execute(&format!(
            "CREATE SCHEMA leak_probe;
             CREATE FUNCTION leak_probe.observe(id uuid, hidden uuid[]) RETURNS boolean
                 LANGUAGE plpgsql COST 0.000001 AS $$
                 BEGIN
                     IF id = ANY (hidden) THEN
                         RAISE EXCEPTION 'a hidden record reached the predicate';
                     END IF;
                     RETURN true;
                 END $$;
             GRANT USAGE ON SCHEMA leak_probe TO PUBLIC;
             GRANT EXECUTE ON FUNCTION leak_probe.observe(uuid, uuid[]) TO PUBLIC"
        ))
        .await
        .expect("administrator installs the probe");

    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let mut client = pool
        .get_for_test()
        .await
        .expect("pooled runtime client is available");
    let lock_key = RegistryLockKey::derive("source-view-probe-test").expect("lock key is bounded");
    let alpha = context(&registry, "writer", "operations", "tenant-a", &["north"]);
    let beta = context(&registry, "writer", "operations", "tenant-b", &["north"]);
    for (caller, record_id, tenant) in [
        (&alpha, RECORD_ALPHA, "tenant-a"),
        (&beta, RECORD_BETA, "tenant-b"),
        (&alpha, RECORD_GAMMA, "tenant-a"),
    ] {
        insert_row(
            &mut client,
            lock_key,
            &identity,
            caller,
            entity,
            record_id,
            tenant,
        )
        .await;
    }
    // A tombstoned record inside the caller's own boundary: only the lifecycle
    // condition hides it.
    let tombstoned = database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{table} SET record_lifecycle = 'tombstoned'
                  WHERE record_id = $1::text::uuid"
            ),
            &[&RECORD_GAMMA],
        )
        .await
        .expect("administrator tombstones one record");
    assert_eq!(tombstoned, 1);

    let probe = format!(
        "SELECT id::text FROM {view}
          WHERE leak_probe.observe(id, ARRAY[$1::text::uuid, $2::text::uuid])"
    );
    let transaction = begin_record_transaction_as_role_for_test(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &identity,
        &alpha,
    )
    .await
    .expect("reader context starts");
    let plan: Vec<String> = transaction
        .transaction_for_test()
        .query(&format!("EXPLAIN {probe}"), &[&RECORD_BETA, &RECORD_GAMMA])
        .await
        .expect("the probe query plans")
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert!(
        plan.iter().all(|line| !line.contains("Subquery Scan")),
        "the source view is flattened into the query: {plan:?}"
    );
    let visible: Vec<String> = transaction
        .transaction_for_test()
        .query(&probe, &[&RECORD_BETA, &RECORD_GAMMA])
        .await
        .expect("no hidden record reaches the predicate")
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(visible, [RECORD_ALPHA]);
    // The same probe refuses the record the caller may read, so the proof
    // above does not pass because the predicate went unevaluated.
    let refused = transaction
        .transaction_for_test()
        .query(&probe, &[&RECORD_ALPHA, &RECORD_BETA])
        .await
        .expect_err("the visible record reaches the predicate");
    assert!(
        refused
            .as_db_error()
            .is_some_and(|error| error.message() == "a hidden record reached the predicate"),
        "{refused:?}"
    );
    transaction.rollback().await.expect("probe rolls back");
    drop(client);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn optional_field_additive_upgrade_matches_fresh_catalog_fingerprint_despite_column_ordinals()
{
    let previous = additive_catalog_registry(AdditiveCatalogVariant::Base);
    let candidate = additive_catalog_registry(AdditiveCatalogVariant::OptionalMiddle);

    let change_set = compiled_registry_change_set(&previous, &candidate, PRIOR_REVISION);
    assert_change(
        &change_set,
        CompiledRegistryChangeClass::CompatibleAdditive,
        CompiledRegistryChangeCode::FieldAddedOptional,
    );
    let plan = change_set_to_applicable_migration_plan(&change_set)
        .expect("optional field addition is compiler-applicable");
    let statement_ids = plan
        .statements
        .iter()
        .map(|statement| statement.id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        statement_ids,
        vec![
            "entity.entry.field.middle.column",
            "entity.entry.source-view"
        ]
    );

    let candidate_catalog = ExpectedManagedCatalog::compiled(&candidate);
    let upgraded = TestDatabase::create(1).await;
    upgraded.provision_policy_roles(&previous).await;
    let (upgraded_migration, upgraded_task) = upgraded.connect_migration().await;
    install_compiled_schema(&upgraded_migration, &previous, &upgraded.runtime_role)
        .await
        .expect("previous schema installs");
    for statement in &plan.statements {
        upgraded_migration
            .batch_execute(&statement.sql)
            .await
            .expect("compiler-produced additive statement applies");
    }
    let upgraded_fingerprint = managed_schema_fingerprint(
        &upgraded_migration,
        &upgraded.runtime_role,
        &candidate_catalog,
    )
    .await
    .expect("upgraded candidate catalog is fingerprinted");
    let upgraded_order = physical_field_order(&upgraded_migration, &candidate).await;
    upgraded_task.abort();

    let fresh = TestDatabase::create(1).await;
    fresh.provision_policy_roles(&candidate).await;
    let (fresh_migration, fresh_task) = fresh.connect_migration().await;
    install_compiled_schema(&fresh_migration, &candidate, &fresh.runtime_role)
        .await
        .expect("candidate schema installs cleanly");
    let fresh_fingerprint =
        managed_schema_fingerprint(&fresh_migration, &fresh.runtime_role, &candidate_catalog)
            .await
            .expect("fresh candidate catalog is fingerprinted");
    let fresh_order = physical_field_order(&fresh_migration, &candidate).await;
    fresh_task.abort();

    assert_ne!(
        upgraded_order, fresh_order,
        "the fixture must prove PostgreSQL kept different physical column ordinals"
    );
    assert_eq!(
        upgraded_fingerprint, fresh_fingerprint,
        "semantic managed catalog identity ignores registry_data base-table column ordinals"
    );

    for (variant, class, code) in [
        (
            AdditiveCatalogVariant::ChangedType,
            CompiledRegistryChangeClass::DestructiveOrIrreversible,
            CompiledRegistryChangeCode::FieldTypeChanged,
        ),
        (
            AdditiveCatalogVariant::ChangedNullability,
            CompiledRegistryChangeClass::DestructiveOrIrreversible,
            CompiledRegistryChangeCode::FieldRequirednessChanged,
        ),
    ] {
        let refused = compiled_registry_change_set(
            &previous,
            &additive_catalog_registry(variant),
            PRIOR_REVISION,
        );
        assert_change(&refused, class, code);
        assert!(
            change_set_to_applicable_migration_plan(&refused).is_err(),
            "changed field type or nullability must not become an automatic additive migration"
        );
    }

    upgraded.cleanup().await;
    fresh.cleanup().await;
}

/// A raised `text` limit replaces the inline length check alone: stored
/// rows stay, the higher limit holds, and the field pattern's own check stays
/// in force, so the upgraded catalog matches a fresh install.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn text_length_widening_replaces_the_length_check_and_keeps_existing_rows() {
    let previous = length_catalog_registry(8);
    let candidate = length_catalog_registry(16);
    let change_set = compiled_registry_change_set(&previous, &candidate, PRIOR_REVISION);
    assert_eq!(change_set.changes.len(), 1, "{:?}", change_set.changes);
    assert_change(
        &change_set,
        CompiledRegistryChangeClass::CompatibleAdditive,
        CompiledRegistryChangeCode::FieldLengthWidened,
    );
    let plan = change_set_to_applicable_migration_plan(&change_set)
        .expect("a raised text length limit is compiler-applicable");

    let entity = &candidate.entities()["entry"];
    let table = quote_identifier(&entity.physical_table);
    let note = quote_identifier(&entity.fields["note"].physical_name);
    let insert = format!(
        "INSERT INTO registry_data.{table}
             (record_id, active_package_revision, {note})
         VALUES ($1::text::uuid, 'length-package-1', $2)"
    );

    let upgraded = TestDatabase::create(1).await;
    upgraded.provision_policy_roles(&previous).await;
    let (upgraded_migration, upgraded_task) = upgraded.connect_migration().await;
    install_compiled_schema(&upgraded_migration, &previous, &upgraded.runtime_role)
        .await
        .expect("previous schema installs");
    // The administrator writes below the row policies: this test observes
    // the column constraints alone.
    upgraded
        .admin
        .execute(&insert, &[&RECORD_ALPHA, &"eightchr"])
        .await
        .expect("a value at the previous limit is stored");
    assert!(
        upgraded
            .admin
            .execute(&insert, &[&RECORD_BETA, &"twelve chars"])
            .await
            .is_err(),
        "the previous check refuses a value above its limit"
    );
    for statement in &plan.statements {
        upgraded_migration
            .batch_execute(&statement.sql)
            .await
            .expect("compiler-produced length statement applies");
    }
    upgraded
        .admin
        .execute(&insert, &[&RECORD_BETA, &"twelve chars"])
        .await
        .expect("the replaced check accepts a value under the higher limit");
    for (record, value, reason) in [
        (
            "00000000-0000-0000-0000-000000000203",
            "seventeen chars x",
            "the replaced check still refuses a value above the higher limit",
        ),
        (
            "00000000-0000-0000-0000-000000000204",
            "UPPER",
            "the field pattern's check stays in force",
        ),
    ] {
        assert!(
            upgraded
                .admin
                .execute(&insert, &[&record, &value])
                .await
                .is_err(),
            "{reason}"
        );
    }
    let kept: Vec<(String, String)> = upgraded
        .admin
        .query(
            &format!(
                "SELECT record_id::text, {note} FROM registry_data.{table} ORDER BY record_id"
            ),
            &[],
        )
        .await
        .expect("stored rows are readable")
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        kept,
        [
            (RECORD_ALPHA.to_owned(), "eightchr".to_owned()),
            (RECORD_BETA.to_owned(), "twelve chars".to_owned()),
        ]
    );
    let candidate_catalog = ExpectedManagedCatalog::compiled(&candidate);
    let upgraded_fingerprint = managed_schema_fingerprint(
        &upgraded_migration,
        &upgraded.runtime_role,
        &candidate_catalog,
    )
    .await
    .expect("upgraded candidate catalog is fingerprinted");
    upgraded_task.abort();

    let fresh = TestDatabase::create(1).await;
    fresh.provision_policy_roles(&candidate).await;
    let (fresh_migration, fresh_task) = fresh.connect_migration().await;
    install_compiled_schema(&fresh_migration, &candidate, &fresh.runtime_role)
        .await
        .expect("candidate schema installs cleanly");
    let fresh_fingerprint =
        managed_schema_fingerprint(&fresh_migration, &fresh.runtime_role, &candidate_catalog)
            .await
            .expect("fresh candidate catalog is fingerprinted");
    fresh_task.abort();
    assert_eq!(
        upgraded_fingerprint, fresh_fingerprint,
        "the replaced check keeps the name and definition a fresh install gives it"
    );

    upgraded.cleanup().await;
    fresh.cleanup().await;
}

/// A lowered `string` minimum replaces the inline length check, or drops it
/// when the minimum falls to zero: stored rows stay, the `varchar` bound and
/// the field pattern's own check stay in force, and the upgraded catalog
/// matches a fresh install.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn string_minimum_lowering_replaces_or_drops_the_length_check_and_keeps_existing_rows() {
    for (lowered, short) in [(2, "ab"), (0, "a")] {
        let previous = string_length_catalog_registry(5);
        let candidate = string_length_catalog_registry(lowered);
        let change_set = compiled_registry_change_set(&previous, &candidate, PRIOR_REVISION);
        assert_eq!(change_set.changes.len(), 1, "{:?}", change_set.changes);
        assert_change(
            &change_set,
            CompiledRegistryChangeClass::CompatibleAdditive,
            CompiledRegistryChangeCode::FieldLengthWidened,
        );
        let plan = change_set_to_applicable_migration_plan(&change_set)
            .expect("a lowered string minimum is compiler-applicable");

        let entity = &candidate.entities()["entry"];
        let table = quote_identifier(&entity.physical_table);
        let note = quote_identifier(&entity.fields["note"].physical_name);
        let insert = format!(
            "INSERT INTO registry_data.{table}
                 (record_id, active_package_revision, {note})
             VALUES ($1::text::uuid, 'length-package-1', $2)"
        );

        let upgraded = TestDatabase::create(1).await;
        upgraded.provision_policy_roles(&previous).await;
        let (upgraded_migration, upgraded_task) = upgraded.connect_migration().await;
        install_compiled_schema(&upgraded_migration, &previous, &upgraded.runtime_role)
            .await
            .expect("previous schema installs");
        // The administrator writes below the row policies: this test observes
        // the column constraints alone.
        upgraded
            .admin
            .execute(&insert, &[&RECORD_ALPHA, &"abcde"])
            .await
            .expect("a value at the previous minimum is stored");
        assert!(
            upgraded
                .admin
                .execute(&insert, &[&RECORD_BETA, &short])
                .await
                .is_err(),
            "the previous check refuses a value below its minimum"
        );
        for statement in &plan.statements {
            upgraded_migration
                .batch_execute(&statement.sql)
                .await
                .expect("compiler-produced length statement applies");
        }
        upgraded
            .admin
            .execute(&insert, &[&RECORD_BETA, &short])
            .await
            .expect("the relaxed check accepts a value at the lower minimum");
        let mut refused = vec![
            (
                "00000000-0000-0000-0000-000000000203",
                "seventeen chars x",
                "the varchar bound still refuses a value above maximumLength",
            ),
            (
                "00000000-0000-0000-0000-000000000204",
                "UPPER",
                "the field pattern's check stays in force",
            ),
        ];
        if lowered > 0 {
            refused.push((
                "00000000-0000-0000-0000-000000000205",
                "a",
                "the replaced check still refuses a value below the lower minimum",
            ));
        }
        for (record, value, reason) in refused {
            assert!(
                upgraded
                    .admin
                    .execute(&insert, &[&record, &value])
                    .await
                    .is_err(),
                "{reason}"
            );
        }
        let kept: Vec<(String, String)> = upgraded
            .admin
            .query(
                &format!(
                    "SELECT record_id::text, {note} FROM registry_data.{table} ORDER BY record_id"
                ),
                &[],
            )
            .await
            .expect("stored rows are readable")
            .into_iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        assert_eq!(
            kept,
            [
                (RECORD_ALPHA.to_owned(), "abcde".to_owned()),
                (RECORD_BETA.to_owned(), short.to_owned()),
            ]
        );
        let candidate_catalog = ExpectedManagedCatalog::compiled(&candidate);
        let upgraded_fingerprint = managed_schema_fingerprint(
            &upgraded_migration,
            &upgraded.runtime_role,
            &candidate_catalog,
        )
        .await
        .expect("upgraded candidate catalog is fingerprinted");
        upgraded_task.abort();

        let fresh = TestDatabase::create(1).await;
        fresh.provision_policy_roles(&candidate).await;
        let (fresh_migration, fresh_task) = fresh.connect_migration().await;
        install_compiled_schema(&fresh_migration, &candidate, &fresh.runtime_role)
            .await
            .expect("candidate schema installs cleanly");
        let fresh_fingerprint =
            managed_schema_fingerprint(&fresh_migration, &fresh.runtime_role, &candidate_catalog)
                .await
                .expect("fresh candidate catalog is fingerprinted");
        fresh_task.abort();
        assert_eq!(
            upgraded_fingerprint, fresh_fingerprint,
            "a lowered minimum of {lowered} leaves the catalog a fresh install gives"
        );

        upgraded.cleanup().await;
        fresh.cleanup().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vocabulary_code_addition_replaces_the_check_and_keeps_existing_rows() {
    let previous = vocabulary_catalog_registry(&["open", "closed"]);
    let candidate = vocabulary_catalog_registry(&["open", "closed", "archived"]);
    let change_set = compiled_registry_change_set(&previous, &candidate, PRIOR_REVISION);
    assert_eq!(change_set.changes.len(), 1, "{:?}", change_set.changes);
    assert_change(
        &change_set,
        CompiledRegistryChangeClass::CompatibleAdditive,
        CompiledRegistryChangeCode::FieldVocabularyCodesAdded,
    );
    let plan = change_set_to_applicable_migration_plan(&change_set)
        .expect("vocabulary code addition is compiler-applicable");

    let entity = &candidate.entities()["entry"];
    let table = quote_identifier(&entity.physical_table);
    let status = quote_identifier(&entity.fields["status"].physical_name);
    let kind = quote_identifier(&entity.fields["kind"].physical_name);
    let insert = format!(
        "INSERT INTO registry_data.{table}
             (record_id, active_package_revision, {status}, {kind})
         VALUES ($1::text::uuid, 'vocabulary-package-1', $2, $3)"
    );

    let upgraded = TestDatabase::create(1).await;
    upgraded.provision_policy_roles(&previous).await;
    let (upgraded_migration, upgraded_task) = upgraded.connect_migration().await;
    install_compiled_schema(&upgraded_migration, &previous, &upgraded.runtime_role)
        .await
        .expect("previous schema installs");
    // The administrator writes below the row policies: this test observes
    // the column constraint alone.
    upgraded
        .admin
        .execute(&insert, &[&RECORD_ALPHA, &"closed", &"minor"])
        .await
        .expect("a row holding a previous code is stored");
    assert!(
        upgraded
            .admin
            .execute(&insert, &[&RECORD_BETA, &"archived", &"minor"])
            .await
            .is_err(),
        "the previous check refuses the code the candidate adds"
    );
    for statement in &plan.statements {
        upgraded_migration
            .batch_execute(&statement.sql)
            .await
            .expect("compiler-produced vocabulary statement applies");
    }
    upgraded
        .admin
        .execute(&insert, &[&RECORD_BETA, &"archived", &"minor"])
        .await
        .expect("the replaced check accepts the added code");
    for (record, status_code, kind_code, reason) in [
        (
            "00000000-0000-0000-0000-000000000203",
            "unknown",
            "minor",
            "the replaced check still refuses an undeclared code",
        ),
        (
            "00000000-0000-0000-0000-000000000204",
            "open",
            "archived",
            "the unchanged field keeps its own check",
        ),
    ] {
        assert!(
            upgraded
                .admin
                .execute(&insert, &[&record, &status_code, &kind_code])
                .await
                .is_err(),
            "{reason}"
        );
    }
    let kept: Vec<(String, String)> = upgraded
        .admin
        .query(
            &format!(
                "SELECT record_id::text, {status} FROM registry_data.{table} ORDER BY record_id"
            ),
            &[],
        )
        .await
        .expect("stored rows are readable")
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        kept,
        [
            (RECORD_ALPHA.to_owned(), "closed".to_owned()),
            (RECORD_BETA.to_owned(), "archived".to_owned()),
        ]
    );
    let candidate_catalog = ExpectedManagedCatalog::compiled(&candidate);
    let upgraded_fingerprint = managed_schema_fingerprint(
        &upgraded_migration,
        &upgraded.runtime_role,
        &candidate_catalog,
    )
    .await
    .expect("upgraded candidate catalog is fingerprinted");
    upgraded_task.abort();

    let fresh = TestDatabase::create(1).await;
    fresh.provision_policy_roles(&candidate).await;
    let (fresh_migration, fresh_task) = fresh.connect_migration().await;
    install_compiled_schema(&fresh_migration, &candidate, &fresh.runtime_role)
        .await
        .expect("candidate schema installs cleanly");
    let fresh_fingerprint =
        managed_schema_fingerprint(&fresh_migration, &fresh.runtime_role, &candidate_catalog)
            .await
            .expect("fresh candidate catalog is fingerprinted");
    fresh_task.abort();
    assert_eq!(
        upgraded_fingerprint, fresh_fingerprint,
        "the replaced check keeps the name and definition a fresh install gives it"
    );

    upgraded.cleanup().await;
    fresh.cleanup().await;
}

/// An authored vocabulary constraint is a second single-column `CHECK` on the
/// same column, so widening the field's vocabulary must replace the generated
/// check alone and leave the authored subset in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vocabulary_code_addition_beside_an_authored_vocabulary_constraint() {
    let constraints = serde_json::json!([
        {"id": "status-open-or-closed", "type": "vocabulary", "field": "status",
         "values": ["open", "closed"]}
    ]);
    let previous = vocabulary_catalog_registry_with_constraints(
        &["open", "closed", "held"],
        constraints.clone(),
    );
    let candidate = vocabulary_catalog_registry_with_constraints(
        &["open", "closed", "held", "archived"],
        constraints,
    );
    let change_set = compiled_registry_change_set(&previous, &candidate, PRIOR_REVISION);
    assert_eq!(change_set.changes.len(), 1, "{:?}", change_set.changes);
    assert_change(
        &change_set,
        CompiledRegistryChangeClass::CompatibleAdditive,
        CompiledRegistryChangeCode::FieldVocabularyCodesAdded,
    );
    let plan = change_set_to_applicable_migration_plan(&change_set)
        .expect("vocabulary code addition is compiler-applicable");

    let entity = &candidate.entities()["entry"];
    let table = quote_identifier(&entity.physical_table);
    let status = quote_identifier(&entity.fields["status"].physical_name);
    let kind = quote_identifier(&entity.fields["kind"].physical_name);
    let insert = format!(
        "INSERT INTO registry_data.{table}
             (record_id, active_package_revision, {status}, {kind})
         VALUES ($1::text::uuid, 'vocabulary-package-1', $2, $3)"
    );

    let upgraded = TestDatabase::create(1).await;
    upgraded.provision_policy_roles(&previous).await;
    let (upgraded_migration, upgraded_task) = upgraded.connect_migration().await;
    install_compiled_schema(&upgraded_migration, &previous, &upgraded.runtime_role)
        .await
        .expect("previous schema installs");
    // The administrator writes below the row policies: this test observes
    // the column constraints alone.
    upgraded
        .admin
        .execute(&insert, &[&RECORD_ALPHA, &"closed", &"minor"])
        .await
        .expect("a row inside the authored subset is stored");
    for statement in &plan.statements {
        upgraded_migration
            .batch_execute(&statement.sql)
            .await
            .expect("compiler-produced vocabulary statement applies");
    }
    for (record, status_code, reason) in [
        (
            RECORD_BETA,
            "archived",
            "the authored constraint still refuses the added code outside its subset",
        ),
        (
            "00000000-0000-0000-0000-000000000203",
            "held",
            "the authored constraint still refuses a declared code outside its subset",
        ),
        (
            "00000000-0000-0000-0000-000000000204",
            "unknown",
            "the replaced check still refuses an undeclared code",
        ),
    ] {
        assert!(
            upgraded
                .admin
                .execute(&insert, &[&record, &status_code, &"minor"])
                .await
                .is_err(),
            "{reason}"
        );
    }
    upgraded
        .admin
        .execute(&insert, &[&RECORD_BETA, &"open", &"major"])
        .await
        .expect("a code inside the authored subset is still stored");
    let candidate_catalog = ExpectedManagedCatalog::compiled(&candidate);
    let upgraded_fingerprint = managed_schema_fingerprint(
        &upgraded_migration,
        &upgraded.runtime_role,
        &candidate_catalog,
    )
    .await
    .expect("upgraded candidate catalog is fingerprinted");
    upgraded_task.abort();

    let fresh = TestDatabase::create(1).await;
    fresh.provision_policy_roles(&candidate).await;
    let (fresh_migration, fresh_task) = fresh.connect_migration().await;
    install_compiled_schema(&fresh_migration, &candidate, &fresh.runtime_role)
        .await
        .expect("candidate schema installs cleanly");
    let fresh_fingerprint =
        managed_schema_fingerprint(&fresh_migration, &fresh.runtime_role, &candidate_catalog)
            .await
            .expect("fresh candidate catalog is fingerprinted");
    fresh_task.abort();
    assert_eq!(
        upgraded_fingerprint, fresh_fingerprint,
        "both checks keep the names and definitions a fresh install gives them"
    );

    upgraded.cleanup().await;
    fresh.cleanup().await;
}

async fn install_derived_view_fixture() {
    let registry = derived_registry();
    let database = TestDatabase::create(1).await;
    database.provision_policy_roles(&registry).await;
    let (migration, migration_task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("derived PostgreSQL schema installs");
    let catalog = ExpectedManagedCatalog::compiled(&registry);
    let identity = initialize_registry_state_for_catalog_test(
        &migration,
        &database.runtime_role,
        &catalog,
        RegistryStateTestIdentity {
            package_id: PACKAGE_ID,
            database_id: DATABASE_ID,
            label: "derived-package-1",
        },
    )
    .await
    .expect("derived catalog binds active Registry identity");
    verify_catalog_identity_for_catalog(
        &migration,
        &identity,
        &catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("derived catalog passes exact verification");

    let entity = &registry.entities()["household"];
    let table = quote_identifier(&entity.physical_table);
    let tenant = quote_identifier(&entity.fields["tenant"].physical_name);
    let size = quote_identifier(&entity.fields["size"].physical_name);
    let source_view = quote_identifier(&entity.source_relation.sql_name);
    let derived_view_name = registry
        .ddl()
        .views
        .iter()
        .find(|view| view.id == "entity.household.derived.facts")
        .expect("derived view is in compiled DDL inventory")
        .name
        .clone();
    let derived_view = quote_identifier(&derived_view_name);

    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let lock_key = RegistryLockKey::derive("derived-schema-test").expect("lock key is bounded");
    let claims = ClaimContext::for_compiled(
        &registry,
        "household",
        Some("principal".to_owned()),
        "operator",
        None,
        vec![RowBoundaryContext::Equals {
            field: "tenant".to_owned(),
            value: "north".to_owned(),
        }],
    )
    .expect("derived claims match profile");
    let mut client = pool
        .get_for_test()
        .await
        .expect("runtime connection is available");
    let transaction = begin_record_transaction_as_role_for_test(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &identity,
        &claims,
    )
    .await
    .expect("runtime transaction starts");
    transaction
        .transaction_for_test()
        .execute(
            &format!(
                "INSERT INTO registry_data.{table} (record_id, {tenant}, {size})
                 VALUES ('00000000-0000-4000-8000-000000000301', 'north', 3)"
            ),
            &[],
        )
        .await
        .expect("matching derived seed row is accepted");
    transaction.commit().await.expect("seed commits");

    let transaction = begin_record_transaction_as_role_for_test(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &identity,
        &claims,
    )
    .await
    .expect("read transaction starts");
    transaction
        .transaction_for_test()
        .execute(
            "SELECT set_config('registry.evaluation_date', '2026-08-30', true)",
            &[],
        )
        .await
        .expect("test installs explicit evaluation date");
    let options: String = transaction
        .transaction_for_test()
        .query_one(
            "SELECT COALESCE(array_to_string(reloptions, ','), '')
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'registry_derived' AND c.relname = $1",
            &[&derived_view_name],
        )
        .await
        .expect("derived view options are inspectable")
        .get(0);
    assert!(options.contains("security_invoker=true"));
    assert!(options.contains("security_barrier=true"));
    let row = transaction
        .transaction_for_test()
        .query_one(
            &format!(
                "SELECT pg_typeof(child_count)::text, child_count, observed_on::text
                 FROM registry_derived.{derived_view}"
            ),
            &[],
        )
        .await
        .expect("derived wrapper casts declared output types");
    assert_eq!(row.get::<_, String>(0), "bigint");
    assert_eq!(row.get::<_, i64>(1), 3);
    assert_eq!(row.get::<_, String>(2), "2026-08-30");
    let source_visible: i64 = transaction
        .transaction_for_test()
        .query_one(
            &format!("SELECT count(*) FROM registry_source.{source_view}"),
            &[],
        )
        .await
        .expect("source view remains RLS confined")
        .get(0);
    assert_eq!(source_visible, 1);
    assert!(transaction
        .transaction_for_test()
        .execute(
            &format!("UPDATE registry_derived.{derived_view} SET child_count = 5"),
            &[],
        )
        .await
        .is_err());
    transaction.rollback().await.expect("proof rolls back");

    let null_key_transaction = begin_record_transaction_as_role_for_test(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &identity,
        &claims,
    )
    .await
    .expect("null-key proof transaction starts");
    null_key_transaction
        .transaction_for_test()
        .execute(
            &format!(
                "INSERT INTO registry_data.{table} (record_id, {tenant}, {size})
                 VALUES ('00000000-0000-4000-8000-000000000303', 'north', 0)"
            ),
            &[],
        )
        .await
        .expect("invalid derived-key source row is visible inside the proof transaction");
    null_key_transaction
        .transaction_for_test()
        .execute(
            "SELECT set_config('registry.evaluation_date', '2026-08-30', true)",
            &[],
        )
        .await
        .expect("null-key proof installs explicit evaluation date");
    assert!(null_key_transaction
        .transaction_for_test()
        .query(
            &format!("SELECT * FROM registry_derived.{derived_view}"),
            &[]
        )
        .await
        .is_err());
    null_key_transaction
        .rollback()
        .await
        .expect("null-key source row rolls back");

    let duplicate_transaction = begin_record_transaction_as_role_for_test(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &identity,
        &claims,
    )
    .await
    .expect("duplicate-key seed transaction starts");
    duplicate_transaction
        .transaction_for_test()
        .execute(
            &format!(
                "INSERT INTO registry_data.{table} (record_id, {tenant}, {size})
                 VALUES ('00000000-0000-4000-8000-000000000302', 'north', 4)"
            ),
            &[],
        )
        .await
        .expect("second matching source row is accepted");
    duplicate_transaction
        .commit()
        .await
        .expect("duplicate-key seed commits");

    let duplicate_read = begin_record_transaction_as_role_for_test(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &identity,
        &claims,
    )
    .await
    .expect("duplicate-key read transaction starts");
    duplicate_read
        .transaction_for_test()
        .execute(
            "SELECT set_config('registry.evaluation_date', '2026-08-30', true)",
            &[],
        )
        .await
        .expect("duplicate-key proof installs explicit evaluation date");
    assert!(duplicate_read
        .transaction_for_test()
        .query(
            &format!("SELECT * FROM registry_derived.{derived_view}"),
            &[]
        )
        .await
        .is_err());
    duplicate_read
        .rollback()
        .await
        .expect("duplicate-key refusal rolls back");

    let denied_claims = ClaimContext::for_compiled(
        &registry,
        "household",
        Some("principal".to_owned()),
        "operator",
        None,
        vec![RowBoundaryContext::Equals {
            field: "tenant".to_owned(),
            value: "south".to_owned(),
        }],
    )
    .expect("denied derived claims match profile shape");
    let denied_transaction = begin_record_transaction_as_role_for_test(
        &mut client,
        lock_key,
        Duration::from_secs(1),
        &identity,
        &denied_claims,
    )
    .await
    .expect("denied read transaction starts");
    denied_transaction
        .transaction_for_test()
        .execute(
            "SELECT set_config('registry.evaluation_date', '2026-08-30', true)",
            &[],
        )
        .await
        .expect("test installs explicit evaluation date for denied read");
    let source_denied: i64 = denied_transaction
        .transaction_for_test()
        .query_one(
            &format!("SELECT count(*) FROM registry_source.{source_view}"),
            &[],
        )
        .await
        .expect("source view can be queried through denied RLS")
        .get(0);
    let derived_denied: i64 = denied_transaction
        .transaction_for_test()
        .query_one(
            &format!("SELECT count(*) FROM registry_derived.{derived_view}"),
            &[],
        )
        .await
        .expect("derived view can be queried through denied RLS")
        .get(0);
    assert_eq!(source_denied, 0);
    assert_eq!(derived_denied, 0);
    denied_transaction
        .rollback()
        .await
        .expect("denied proof rolls back");
    migration_task.abort();
    database.cleanup().await;
}

async fn insert_row(
    client: &mut deadpool_postgres::Client,
    lock_key: RegistryLockKey,
    identity: &registry_breg::postgres::ExpectedRegistryIdentity,
    context: &ClaimContext,
    entity: &registry_breg::model::CompiledEntity,
    record_id: &str,
    tenant_value: &str,
) {
    let table = quote_identifier(&entity.physical_table);
    let tenant = quote_identifier(&entity.fields["tenant"].physical_name);
    let region = quote_identifier(&entity.fields["region"].physical_name);
    let label = quote_identifier(&entity.fields["label"].physical_name);
    let transaction = begin_record_transaction_as_role_for_test(
        client,
        lock_key,
        Duration::from_secs(1),
        identity,
        context,
    )
    .await
    .expect("complete context starts an insert transaction");
    transaction
        .transaction_for_test()
        .execute(
            &format!(
                "INSERT INTO registry_data.{table} (record_id, {tenant}, {region}, {label})
                 VALUES ($1::text::uuid, $2, $3, $4)"
            ),
            &[&record_id, &tenant_value, &"north", &record_id],
        )
        .await
        .expect("matching INSERT policy permits the row");
    transaction.commit().await.expect("insert commits");
}

async fn assert_catalog_drift_is_rejected(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    catalog: &ExpectedManagedCatalog,
    identity: &registry_breg::postgres::ExpectedRegistryIdentity,
    table: &str,
) {
    let (migration, task) = database.connect_migration().await;
    assert_eq!(
        catalog_drift_objects(&database.admin, registry, catalog)
            .await
            .unwrap(),
        Vec::<String>::new(),
        "a pristine installed catalog has no named drift"
    );
    database
        .admin
        .batch_execute(&format!("GRANT SELECT ON registry_data.{table} TO PUBLIC"))
        .await
        .expect("test administrator introduces PUBLIC grant drift");
    assert!(verify_catalog_identity_for_catalog(
        &migration,
        identity,
        catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .is_err());
    database
        .admin
        .batch_execute(&format!(
            "REVOKE SELECT ON registry_data.{table} FROM PUBLIC;
             CREATE POLICY registry_unexpected_policy ON registry_data.{table} FOR SELECT USING (true)"
        ))
        .await
        .expect("test administrator introduces policy drift");
    assert!(verify_catalog_identity_for_catalog(
        &migration,
        identity,
        catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .is_err());
    database
        .admin
        .batch_execute(&format!(
            "DROP POLICY registry_unexpected_policy ON registry_data.{table};
             CREATE TABLE registry_data.registry_unexpected_table (id integer, credential text);
             INSERT INTO registry_data.registry_unexpected_table VALUES (1, 'catalog-value-canary')"
        ))
        .await
        .expect("test administrator introduces table drift");
    let named_drift = catalog_drift_objects(&database.admin, registry, catalog)
        .await
        .unwrap();
    assert_eq!(
        named_drift,
        ["registry_data.registry_unexpected_table".to_owned()]
    );
    assert!(!format!("{named_drift:?}").contains("catalog-value-canary"));
    assert!(verify_catalog_identity_for_catalog(
        &migration,
        identity,
        catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .is_err());
    database
        .admin
        .batch_execute(&format!(
            "DROP TABLE registry_data.registry_unexpected_table;
             ALTER TABLE registry_data.{table} OWNER TO \"{}\"",
            database.intruder_role.as_str(),
        ))
        .await
        .expect("test administrator introduces owner drift");
    assert!(verify_catalog_identity_for_catalog(
        &migration,
        identity,
        catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .is_err());
    database
        .admin
        .batch_execute(&format!(
            "ALTER TABLE registry_data.{table} OWNER TO \"{}\"",
            database.migration_role.as_str(),
        ))
        .await
        .expect("test administrator restores owner");

    database
        .admin
        .batch_execute(&format!(
            "CREATE FUNCTION registry_internal.registry_unexpected_trigger()
                 RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
             CREATE TRIGGER registry_unexpected_trigger
                 BEFORE INSERT ON registry_data.{table}
                 FOR EACH ROW EXECUTE FUNCTION registry_internal.registry_unexpected_trigger()"
        ))
        .await
        .expect("test administrator introduces trigger and routine drift");
    assert_eq!(
        catalog_drift_objects(&database.admin, registry, catalog)
            .await
            .unwrap(),
        ["registry_internal.registry_unexpected_trigger()".to_owned()]
    );
    assert!(verify_catalog_identity_for_catalog(
        &migration,
        identity,
        catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .is_err());
    database
        .admin
        .batch_execute(&format!(
            "DROP TRIGGER registry_unexpected_trigger ON registry_data.{table}"
        ))
        .await
        .expect("test administrator removes trigger drift");
    assert!(verify_catalog_identity_for_catalog(
        &migration,
        identity,
        catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .is_err());
    database
        .admin
        .batch_execute("DROP FUNCTION registry_internal.registry_unexpected_trigger()")
        .await
        .expect("test administrator removes routine drift");

    database
        .admin
        .batch_execute(&format!(
            "CREATE RULE registry_unexpected_rule AS
                 ON UPDATE TO registry_data.{table} DO ALSO NOTHING"
        ))
        .await
        .expect("test administrator introduces rewrite-rule drift");
    assert!(verify_catalog_identity_for_catalog(
        &migration,
        identity,
        catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .is_err());
    database
        .admin
        .batch_execute(&format!(
            "DROP RULE registry_unexpected_rule ON registry_data.{table}"
        ))
        .await
        .expect("test administrator removes rewrite-rule drift");

    database
        .admin
        .batch_execute("CREATE VIEW registry_data.registry_unexpected_view AS SELECT 1 AS value")
        .await
        .expect("test administrator introduces unsupported relation drift");
    assert!(verify_catalog_identity_for_catalog(
        &migration,
        identity,
        catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .is_err());
    database
        .admin
        .batch_execute("DROP VIEW registry_data.registry_unexpected_view")
        .await
        .expect("test administrator removes unsupported relation drift");

    database
        .admin
        .batch_execute(&format!(
            "CREATE PUBLICATION registry_unexpected_publication FOR TABLE registry_data.{table}"
        ))
        .await
        .expect("test PostgreSQL supports table publication drift");
    assert!(verify_catalog_identity_for_catalog(
        &migration,
        identity,
        catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .is_err());
    database
        .admin
        .batch_execute("DROP PUBLICATION registry_unexpected_publication")
        .await
        .expect("test administrator removes publication drift");

    database
        .admin
        .batch_execute(&format!(
            "GRANT UPDATE (event_id) ON registry_internal.registry_outbox TO \"{}\"",
            database.runtime_role.as_str(),
        ))
        .await
        .expect("test administrator introduces hidden outbox column grant drift");
    assert!(verify_catalog_identity_for_catalog(
        &migration,
        identity,
        catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .is_err());
    assert!(
        managed_schema_fingerprint(&migration, &database.runtime_role, catalog)
            .await
            .is_err(),
        "managed schema fingerprint refuses unexpected column-level runtime grants"
    );
    database
        .admin
        .batch_execute(&format!(
            "REVOKE UPDATE (event_id) ON registry_internal.registry_outbox FROM \"{}\"",
            database.runtime_role.as_str(),
        ))
        .await
        .expect("test administrator removes hidden outbox column grant drift");

    database
        .admin
        .batch_execute(&format!(
            "CREATE INDEX registry_unexpected_index ON registry_data.{table} (record_id)"
        ))
        .await
        .expect("test administrator adds an index");
    assert_eq!(
        catalog_drift_objects(&database.admin, registry, catalog)
            .await
            .unwrap(),
        ["registry_data.registry_unexpected_index".to_owned()]
    );
    database
        .admin
        .batch_execute("DROP INDEX registry_data.registry_unexpected_index")
        .await
        .expect("test administrator removes the added index");

    for index in [
        "registry_internal.registry_subject_access_log_expiry",
        "registry_internal.registry_action_evidence_uses_expiry",
        "registry_internal.registry_proposal_evidence_uses_expiry",
    ] {
        database
            .admin
            .batch_execute(&format!("BEGIN; DROP INDEX {index}"))
            .await
            .expect("test administrator removes a managed internal index");
        let named_drift = catalog_drift_objects(&database.admin, registry, catalog)
            .await
            .unwrap();
        database
            .admin
            .batch_execute("ROLLBACK")
            .await
            .expect("test administrator restores the managed internal index");
        assert_eq!(named_drift, [index.to_owned()]);
        assert_eq!(
            catalog_drift_objects(&database.admin, registry, catalog)
                .await
                .unwrap(),
            Vec::<String>::new(),
            "the restored catalog has no named drift"
        );
    }

    database
        .admin
        .batch_execute(
            "CREATE INDEX registry_subject_access_log_unexpected
                 ON registry_internal.registry_subject_access_log (event_id)",
        )
        .await
        .expect("test administrator adds an internal index");
    assert_eq!(
        catalog_drift_objects(&database.admin, registry, catalog)
            .await
            .unwrap(),
        ["registry_internal.registry_subject_access_log_unexpected".to_owned()]
    );
    database
        .admin
        .batch_execute("DROP INDEX registry_internal.registry_subject_access_log_unexpected")
        .await
        .expect("test administrator removes the added internal index");
    assert_eq!(
        catalog_drift_objects(&database.admin, registry, catalog)
            .await
            .unwrap(),
        Vec::<String>::new(),
        "the restored catalog has no named drift"
    );

    let required_column = &registry.entities()["entry"].fields["label"].physical_name;
    database
        .admin
        .batch_execute(&format!(
            "ALTER TABLE registry_data.{table} ALTER COLUMN {required_column} DROP NOT NULL"
        ))
        .await
        .expect("test administrator removes requiredness");
    assert_eq!(
        catalog_drift_objects(&database.admin, registry, catalog)
            .await
            .unwrap(),
        [format!(
            "registry_data.{}.{required_column}",
            registry.entities()["entry"].physical_table
        )]
    );
    database
        .admin
        .batch_execute(&format!(
            "ALTER TABLE registry_data.{table} ALTER COLUMN {required_column} SET NOT NULL"
        ))
        .await
        .expect("test administrator restores requiredness");

    // A deleted required column is drift by the same name as a nullable one.
    // The source view depends on the column, so the drop cascades to it. The
    // drop runs in a transaction rolled back afterwards, so the catalog
    // returns exactly as installed.
    database
        .admin
        .batch_execute(&format!(
            "BEGIN;
             ALTER TABLE registry_data.{table} DROP COLUMN {required_column} CASCADE"
        ))
        .await
        .expect("test administrator deletes a required column");
    let named_drift = catalog_drift_objects(&database.admin, registry, catalog)
        .await
        .unwrap();
    database
        .admin
        .batch_execute("ROLLBACK")
        .await
        .expect("test administrator restores the deleted column");
    assert!(
        named_drift.contains(&format!(
            "registry_data.{}.{required_column}",
            registry.entities()["entry"].physical_table
        )),
        "{named_drift:?}"
    );

    // A deleted table is named once, not once more for each required
    // column it held, so its columns do not crowd the bounded inventory.
    database
        .admin
        .batch_execute(&format!(
            "BEGIN;
             DROP TABLE registry_data.{table} CASCADE"
        ))
        .await
        .expect("test administrator deletes a managed table");
    let named_drift = catalog_drift_objects(&database.admin, registry, catalog)
        .await
        .unwrap();
    database
        .admin
        .batch_execute("ROLLBACK")
        .await
        .expect("test administrator restores the deleted table");
    let entry = &registry.entities()["entry"];
    let deleted_table = format!("registry_data.{}", entry.physical_table);
    assert!(named_drift.contains(&deleted_table), "{named_drift:?}");
    for field in entry.fields.values().filter(|field| field.required) {
        assert!(
            !named_drift.contains(&format!("{deleted_table}.{}", field.physical_name)),
            "{named_drift:?}"
        );
    }

    database
        .admin
        .batch_execute(
            "BEGIN;
             DROP SCHEMA registry_data CASCADE",
        )
        .await
        .expect("test administrator deletes a managed schema");
    let named_drift = catalog_drift_objects(&database.admin, registry, catalog)
        .await
        .unwrap();
    database
        .admin
        .batch_execute("ROLLBACK")
        .await
        .expect("test administrator restores the deleted schema");
    assert!(
        named_drift.contains(&"registry_data".to_owned()),
        "{named_drift:?}"
    );
    assert!(
        !named_drift
            .iter()
            .any(|name| name.starts_with("registry_data.")),
        "{named_drift:?}"
    );

    let unique: tokio_postgres::Row = database
        .admin
        .query_one(
            "SELECT c.conname, pg_catalog.pg_get_constraintdef(c.oid, false)
         FROM pg_catalog.pg_constraint c
         JOIN pg_catalog.pg_class t ON t.oid = c.conrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
         WHERE n.nspname = 'registry_data' AND t.relname = $1 AND c.contype = 'u'
         ORDER BY c.conname LIMIT 1",
            &[&table.trim_matches('"')],
        )
        .await
        .expect("compiled fixture has a unique constraint");
    let unique_name: String = unique.get(0);
    let unique_definition: String = unique.get(1);
    database
        .admin
        .batch_execute(&format!(
            "ALTER TABLE registry_data.{table} DROP CONSTRAINT \"{unique_name}\""
        ))
        .await
        .expect("test administrator removes uniqueness");
    assert_eq!(
        catalog_drift_objects(&database.admin, registry, catalog)
            .await
            .unwrap(),
        [format!(
            "registry_data.{}.{}",
            table.trim_matches('"'),
            unique_name
        )]
    );
    database
        .admin
        .batch_execute(&format!(
        "ALTER TABLE registry_data.{table} ADD CONSTRAINT \"{unique_name}\" {unique_definition}"
    ))
        .await
        .expect("test administrator restores uniqueness");

    verify_catalog_identity_for_catalog(
        &migration,
        identity,
        catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("restored exact catalog verifies");
    task.abort();
}

async fn install_asset_fixture() {
    let project = parse_project_yaml(include_bytes!(
        "../../../products/breg/acceptance/asset-site-placement/registry.yaml"
    ))
    .expect("actual asset fixture parses");
    let registry = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("actual asset fixture compiles");
    assert!(registry.ddl().requires_btree_gist);
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("asset database receives btree_gist");
    database.provision_policy_roles(&registry).await;
    let (migration, task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("actual fixture DDL installs without production fixture types");
    let catalog = ExpectedManagedCatalog::compiled(&registry);
    let identity = initialize_registry_state_for_catalog_test(
        &migration,
        &database.runtime_role,
        &catalog,
        RegistryStateTestIdentity {
            package_id: PACKAGE_ID,
            database_id: DATABASE_ID,
            label: "asset-package-1",
        },
    )
    .await
    .expect("actual fixture catalog is fingerprinted");
    verify_catalog_identity_for_catalog(
        &migration,
        &identity,
        &catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("actual fixture passes exact catalog startup");
    task.abort();
    database.cleanup().await;
}

fn context(
    registry: &registry_breg::CompiledRegistry,
    profile: &str,
    purpose: &str,
    tenant: &str,
    regions: &[&str],
) -> ClaimContext {
    ClaimContext::for_compiled(
        registry,
        "entry",
        Some("verified-principal".to_owned()),
        profile,
        Some(purpose.to_owned()),
        boundaries(tenant, regions),
    )
    .expect("test context exactly matches the compiled profile")
}

fn boundaries(tenant: &str, regions: &[&str]) -> Vec<RowBoundaryContext> {
    vec![
        RowBoundaryContext::Equals {
            field: "tenant".to_owned(),
            value: tenant.to_owned(),
        },
        RowBoundaryContext::In {
            field: "region".to_owned(),
            values: regions.iter().map(|value| (*value).to_owned()).collect(),
        },
    ]
}

fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn assert_change(
    change_set: &registry_breg::package::CompiledRegistryChangeSet,
    class: CompiledRegistryChangeClass,
    code: CompiledRegistryChangeCode,
) {
    assert!(
        change_set
            .changes
            .iter()
            .any(|change| change.class == class && change.code == code),
        "expected {class:?}/{code:?} in {:?}",
        change_set.changes
    );
}

async fn physical_field_order(
    client: &impl tokio_postgres::GenericClient,
    registry: &registry_breg::CompiledRegistry,
) -> Vec<String> {
    let entity = &registry.entities()["entry"];
    let physical_table = &entity.physical_table;
    let physical_fields = ["alpha", "middle", "omega"]
        .map(|field| entity.fields[field].physical_name.clone())
        .to_vec();
    client
        .query(
            "SELECT a.attname
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             JOIN pg_catalog.pg_attribute a
               ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
             WHERE n.nspname = 'registry_data'
               AND c.relname = $1
               AND a.attname = ANY($2::text[])
             ORDER BY a.attnum",
            &[physical_table, &physical_fields],
        )
        .await
        .expect("physical data-table field order is inspectable")
        .into_iter()
        .map(|row| row.get(0))
        .collect()
}

#[derive(Clone, Copy)]
enum AdditiveCatalogVariant {
    Base,
    OptionalMiddle,
    ChangedType,
    ChangedNullability,
}

fn additive_catalog_registry(variant: AdditiveCatalogVariant) -> registry_breg::CompiledRegistry {
    let mut fields = match variant {
        AdditiveCatalogVariant::ChangedType => vec![serde_json::json!({
            "id": "alpha",
            "type": "int64",
            "required": true,
            "classification": "internal"
        })],
        AdditiveCatalogVariant::ChangedNullability => vec![serde_json::json!({
            "id": "alpha",
            "type": "string",
            "minimumLength": 1,
            "maximumLength": 32,
            "classification": "internal"
        })],
        _ => vec![serde_json::json!({
            "id": "alpha",
            "type": "string",
            "minimumLength": 1,
            "maximumLength": 32,
            "required": true,
            "classification": "internal"
        })],
    };
    fields.push(serde_json::json!({
        "id": "omega",
        "type": "string",
        "minimumLength": 1,
        "maximumLength": 32,
        "required": true,
        "classification": "internal"
    }));
    if matches!(variant, AdditiveCatalogVariant::OptionalMiddle) {
        fields.push(serde_json::json!({
            "id": "middle",
            "type": "string",
            "minimumLength": 1,
            "maximumLength": 32,
            "classification": "internal"
        }));
    }
    let writable_fields = vec!["alpha", "omega"];
    let project = serde_json::json!({"datasets":{"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "additive-catalog",
            "version": "1",
            "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"
        },
        "recordTypes": {"entry": {
            "primaryDataset": "test-dataset",
            "route": "entries",
            "mutationMode": "mutable",
            "fields": fields
        }},
        "accessProfiles": {"writer": {
            "default": true,
            "principalClaim": "registry_principal",
            "requiredScopes": ["records:write"],
            "permissions": {"records": [{
                "recordType": "entry",
                "operations": ["create", "get", "list", "patch"],
                "readableFields": writable_fields,
                "writableFields": writable_fields,
              "rowBoundaries": "unrestricted"
            }]}
        }}
    });
    let project_bytes = serde_json::to_vec(&project).expect("fixture serializes");
    let project = parse_project_json(&project_bytes).expect("additive catalog fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("additive catalog fixture compiles")
}

/// A plain registry with two vocabulary-code fields. Only the `status`
/// vocabulary varies, so a migration that touched `kind` would show.
/// One required `text` field with a pattern, bounded by `max_length`.
fn length_catalog_registry(max_length: u32) -> registry_breg::CompiledRegistry {
    let project = serde_json::json!({"datasets":{"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "length-catalog",
            "version": "1",
            "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"
        },
        "recordTypes": {"entry": {
            "primaryDataset": "test-dataset",
            "route": "entries",
            "mutationMode": "mutable",
            "fields": [
                {"id": "note", "type": "text", "maximumLength": max_length, "pattern": "^[a-z ]*$",
                 "required": true, "classification": "internal"}
            ]
        }},
        "accessProfiles": {"writer": {
            "default": true,
            "principalClaim": "registry_principal",
            "requiredScopes": ["records:write"],
            "permissions": {"records": [{
                "recordType": "entry",
                "operations": ["create", "get", "list", "patch"],
                "readableFields": ["note"],
                "writableFields": ["note"],
                "rowBoundaries": "unrestricted"
            }]}
        }}
    });
    let project_bytes = serde_json::to_vec(&project).expect("fixture serializes");
    let project = parse_project_json(&project_bytes).expect("length catalog fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("length catalog fixture compiles")
}

fn string_length_catalog_registry(min_length: u32) -> registry_breg::CompiledRegistry {
    let project = serde_json::json!({"datasets":{"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "length-catalog",
            "version": "1",
            "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"
        },
        "recordTypes": {"entry": {
            "primaryDataset": "test-dataset",
            "route": "entries",
            "mutationMode": "mutable",
            "fields": [
                {"id": "note", "type": "string", "minimumLength": min_length, "maximumLength": 16,
                 "pattern": "^[a-z ]*$", "required": true, "classification": "internal"}
            ]
        }},
        "accessProfiles": {"writer": {
            "default": true,
            "principalClaim": "registry_principal",
            "requiredScopes": ["records:write"],
            "permissions": {"records": [{
                "recordType": "entry",
                "operations": ["create", "get", "list", "patch"],
                "readableFields": ["note"],
                "writableFields": ["note"],
                "rowBoundaries": "unrestricted"
            }]}
        }}
    });
    let project_bytes = serde_json::to_vec(&project).expect("fixture serializes");
    let project = parse_project_json(&project_bytes).expect("string length fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("string length fixture compiles")
}

fn vocabulary_catalog_registry(status_values: &[&str]) -> registry_breg::CompiledRegistry {
    vocabulary_catalog_registry_with_constraints(status_values, serde_json::json!([]))
}

/// The vocabulary catalog registry with authored entity constraints on `entry`.
fn vocabulary_catalog_registry_with_constraints(
    status_values: &[&str],
    constraints: serde_json::Value,
) -> registry_breg::CompiledRegistry {
    let project = serde_json::json!({"datasets":{"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "vocabulary-catalog",
            "version": "1",
            "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"
        },
        "vocabularies": {"status": {"values": status_values}, "kind": {"values": ["minor", "major"]}},
        "recordTypes": {"entry": {
            "primaryDataset": "test-dataset",
            "route": "entries",
            "mutationMode": "mutable",
            "fields": [
                {"id": "status", "type": "vocabulary-code", "vocabulary": "status",
                 "required": true, "classification": "internal"},
                {"id": "kind", "type": "vocabulary-code", "vocabulary": "kind",
                 "required": true, "classification": "internal"}
            ],
            "constraints": constraints
        }},
        "accessProfiles": {"writer": {
            "default": true,
            "principalClaim": "registry_principal",
            "requiredScopes": ["records:write"],
            "permissions": {"records": [{
                "recordType": "entry",
                "operations": ["create", "get", "list", "patch"],
                "readableFields": ["status", "kind"],
                "writableFields": ["status", "kind"],
                "rowBoundaries": "unrestricted"
            }]}
        }}
    });
    let project_bytes = serde_json::to_vec(&project).expect("fixture serializes");
    let project = parse_project_json(&project_bytes).expect("vocabulary catalog fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("vocabulary catalog fixture compiles")
}

fn compiled_registry() -> registry_breg::CompiledRegistry {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"compiled-postgres","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{
            "entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable",
              "fields":[
                {"id":"tenant","type":"string","minimumLength":1,"maximumLength":64,"required":true,"classification":"internal"},
                {"id":"region","type":"string","minimumLength":1,"maximumLength":64,"required":true,"classification":"internal"},
                {"id":"label","type":"string","minimumLength":1,"maximumLength":128,"required":true,"classification":"internal"}
              ],
              "constraints":[{"type":"unique","fields":["tenant","region","label"]}]
            },
            "event": {"primaryDataset":"test-dataset","route":"events","mutationMode":"create-only",
              "fields":[
                {"id":"tenant","type":"string","minimumLength":1,"maximumLength":64,"required":true,"classification":"internal"}
              ]
            }
          },
          "accessProfiles":{
            "writer": {"default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],
              "requiredPurposes":["operations"],
              "permissions":{
                "records":[
                  {
                    "recordType":"entry","operations":["create","get","list","patch"],
                    "readableFields":["tenant","region","label"],
                    "writableFields":["tenant","region","label"],
                    "rowBoundaries":[
                      {"field":"tenant","claim":"tenant_claim","operator":"equals"},
                      {"field":"region","claim":"region_claim","operator":"in"}
                    ]
                  },
                  {
                    "recordType":"event","operations":["create","get","list"],
                    "readableFields":["tenant"],"writableFields":["tenant"],
                    "rowBoundaries": "unrestricted"
                  }
                ]
              }
            },
            "reviewer": {"principalClaim":"registry_principal","requiredScopes":"unrestricted",
              "requiredPurposes":["review"],
              "permissions":{"records":[{
                "recordType":"entry","operations":["get","list"],
                "readableFields":["tenant","region","label"],
                "rowBoundaries":[
                  {"field":"tenant","claim":"tenant_claim","operator":"equals"},
                  {"field":"region","claim":"region_claim","operator":"in"}
                ]
              }]}
            }
          }
        }"#,
    )
    .expect("compiled PostgreSQL fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("compiled PostgreSQL fixture compiles")
}

fn compiled_action_registry() -> registry_breg::CompiledRegistry {
    let project = serde_json::json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "compiled-action-postgres",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://authoring.example.test"
        },
        "datasets": {"test-dataset": {}},
        "recordTypes": {"entry": {
            "primaryDataset": "test-dataset",
            "route": "entries",
            "mutationMode": "mutable",
            "fields": [{
                "id": "label",
                "type": "string",
                "maximumLength": 128,
                "required": true,
                "classification": "internal"
            }]
        }},
        "actions": {"relabel-entry": {
            "execution": {"mode": "immediate"},
            "inputs": [
                {
                    "id": "target",
                    "type": "reference",
                    "target": "entry",
                    "required": true,
                    "classification": "internal"
                },
                {
                    "id": "label",
                    "type": "string",
                    "maximumLength": 128,
                    "required": true,
                    "classification": "internal"
                }
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "entry",
                    "target": {"fromInput": "target"},
                    "operation": "patch",
                    "set": {"label": {"fromInput": "label"}}
                }]
            }
        }},
        "accessProfiles": {"operator": {
            "default": true,
            "principalClaim": "registry_principal",
            "requiredScopes": ["records:write"],
            "permissions": {
                "actions": [{
                    "action": "relabel-entry",
                    "operations": ["invoke"],
                    "targets": [{"recordType": "entry", "rowBoundaries": "unrestricted"}],
                    "results": ["entry"]
                }]
            }
        }}
    });
    let project_bytes = serde_json::to_vec(&project).expect("Action catalog fixture serializes");
    let project = parse_project_json(&project_bytes).expect("Action catalog fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("Action catalog fixture compiles")
}

fn derived_registry() -> registry_breg::CompiledRegistry {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"derived-postgres","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test","timezone":"UTC"},
          "recordTypes":{"household": {"primaryDataset":"test-dataset","route":"households","mutationMode":"mutable",
            "fields":[
              {"id":"tenant","type":"string","minimumLength":1,"maximumLength":64,"required":true,"classification":"internal"},
              {"id":"size","type":"int64","required":true,"classification":"internal"}
            ],
            "derived":[{
              "id":"facts","sql":"sql/facts.sql","key":"id",
              "fields":[
                {"id":"child-count","type":"int64","classification":"internal"},
                {"id":"observed-on","type":"date","classification":"internal"}
              ]
            }]
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],"permissions":{"records":[{
              "recordType":"household","operations":["create","get","list"],
              "readableFields":["tenant","size","child-count","observed-on"],
              "writableFields":["tenant","size"],
              "filterableFields":["child-count"],
              "sortableFields":["child-count"],
              "rowBoundaries":[{"field":"tenant","claim":"tenant_claim","operator":"equals"}]
            }]}
          }}
        }"#,
    )
    .expect("derived PostgreSQL fixture parses");
    compile_project_with_assets(
        &project,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "sql/facts.sql".to_owned(),
            bytes: b"SELECT CASE WHEN h.size = 0 THEN NULL WHEN sibling.id = h.id THEN '00000000-0000-4000-8000-000000000301' ELSE '00000000000040008000000000000301' END AS id, h.size AS child_count, registry_context.evaluation_date() AS observed_on FROM registry_source.household h JOIN registry_source.household sibling ON sibling.tenant = h.tenant AND sibling.size > 0".to_vec(),
        }],
        CompileProfile::Authoring,
    )
    .expect("derived PostgreSQL fixture compiles")
}
