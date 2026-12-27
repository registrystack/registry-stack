// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_breg::model::CompiledEntity;
use registry_breg::package::CompiledRegistryMigrationBaseline;
use tokio_postgres::{error::SqlState, Transaction};
use uuid::Uuid;

const MEMBER_KEY: Uuid = Uuid::from_u128(1);
const INACTIVE_KEY: Uuid = Uuid::from_u128(2);
const OTHER_KEY: Uuid = Uuid::from_u128(3);
const MEMBER_CHILD: Uuid = Uuid::from_u128(4);
const OTHER_CHILD: Uuid = Uuid::from_u128(5);

struct MembershipFixture {
    database: postgres_harness::TestDatabase,
    registry: registry_breg::CompiledRegistry,
}

impl MembershipFixture {
    async fn create(with_steward: bool) -> Self {
        let (registry, actions) = membership_targets::immediate(with_steward);
        let mut baseline = CompiledRegistryMigrationBaseline::from_compiled("fixture", &registry);
        baseline.actions = actions;
        let registry = registry.with_migration_baseline_schema(&baseline);
        let database = postgres_harness::TestDatabase::create(2).await;
        let (migration, task) = database.connect_migration().await;
        database.provision_policy_roles(&registry).await;
        install_compiled_schema(&migration, &registry, &database.runtime_role)
            .await
            .unwrap();
        let catalog = ExpectedManagedCatalog::compiled(&registry);
        registry_breg::postgres::managed_schema_fingerprint(
            &migration,
            &database.runtime_role,
            &catalog,
        )
        .await
        .expect("the compiled membership functions, policies and ACLs form a closed catalog");
        task.abort();

        let parent = &registry.entities()["parent"];
        let membership = &registry.entities()["membership"];
        let child = &registry.entities()["child"];
        let parent_table = relation(parent);
        let membership_table = relation(membership);
        let child_table = relation(child);
        database.admin.batch_execute(&format!(
            "SELECT set_config('registry.active_package_revision', 'fixture', false);
             INSERT INTO {parent_table} (record_id, {}, {}) VALUES
               ('{MEMBER_KEY}', 'active', 'test'), ('{INACTIVE_KEY}', 'active', 'test'), ('{OTHER_KEY}', 'active', 'test');
             INSERT INTO {membership_table} (record_id, {}, {}, {}) VALUES
               (gen_random_uuid(), '{MEMBER_KEY}', 'member-a', true),
               (gen_random_uuid(), '{INACTIVE_KEY}', 'member-a', false);
             INSERT INTO {child_table} (record_id, {}, {}) VALUES
               ('{MEMBER_CHILD}', '{MEMBER_KEY}', 'member child'),
               ('{OTHER_CHILD}', '{OTHER_KEY}', 'other child')",
            column(parent, "status"),
            column(parent, "zone"),
            column(membership, "organization"),
            column(membership, "principal"),
            column(membership, "active"),
            column(child, "parent"),
            column(child, "label"),
        )).await.unwrap();

        Self { database, registry }
    }

    fn helper(&self, prefix: &str) -> &registry_breg::generated_ddl::DdlFunction {
        self.registry
            .ddl()
            .functions
            .iter()
            .find(|function| function.name.starts_with(prefix))
            .unwrap()
    }

    fn lock(&self) -> &registry_breg::generated_ddl::DdlFunction {
        self.helper("membership_lock_")
    }

    fn ordinary(&self) -> &registry_breg::generated_ddl::DdlFunction {
        self.helper("membership_target_")
    }

    async fn set_target(&self, tx: &Transaction<'_>, id: Uuid) {
        let action = &self.registry.actions().actions[0];
        let context = json!({
            "version": 1,
            "actionId": action.id,
            "contractFingerprint": action.definition_revision,
            "activePackageRevision": "fixture",
            "selectedAccessProfile": "registrar",
            "principal": "member-a",
            "purpose": null,
            "effectIds": ["child"],
            "applicationId": Uuid::from_u128(6),
            "targetEntityId": "child",
            "targetRecordId": id,
            "operation": "create",
            "fields": ["label", "parent"],
            "expectedRevision": null,
            "lockOnly": false,
            "targetRowBoundaries": [],
        });
        tx.query_one(
            "SELECT set_config('registry.immediate_action_target_context', $1, true)",
            &[&context.to_string()],
        )
        .await
        .unwrap();
    }
}

fn relation(entity: &CompiledEntity) -> String {
    format!("registry_data.\"{}\"", entity.physical_table)
}

fn column(entity: &CompiledEntity, field: &str) -> String {
    format!("\"{}\"", entity.fields[field].physical_name)
}

async fn select_profile(
    tx: &Transaction<'_>,
    runtime_role: &registry_breg::postgres::SqlIdentifier,
) {
    let role = registry_breg::postgres::policy_role_name(
        runtime_role,
        registry_breg::generated_ddl::PolicyRoleKind::Action,
        "registrar",
    );
    tx.execute(
        "SELECT set_config('registry.access_profile', 'registrar', true),
                set_config('registry.principal', 'member-a', true),
                set_config('registry.active_package_revision', 'fixture', true),
                pg_catalog.set_config('role', $1, true)",
        &[&role.as_str()],
    )
    .await
    .unwrap();
}

async fn select_action_profile(
    tx: &Transaction<'_>,
    runtime_role: &registry_breg::postgres::SqlIdentifier,
) {
    let role = registry_breg::postgres::policy_role_name(
        runtime_role,
        registry_breg::generated_ddl::PolicyRoleKind::Action,
        "registrar",
    );
    tx.execute(
        "SELECT set_config('registry.access_profile', 'registrar', true),
                set_config('registry.principal', 'member-a', true),
                set_config('registry.active_package_revision', 'fixture', true),
                pg_catalog.set_config('role', $1, true)",
        &[&role.as_str()],
    )
    .await
    .unwrap();
}

async fn probe(
    tx: &Transaction<'_>,
    function: &registry_breg::generated_ddl::DdlFunction,
    key: Option<Uuid>,
) -> Result<Option<bool>, tokio_postgres::Error> {
    tx.query_one(
        &format!("SELECT registry_context.\"{}\"($1)", function.name),
        &[&key],
    )
    .await
    .map(|row| row.get(0))
}

async fn probe_lock(
    tx: &Transaction<'_>,
    function: &registry_breg::generated_ddl::DdlFunction,
    key: Option<Uuid>,
) -> Result<Option<(Uuid, i64)>, tokio_postgres::Error> {
    tx.query_opt(
        &format!(
            "SELECT record_id, record_revision FROM registry_context.\"{}\"($1) LIMIT 1",
            function.name
        ),
        &[&key],
    )
    .await
    .map(|row| row.map(|row| (row.get(0), row.get(1))))
}

#[tokio::test]
async fn the_target_load_of_a_row_outside_the_callers_memberships_returns_no_row() {
    let fixture = MembershipFixture::create(false).await;
    let pool = fixture.database.runtime_config.build_pool().unwrap();
    let mut client = pool.get_for_test().await.unwrap();
    let tx = client.transaction().await.unwrap();
    select_action_profile(&tx, &fixture.database.runtime_role).await;
    let child = relation(&fixture.registry.entities()["child"]);
    for (id, visible) in [(MEMBER_CHILD, true), (OTHER_CHILD, false)] {
        fixture.set_target(&tx, id).await;
        let row = tx
            .query_opt(
                &format!("SELECT record_id FROM {child} WHERE record_id = $1"),
                &[&id],
            )
            .await
            .unwrap();
        assert_eq!(row.is_some(), visible);
    }
    tx.rollback().await.unwrap();
    drop(client);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_create_outside_the_callers_memberships_fails_row_security_with_42501() {
    let fixture = MembershipFixture::create(false).await;
    let pool = fixture.database.runtime_config.build_pool().unwrap();
    let mut client = pool.get_for_test().await.unwrap();
    let child = &fixture.registry.entities()["child"];
    let sql = format!(
        "INSERT INTO {} (record_id, {}, {}) VALUES ($1, $2, 'child')",
        relation(child),
        column(child, "parent"),
        column(child, "label")
    );
    let id = Uuid::from_u128(7);
    let tx = client.transaction().await.unwrap();
    select_action_profile(&tx, &fixture.database.runtime_role).await;
    fixture.set_target(&tx, id).await;
    assert_eq!(tx.execute(&sql, &[&id, &MEMBER_KEY]).await.unwrap(), 1);
    tx.rollback().await.unwrap();
    let tx = client.transaction().await.unwrap();
    select_action_profile(&tx, &fixture.database.runtime_role).await;
    fixture.set_target(&tx, id).await;
    let err = tx.execute(&sql, &[&id, &OTHER_KEY]).await.unwrap_err();
    assert_eq!(err.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    assert!(err
        .as_db_error()
        .unwrap()
        .message()
        .contains("row-level security"));
    tx.rollback().await.unwrap();
    drop(client);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn the_lock_helper_answers_true_for_a_member_and_false_for_an_inactive_or_unknown_key() {
    let fixture = MembershipFixture::create(false).await;
    let pool = fixture.database.runtime_config.build_pool().unwrap();
    let mut client = pool.get_for_test().await.unwrap();
    let tx = client.transaction().await.unwrap();
    select_profile(&tx, &fixture.database.runtime_role).await;
    let marker = "prior-marker";
    tx.query_one(
        "SELECT set_config('registry.membership_probe', $1, true)",
        &[&marker],
    )
    .await
    .unwrap();
    for (key, locked) in [
        (Some(MEMBER_KEY), true),
        (Some(INACTIVE_KEY), false),
        (Some(Uuid::nil()), false),
        (None, false),
    ] {
        let row = probe_lock(&tx, fixture.lock(), key).await.unwrap();
        assert_eq!(row.is_some(), locked);
        if let Some((_, revision)) = row {
            assert_eq!(revision, 1);
        }
        let restored: String = tx
            .query_one("SELECT current_setting('registry.membership_probe')", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(restored, marker);
    }
    tx.rollback().await.unwrap();
    drop(client);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn the_membership_lock_policy_exists() {
    let fixture = MembershipFixture::create(false).await;
    let source = relation(&fixture.registry.entities()["membership"]);
    let runtime = fixture.database.runtime_role.as_str();
    let migration = fixture.database.migration_role.as_str();
    let lock_name = &fixture.lock().name;
    assert_ne!(migration, runtime);
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT c.relrowsecurity AND c.relforcerowsecurity,
                r.rolname, p.polpermissive, p.polcmd::text,
                pg_get_expr(p.polqual, p.polrelid), pg_get_expr(p.polwithcheck, p.polrelid),
                NOT (r.rolsuper OR r.rolbypassrls)
         FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
         JOIN pg_roles r ON p.polroles = ARRAY[r.oid]
         WHERE c.oid = $1::text::regclass AND p.polname = $2",
            &[&source, &format!("registry_{lock_name}_update")],
        )
        .await
        .unwrap();
    let registrar_role = registry_breg::postgres::policy_role_name(
        &fixture.database.runtime_role,
        registry_breg::generated_ddl::PolicyRoleKind::Action,
        "registrar",
    );
    assert!(row.get::<_, bool>(0));
    assert_eq!(row.get::<_, String>(1), registrar_role.as_str());
    assert_ne!(row.get::<_, String>(1), runtime);
    assert!(row.get::<_, bool>(2));
    assert_eq!(row.get::<_, String>(3), "w");
    let guard: String = row.get(4);
    for value in [
        lock_name.as_str(),
        "registry.membership_probe",
        "registry.access_profile",
        "registrar",
        "registry.principal",
        "IS TRUE",
        "record_lifecycle",
    ] {
        assert!(guard.contains(value), "{guard}");
    }
    assert_eq!(row.get::<_, String>(5), "false");
    assert!(row.get::<_, bool>(6));
    for (helper, volatility, is_lock) in [
        (fixture.ordinary(), "s", false),
        (fixture.lock(), "v", true),
    ] {
        let signature = format!("registry_context.{}(uuid)", helper.name);
        let row = fixture
            .database
            .admin
            .query_one(
                "SELECT r.rolname, NOT (r.rolsuper OR r.rolbypassrls),
                    l.lanname, p.provolatile::text, p.proisstrict,
                    NOT (p.prosecdef OR p.proleakproof), p.proretset,
                    p.proconfig, p.prorettype = CASE WHEN $2 THEN 'record'::regtype ELSE 'boolean'::regtype END
             FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
             JOIN pg_language l ON l.oid = p.prolang
             WHERE p.oid = $1::text::regprocedure",
                &[&signature, &is_lock],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, String>(0), migration);
        assert!(row.get::<_, bool>(1));
        assert_eq!(row.get::<_, String>(2), "plpgsql");
        assert_eq!(row.get::<_, String>(3), volatility);
        assert!(row.get::<_, bool>(4));
        assert!(row.get::<_, bool>(5));
        assert_eq!(row.get::<_, bool>(6), is_lock);
        assert_eq!(row.get::<_, Vec<String>>(7), ["search_path=pg_catalog"]);
        assert!(row.get::<_, bool>(8));
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn the_runtime_role_can_lock_a_membership_row_it_cannot_update() {
    let fixture = MembershipFixture::create(false).await;
    let membership = &fixture.registry.entities()["membership"];
    let source = relation(membership);
    let active = column(membership, "active");
    let pool = fixture.database.runtime_config.build_pool().unwrap();
    let mut client = pool.get_for_test().await.unwrap();
    let row = client
        .query_one(
            "SELECT has_table_privilege($1, 'SELECT'), has_table_privilege($1, 'UPDATE'),
                has_column_privilege($1, 'record_id', 'UPDATE')",
            &[&source],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    assert!(!row.get::<_, bool>(1));
    assert!(row.get::<_, bool>(2));
    let tx = client.transaction().await.unwrap();
    select_profile(&tx, &fixture.database.runtime_role).await;
    assert!(probe_lock(&tx, fixture.lock(), Some(MEMBER_KEY))
        .await
        .unwrap()
        .is_some());
    tx.commit().await.unwrap();
    for sql in [
        format!("UPDATE {source} SET {active} = false"),
        format!("INSERT INTO {source} (record_id) VALUES (gen_random_uuid())"),
    ] {
        let error = client.execute(&sql, &[]).await.unwrap_err();
        assert_eq!(error.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    }
    drop(client);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn the_lock_helper_is_refused_in_a_read_only_transaction() {
    let fixture = MembershipFixture::create(false).await;
    let pool = fixture.database.runtime_config.build_pool().unwrap();
    let mut client = pool.get_for_test().await.unwrap();
    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .unwrap();
    select_profile(&tx, &fixture.database.runtime_role).await;
    assert_eq!(
        probe(&tx, fixture.ordinary(), Some(MEMBER_KEY))
            .await
            .unwrap(),
        Some(true)
    );
    let error = probe_lock(&tx, fixture.lock(), Some(MEMBER_KEY))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(&SqlState::READ_ONLY_SQL_TRANSACTION));
    tx.rollback().await.unwrap();
    drop(client);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_membership_table_no_write_locks_gets_no_update_privilege() {
    let mut source = membership_fixture::source("facility");
    source["accessProfiles"]["steward"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .remove(1);
    let registry = membership_fixture::compile(&source).unwrap();
    let database = postgres_harness::TestDatabase::create(1).await;
    let (migration, task) = database.connect_migration().await;
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .unwrap();
    let pool = database.runtime_config.build_pool().unwrap();
    let client = pool.get_for_test().await.unwrap();
    let table = relation(&registry.entities()["membership"]);
    let row = client
        .query_one(
            "SELECT has_table_privilege($1, 'SELECT'), has_table_privilege($1, 'UPDATE'),
                has_column_privilege($1, 'record_id', 'UPDATE')",
            &[&table],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    assert!(!row.get::<_, bool>(1));
    assert!(!row.get::<_, bool>(2));
    assert!(registry
        .ddl()
        .functions
        .iter()
        .all(|function| !function.name.starts_with("membership_lock_")));
    drop(client);
    task.abort();
    database.cleanup().await;
}

#[tokio::test]
async fn the_lock_blocks_a_removal_until_the_writer_commits() {
    let fixture = MembershipFixture::create(true).await;
    let pool = fixture.database.runtime_config.build_pool().unwrap();
    let mut client = pool.get_for_test().await.unwrap();
    let tx = client.transaction().await.unwrap();
    select_profile(&tx, &fixture.database.runtime_role).await;
    let writer_pid: i32 = tx
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    assert!(probe_lock(&tx, fixture.lock(), Some(MEMBER_KEY))
        .await
        .unwrap()
        .is_some());
    let mut remover = pool.get_for_test().await.unwrap();
    let removal = remover.transaction().await.unwrap();
    let steward_role = registry_breg::postgres::policy_role_name(
        &fixture.database.runtime_role,
        registry_breg::generated_ddl::PolicyRoleKind::Record,
        "steward",
    );
    removal
        .execute(
            "SELECT set_config('registry.access_profile', 'steward', true),
                set_config('registry.principal', 'steward', true),
                set_config('registry.row_boundaries', '[]', true),
                set_config('registry.active_package_revision', 'fixture', true),
                pg_catalog.set_config('role', $1, true)",
            &[&steward_role.as_str()],
        )
        .await
        .unwrap();
    let remover_pid: i32 = removal
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let membership = &fixture.registry.entities()["membership"];
    let removal_sql = format!(
        "UPDATE {} SET {} = false WHERE {} = $1 AND {} = 'member-a'",
        relation(membership),
        column(membership, "active"),
        column(membership, "organization"),
        column(membership, "principal")
    );
    {
        let remove = removal.execute(&removal_sql, &[&MEMBER_KEY]);
        tokio::pin!(remove);
        let observe = async {
            loop {
                let blocked: bool = tx
                    .query_one(
                        "SELECT $1 = ANY(pg_blocking_pids($2))",
                        &[&writer_pid, &remover_pid],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if blocked {
                    return;
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::select! {
            result = &mut remove => panic!("removal finished before writer committed: {result:?}"),
            observed = tokio::time::timeout(Duration::from_secs(30), observe) => observed.unwrap(),
        }
        tx.commit().await.unwrap();
        assert_eq!(remove.await.unwrap(), 1);
    }
    removal.commit().await.unwrap();
    drop(remover);
    let tx = client.transaction().await.unwrap();
    select_profile(&tx, &fixture.database.runtime_role).await;
    assert_eq!(
        probe_lock(&tx, fixture.lock(), Some(MEMBER_KEY))
            .await
            .unwrap(),
        None
    );
    tx.rollback().await.unwrap();
    drop(client);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn the_membership_probe_plan_uses_the_generated_index() {
    assert_index_plan(false).await;
}

#[tokio::test]
async fn the_membership_lock_plan_uses_the_generated_index() {
    assert_index_plan(true).await;
}

async fn assert_index_plan(lock: bool) {
    let fixture = MembershipFixture::create(false).await;
    let membership = &fixture.registry.entities()["membership"];
    let table = relation(membership);
    fixture
        .database
        .admin
        .batch_execute(&format!(
            "INSERT INTO {table} (record_id, {}, {}, {})
            SELECT gen_random_uuid(), '{MEMBER_KEY}', 'other-' || i, i <= 2000
            FROM generate_series(1, 2223) i;
         ANALYZE {table}",
            column(membership, "organization"),
            column(membership, "principal"),
            column(membership, "active")
        ))
        .await
        .unwrap();

    let helper = if lock {
        fixture.lock()
    } else {
        fixture.ordinary()
    };
    let ddl = fixture
        .registry
        .ddl()
        .statements
        .iter()
        .find(|statement| statement.id == helper.id)
        .unwrap();
    let body = ddl.sql.split_once(" AS '").unwrap().1.replace("''", "'");
    // The compiler's inner statement is explained under the same profile and
    // marker as the helper. PL/pgSQL PERFORM spells SQL SELECT without a result.
    let scan = if lock {
        body.split_once("RETURN QUERY SELECT membership.record_id, membership.record_revision FROM")
            .unwrap()
            .1
            .split_once("; PERFORM set_config")
            .unwrap()
            .0
    } else {
        body.split_once("SELECT EXISTS (SELECT 1 FROM")
            .unwrap()
            .1
            .split_once(") INTO authorized")
            .unwrap()
            .0
    };
    let query = format!("EXPLAIN (FORMAT JSON) SELECT 1 FROM{scan}");
    let pool = fixture.database.runtime_config.build_pool().unwrap();
    let mut client = pool.get_for_test().await.unwrap();
    let tx = client.transaction().await.unwrap();
    select_profile(&tx, &fixture.database.runtime_role).await;
    tx.query_one(
        "SELECT set_config('registry.membership_probe', $1, true)",
        &[&helper.name],
    )
    .await
    .unwrap();
    let plan: Value = tx.query_one(&query, &[&MEMBER_KEY]).await.unwrap().get(0);
    let index_ddl = fixture
        .registry
        .ddl()
        .statements
        .iter()
        .find(|statement| statement.id == "entity.membership.membership.key-index")
        .unwrap();
    let index = index_ddl.sql.split('"').nth(1).unwrap();
    fn index_node<'a>(node: &'a Value, index: &str) -> Option<&'a Value> {
        if node["Index Name"] == index {
            return Some(node);
        }
        node["Plans"]
            .as_array()?
            .iter()
            .find_map(|child| index_node(child, index))
    }
    let node = index_node(&plan[0]["Plan"], index).unwrap_or_else(|| panic!("{plan}"));
    println!(
        "membership {} plan: {}",
        if lock { "lock" } else { "probe" },
        node
    );
    tx.rollback().await.unwrap();
    drop(client);
    fixture.database.cleanup().await;
}
