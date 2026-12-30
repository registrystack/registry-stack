// SPDX-License-Identifier: Apache-2.0
//! Use a fresh loopback database with two ordinary logins. Only the migration
//! login has CREATE on the database. Set FLOW_TEST_CA to exercise verified TLS.
#![cfg(feature = "postgres-test")]

use registry_flow::{Database, Error, Migration};
use registry_platform_posture::Posture;
use sqlx::{postgres::PgSslMode, Connection, PgConnection};
use std::{env, fs};

const HANDOFF: &[Migration] = &[Migration {
    id: "test-handoff",
    sql: concat!(
        include_str!("../../registry-flow-delivery/migrations/001.sql"),
        include_str!("../../registry-flow-delivery/migrations/002.sql"),
        include_str!("../../registry-flow-delivery/migrations/003.sql"),
        include_str!("../../registry-flow-delivery/migrations/004.sql")
    ),
}];

async fn connect(url: &str) -> Database {
    let endpoint = url::Url::parse(url).unwrap();
    assert!(matches!(endpoint.host_str(), Some("127.0.0.1" | "[::1]")));
    match env::var_os("FLOW_TEST_CA") {
        Some(path) => Database::verified(url, Some(&fs::read(path).unwrap())).await,
        None => Database::local(url).await,
    }
    .unwrap()
}

#[tokio::test]
#[ignore = "requires a fresh split-role PostgreSQL database"]
async fn migration_pins_production_before_activation_and_limits_both_drivers() {
    registry_platform_crypto::tls::install_default_provider().unwrap();
    let migration = env::var("FLOW_TEST_MIGRATION_URL").unwrap();
    let runtime = env::var("FLOW_TEST_DATABASE_URL").unwrap();
    let endpoint = url::Url::parse(&runtime).unwrap();
    let role = endpoint.username();
    let development = connect(&migration).await;
    let owner = development
        .clone()
        .with_posture(Posture::Production, role, true)
        .unwrap();
    let worker = connect(&runtime)
        .await
        .with_posture(Posture::Production, role, false)
        .unwrap();
    assert!(matches!(worker.migrate().await, Err(Error::Denied)));
    assert!(matches!(owner.inspect().await, Err(Error::Denied)));
    assert!(matches!(
        owner.protected_session().await,
        Err(Error::Denied)
    ));
    owner.migrate_with(HANDOFF).await.unwrap();
    owner.migrate_with(HANDOFF).await.unwrap();

    assert!(matches!(
        development.migrate().await,
        Err(Error::Incompatible)
    ));
    assert!(matches!(
        development.inspect().await,
        Err(Error::Incompatible)
    ));
    assert!(matches!(
        development.protected_session().await,
        Err(Error::Incompatible)
    ));
    assert!(matches!(
        development.verify_migrations(&[]).await,
        Err(Error::Incompatible)
    ));
    let inventory = worker.inspect().await.unwrap();
    assert!(inventory.active.is_none());
    assert_eq!(inventory.role, role);
    worker.verify_migrations(HANDOFF).await.unwrap();
    let session = worker.protected_session().await.unwrap();
    assert!(matches!(owner.migrate().await, Err(Error::Incompatible)));
    let row = session
        .query_one(
            "SELECT posture='production' AND runtime_role=current_user
                AND NOT has_schema_privilege('registry_flow','CREATE')
                AND NOT has_schema_privilege('registry_flow_engine','CREATE')
                AND NOT has_table_privilege('flow_ledger','INSERT,UPDATE,DELETE,TRUNCATE')
                AND NOT has_table_privilege('flow_activations','INSERT,UPDATE,DELETE,TRUNCATE')
                AND NOT has_table_privilege('flow_migrations','INSERT,UPDATE,DELETE,TRUNCATE')
                AND NOT has_table_privilege('flow_extension_migrations','INSERT,UPDATE,DELETE,TRUNCATE')
                AND NOT has_table_privilege('registry_flow_engine._duroxide_migrations',
                                            'INSERT,UPDATE,DELETE,TRUNCATE')
                AND NOT has_column_privilege('flow_packages','package','UPDATE')
                AND NOT has_column_privilege('flow_delivery_children','child_key','UPDATE')
                AND NOT has_table_privilege('flow_delivery_attempts','DELETE,TRUNCATE')
                AND NOT has_column_privilege('flow_delivery_attempts','operation_key','UPDATE')
                AND has_column_privilege('flow_delivery_attempts','binding','UPDATE')
                AND NOT has_column_privilege('flow_schedules','definition','UPDATE')
                AND has_column_privilege('flow_schedules','cursor_date','UPDATE')
                AND has_table_privilege('registry_flow_engine.instances','UPDATE')
                AND has_table_privilege('flow_runs','INSERT')
             FROM flow_ledger",
            &[],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    session
        .query("SELECT 1 FROM flow_packages FOR SHARE", &[])
        .await
        .unwrap();
    // Delivery's idempotent child registration needs a column update even
    // when the reservation already matches. Check the actual statement shape.
    session
        .execute(
            "INSERT INTO flow_delivery_children(child_key,parent_key)
             SELECT 'child',operation_key FROM flow_effects WHERE false
             ON CONFLICT(child_key) DO UPDATE SET parent_key=excluded.parent_key
             WHERE flow_delivery_children.parent_key=excluded.parent_key",
            &[],
        )
        .await
        .unwrap();
    drop(session);

    // Exercise a column grant too narrow to show up in has_table_privilege.
    // Refuse to plan, start or expose an adapter connection after such drift.
    let options = migration
        .parse::<sqlx::postgres::PgConnectOptions>()
        .unwrap();
    let options = match env::var_os("FLOW_TEST_CA") {
        Some(path) => options.ssl_mode(PgSslMode::VerifyFull).ssl_root_cert(path),
        None => options.ssl_mode(PgSslMode::Disable),
    };
    let mut admin = PgConnection::connect_with(&options).await.unwrap();
    // Future tables must not give the worker authority to install triggers.
    let (defaults, revoke): (String, String) = sqlx::query_as(
        "SELECT format('ALTER DEFAULT PRIVILEGES IN SCHEMA registry_flow GRANT TRIGGER ON TABLES TO %I',runtime_role),
                format('ALTER DEFAULT PRIVILEGES IN SCHEMA registry_flow REVOKE TRIGGER ON TABLES FROM %I',runtime_role)
         FROM registry_flow.flow_ledger",
    )
    .fetch_one(&mut admin)
    .await
    .unwrap();
    sqlx::query(&defaults).execute(&mut admin).await.unwrap();
    assert!(matches!(worker.inspect().await, Err(Error::Denied)));
    sqlx::query(&revoke).execute(&mut admin).await.unwrap();
    worker.inspect().await.unwrap();

    let grant: String = sqlx::query_scalar(
        "SELECT format('GRANT UPDATE(posture) ON registry_flow.flow_ledger TO %I',runtime_role)
         FROM registry_flow.flow_ledger",
    )
    .fetch_one(&mut admin)
    .await
    .unwrap();
    sqlx::query(&grant).execute(&mut admin).await.unwrap();
    assert!(matches!(worker.inspect().await, Err(Error::Denied)));
    assert!(matches!(
        worker.verify_migrations(&[]).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        worker.protected_session().await,
        Err(Error::Denied)
    ));
}
