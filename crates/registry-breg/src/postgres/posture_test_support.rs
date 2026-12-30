// SPDX-License-Identifier: Apache-2.0

use registry_platform_config::Posture;

pub(crate) use super::external_projection::postgres_tests::harness::TestDatabase;
use super::ExpectedRegistryIdentity;

pub(crate) const MISMATCHES: [(Option<&str>, Posture); 3] = [
    (Some("development"), Posture::Production),
    (Some("production"), Posture::Development),
    (None, Posture::Development),
];

pub(crate) async fn install_ready_identity(database: &TestDatabase) -> ExpectedRegistryIdentity {
    let (migration, task) = database.connect_migration().await;
    migration
        .batch_execute(
            "CREATE TABLE registry_internal.registry_state (
            singleton boolean PRIMARY KEY,
            package_id text,
            database_id text,
            active_package_digest text,
            active_activation_id uuid,
            schema_fingerprint text,
            maintenance_status text,
            posture text
        );
        INSERT INTO registry_internal.registry_state VALUES
            (true, 'registry', 'database', 'package-digest',
             '00000000-0000-4000-8000-000000000001', 'fingerprint', 'ready', 'production')",
        )
        .await
        .unwrap();
    task.abort();
    ExpectedRegistryIdentity {
        package_id: "registry".into(),
        database_id: "database".into(),
        package_digest: "package-digest".into(),
        activation_id: "00000000-0000-4000-8000-000000000001".into(),
        schema_fingerprint: "fingerprint".into(),
    }
}

pub(crate) async fn record_posture(database: &TestDatabase, posture: Option<&str>) {
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state SET posture = $1 WHERE singleton",
            &[&posture],
        )
        .await
        .unwrap();
}

#[test]
fn fixture_login_uses_a_scram_verifier_and_keeps_role_restrictions() {
    let role = super::SqlIdentifier::parse("fixture_login").unwrap();
    let secret = zeroize::Zeroizing::new(registry_platform_crypto::random_base64url(32).unwrap());
    let sql = role.login_sql_for_test(secret.as_bytes());
    assert!(!sql.contains(secret.as_str()));
    assert!(sql.starts_with(
        "CREATE ROLE \"fixture_login\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD 'SCRAM-SHA-256$"
    ));
}

#[tokio::test]
async fn fixture_logins_are_independent_and_keep_their_assigned_roles() {
    let db = TestDatabase::create(1).await;
    let runtime = db.runtime_raw_config();
    let migration = db.migration_raw_config();
    assert!(runtime.get_user() == Some(db.runtime_role.as_str()));
    assert!(migration.get_user() == Some(db.migration_role.as_str()));
    assert!(runtime.get_dbname() == migration.get_dbname());
    let independent = runtime
        .get_password()
        .is_some_and(|value| !value.is_empty())
        && migration
            .get_password()
            .is_some_and(|value| !value.is_empty())
        && runtime.get_password() != migration.get_password();
    for config in [&runtime, &migration] {
        let (client, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
        let task = tokio::spawn(connection);
        let row = client
            .query_one("SELECT current_user::text, current_database()", &[])
            .await
            .unwrap();
        assert!(row.get::<_, &str>(0) == config.get_user().unwrap());
        assert!(row.get::<_, &str>(1) == config.get_dbname().unwrap());
        drop(client);
        task.abort();
    }
    db.cleanup().await;
    assert!(independent);
}

#[tokio::test]
async fn activation_audit_is_stable_within_one_fixture_only() {
    let mut references = Vec::new();
    for _ in 0..2 {
        let db = TestDatabase::create(1).await;
        let first = db.activation_audit();
        let reopened = db.activation_audit();
        db.cleanup().await;
        assert!(crate::audit::profile_is_keyed(first.profile()));
        let reference = first.profile().key_hasher().hash("fixture");
        assert!(reference == reopened.profile().key_hasher().hash("fixture"));
        references.push(reference);
    }
    assert!(references[0] != references[1]);
}
