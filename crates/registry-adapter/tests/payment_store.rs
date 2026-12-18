// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "postgres-test")]

use registry_adapter::payments::g2p_store::migrate_g2p;
use registry_adapter::payments::store::{migrate, PaymentStore};
use registry_payment_protocol::PaymentProblemCode;
use serde_json::{json, Value};
use tokio_postgres::error::SqlState;

#[tokio::test]
async fn same_key_different_body_never_aliases_a_command() {
    let url = std::env::var("ADAPTER_TEST_DATABASE_URL")
        .expect("postgres-test requires ADAPTER_TEST_DATABASE_URL");
    let config = url.parse().unwrap();
    let manager = deadpool_postgres::Manager::new(config, tokio_postgres::NoTls);
    let pool = deadpool_postgres::Pool::builder(manager)
        .max_size(4)
        .build()
        .unwrap();
    let mut client = pool.get().await.unwrap();
    migrate(&mut client).await.unwrap();
    let store = PaymentStore::new(
        pool,
        format!("payment-test-{}", uuid::Uuid::new_v4()),
        registry_platform_config::Posture::Production,
    );
    let id = uuid::Uuid::new_v4();
    store
        .claim_command("fees", "caller", "receipt", "key", "digest-1", id)
        .await
        .unwrap();
    assert_eq!(
        store
            .lookup_command("fees", "caller", "receipt", "key", "digest-1")
            .await
            .unwrap(),
        Some(id)
    );
    assert_eq!(
        store
            .lookup_command("fees", "caller", "receipt", "key", "digest-2")
            .await
            .unwrap_err(),
        PaymentProblemCode::Conflict
    );
    assert_eq!(
        store
            .lookup_command("fees", "other-caller", "receipt", "key", "digest-1")
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn payment_access_audit_records_the_declared_posture() {
    let url = std::env::var("ADAPTER_TEST_DATABASE_URL")
        .expect("postgres-test requires ADAPTER_TEST_DATABASE_URL");
    let manager = deadpool_postgres::Manager::new(url.parse().unwrap(), tokio_postgres::NoTls);
    let pool = deadpool_postgres::Pool::builder(manager).build().unwrap();
    let mut client = pool.get().await.unwrap();
    migrate(&mut client).await.unwrap();
    for posture in [
        registry_platform_config::Posture::Production,
        registry_platform_config::Posture::Development,
    ] {
        let deployment = format!("payment-test-{}", uuid::Uuid::new_v4());
        let store = PaymentStore::new(pool.clone(), deployment.clone(), posture);
        store.audit_access("caller", "read", None).await.unwrap();
        let row = client
            .query_one(
                "SELECT posture FROM adapter_payment_events WHERE deployment = $1",
                &[&deployment],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, &str>(0), posture.as_str());
    }
}

const EVENT_TABLES: [(&str, &str); 2] = [
    (
        "adapter_payment_events",
        "adapter_payment_events_posture_check",
    ),
    (
        "adapter_g2p_events",
        "adapter_g2p_events_declared_posture_check",
    ),
];

async fn legacy_payment_events() -> (deadpool_postgres::Client, uuid::Uuid) {
    let url = std::env::var("ADAPTER_TEST_DATABASE_URL")
        .expect("postgres-test requires ADAPTER_TEST_DATABASE_URL");
    let manager = deadpool_postgres::Manager::new(url.parse().unwrap(), tokio_postgres::NoTls);
    let pool = deadpool_postgres::Pool::builder(manager).build().unwrap();
    let client = pool.get().await.unwrap();
    let schema = format!("payment_audit_{}", uuid::Uuid::new_v4().simple());
    client
        .batch_execute(&format!(
            "CREATE SCHEMA {schema}; SET search_path TO {schema}"
        ))
        .await
        .unwrap();

    let attempt = uuid::Uuid::new_v4();
    for (table, _) in EVENT_TABLES {
        client
            .batch_execute(&format!(
                "CREATE TABLE {table} (
                    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                    deployment text NOT NULL,
                    attempt_id uuid NOT NULL,
                    principal text NOT NULL,
                    kind text NOT NULL,
                    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
                )"
            ))
            .await
            .unwrap();
        client
            .execute(
                &format!(
                    "INSERT INTO {table} (deployment, attempt_id, principal, kind)
                    VALUES ('legacy', $1, 'caller', 'read')"
                ),
                &[&attempt],
            )
            .await
            .unwrap();
    }

    (client, attempt)
}

#[tokio::test]
async fn payment_audit_constraints_keep_old_rows_and_require_posture_on_inserts() {
    let (mut client, attempt) = legacy_payment_events().await;
    migrate(&mut client).await.unwrap();
    migrate_g2p(&mut client).await.unwrap();
    for (table, constraint) in EVENT_TABLES {
        let row = client
            .query_one(
                &format!("SELECT posture FROM {table} WHERE deployment = 'legacy'"),
                &[],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, Option<String>>(0), None, "{table}");
        for (column, value) in [("", ""), (", posture", ", 'staging'")] {
            let error = client
                .execute(
                    &format!(
                        "INSERT INTO {table} (deployment, attempt_id, principal, kind{column})
                        VALUES ('new', $1, 'caller', 'read'{value})"
                    ),
                    &[&attempt],
                )
                .await
                .expect_err("each new event must carry a known posture");
            assert_eq!(error.code(), Some(&SqlState::CHECK_VIOLATION), "{table}");
            assert_eq!(error.as_db_error().unwrap().constraint(), Some(constraint));
        }
    }
}

// Keep SQL NULL distinct from JSON null while comparing every other event field.
async fn payment_events(
    client: &tokio_postgres::Client,
    table: &str,
    audit_columns: &str,
) -> Vec<(Value, Option<Value>, Option<String>)> {
    let rows = client
        .query(
            &format!(
                "SELECT to_jsonb(e) - 'call_context' - 'trace_id', {audit_columns}
                 FROM {table} e ORDER BY sequence"
            ),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        rows[0].columns()[1].type_(),
        &tokio_postgres::types::Type::JSONB
    );
    assert_eq!(
        rows[0].columns()[2].type_(),
        &tokio_postgres::types::Type::TEXT
    );
    rows.iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect()
}

#[tokio::test]
async fn payment_trace_migration_upgrades_tables_with_call_context() {
    let (mut client, _) = legacy_payment_events().await;
    for (table, _) in EVENT_TABLES {
        client
            .batch_execute(&format!(
                "ALTER TABLE {table} ADD COLUMN call_context jsonb
                 CONSTRAINT {table}_call_context_check
                 CHECK (call_context IS NULL OR (jsonb_typeof(call_context) = 'object'
                        AND octet_length(call_context::text) <= 4096))"
            ))
            .await
            .unwrap();
    }

    migrate(&mut client).await.unwrap();
    migrate_g2p(&mut client).await.unwrap();
    for (table, _) in EVENT_TABLES {
        let rows = payment_events(&client, table, "call_context, trace_id").await;
        assert_eq!(rows[0].2, None, "{table}");
    }
}

#[tokio::test]
async fn adapter_call_context_migration_is_idempotent() {
    let (mut client, attempt) = legacy_payment_events().await;
    for sql in [
        include_str!("../src/payments/migrations/declared_posture.sql"),
        include_str!("../src/payments/migrations/g2p_declared_posture.sql"),
    ] {
        client.batch_execute(sql).await.unwrap();
    }
    let mut previous = Vec::new();
    for (table, _) in EVENT_TABLES {
        client
            .execute(
                &format!(
                    "INSERT INTO {table} (deployment, attempt_id, principal, kind, posture)
                     VALUES ('previous', $1, 'caller', 'read', 'development')"
                ),
                &[&attempt],
            )
            .await
            .unwrap();
        previous.push((
            table,
            payment_events(&client, table, "NULL::jsonb, NULL::text").await,
        ));
    }

    migrate(&mut client).await.unwrap();
    migrate_g2p(&mut client).await.unwrap();
    let mut upgraded = Vec::new();
    let context = json!({"callId": "example"});
    let trace_id = "0123456789abcdef0123456789abcdef";
    let audit_columns = "call_context, trace_id";
    for (table, before) in previous {
        assert_eq!(
            payment_events(&client, table, audit_columns).await,
            before,
            "{table}"
        );
        client
            .execute(
                &format!(
                    "INSERT INTO {table} (deployment, attempt_id, principal, kind, posture)
                     VALUES ('omitted', $1, 'caller', 'read', 'production')"
                ),
                &[&attempt],
            )
            .await
            .unwrap();
        client
            .execute(
                &format!(
                    "INSERT INTO {table} (deployment, attempt_id, principal, kind, posture, call_context, trace_id)
                     VALUES ('absent', $1, 'caller', 'read', 'production', NULL, NULL),
                            ('present', $1, 'caller', 'read', 'production', $2, $3),
                            ('trace_only', $1, 'caller', 'read', 'production', NULL, $3)"
                ),
                &[&attempt, &context, &trace_id],
            )
            .await
            .unwrap();
        let rows = payment_events(&client, table, audit_columns).await;
        assert_eq!(rows.len(), 6, "{table}");
        assert_eq!(rows[2].1, None, "{table}");
        assert_eq!(rows[2].2, None, "{table}");
        assert_eq!(rows[3].1, None, "{table}");
        assert_eq!(rows[3].2, None, "{table}");
        assert_eq!(rows[4].1.as_ref(), Some(&context), "{table}");
        assert_eq!(rows[4].2.as_deref(), Some(trace_id), "{table}");
        assert_eq!(rows[5].1, None, "{table}");
        assert_eq!(rows[5].2.as_deref(), Some(trace_id), "{table}");
        upgraded.push((table, rows));
    }

    migrate(&mut client).await.unwrap();
    migrate_g2p(&mut client).await.unwrap();

    // Measure PostgreSQL's rendered jsonb, keeping the character count constant.
    let size = "SELECT octet_length($1::jsonb::text)";
    let overhead: i32 = client
        .query_one(size, &[&json!({"callId": ""})])
        .await
        .unwrap()
        .get(0);
    let padding = "a".repeat(4095 - overhead as usize);
    let limit = json!({"callId": format!("{padding}a")});
    let oversized = json!({"callId": format!("{padding}é")});
    for (value, bytes) in [(&limit, 4096), (&oversized, 4097)] {
        let row = client.query_one(size, &[value]).await.unwrap();
        assert_eq!(row.get::<_, i32>(0), bytes);
    }

    for (table, before) in upgraded {
        assert_eq!(
            payment_events(&client, table, audit_columns).await,
            before,
            "{table}"
        );
        let insert = format!(
            "INSERT INTO {table} (deployment, attempt_id, principal, kind, posture, call_context)
             VALUES ('checked', $1, 'caller', 'read', 'production', $2)"
        );
        client.execute(&insert, &[&attempt, &limit]).await.unwrap();
        let constraint = format!("{table}_call_context_check");
        for invalid in [
            json!(null),
            json!([]),
            json!("text"),
            json!(1),
            json!(false),
            oversized.clone(),
        ] {
            let error = client
                .execute(&insert, &[&attempt, &invalid])
                .await
                .expect_err("call context must be a bounded object or SQL NULL");
            assert_eq!(error.code(), Some(&SqlState::CHECK_VIOLATION), "{table}");
            assert_eq!(
                error.as_db_error().unwrap().constraint(),
                Some(constraint.as_str())
            );
        }
        let insert_trace = format!(
            "INSERT INTO {table} (deployment, attempt_id, principal, kind, posture, trace_id)
             VALUES ('checked', $1, 'caller', 'read', 'production', $2)"
        );
        client
            .execute(&insert_trace, &[&attempt, &trace_id])
            .await
            .unwrap();
        let constraint = format!("{table}_trace_id_check");
        for invalid in [
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef0123456789abcdeF",
            "0123456789abcdef0123456789abcdeg",
            "00000000000000000000000000000000",
        ] {
            let error = client
                .execute(&insert_trace, &[&attempt, &invalid])
                .await
                .expect_err("trace must be 32 lowercase hex digits and not all zeros");
            assert_eq!(error.code(), Some(&SqlState::CHECK_VIOLATION), "{table}");
            assert_eq!(
                error.as_db_error().unwrap().constraint(),
                Some(constraint.as_str())
            );
        }
    }
}

#[tokio::test]
async fn set_runtime_session_defaults_lets_caller_url_options_override_defaults() {
    let url = std::env::var("ADAPTER_TEST_DATABASE_URL")
        .expect("postgres-test requires ADAPTER_TEST_DATABASE_URL");
    let separator = if url.contains('?') { '&' } else { '?' };
    let override_url = format!("{url}{separator}options=-c%20statement_timeout%3D0");
    let mut config: tokio_postgres::Config = override_url.parse().unwrap();
    registry_platform_postgres::set_runtime_session_defaults(&mut config);
    assert_eq!(
        config.get_options(),
        Some(
            "-c statement_timeout=30s -c idle_in_transaction_session_timeout=30s \
             -c statement_timeout=0"
        )
    );

    let (client, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
    let driver = tokio::spawn(async move {
        if let Err(error) = connection.await {
            panic!("postgres connection failed: {error}");
        }
    });
    let statement_timeout: String = client
        .query_one("SHOW statement_timeout", &[])
        .await
        .unwrap()
        .get(0);
    let idle_timeout: String = client
        .query_one("SHOW idle_in_transaction_session_timeout", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(statement_timeout, "0");
    assert_eq!(idle_timeout, "30s");
    drop(client);
    driver.await.unwrap();
}
