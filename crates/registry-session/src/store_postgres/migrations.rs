// SPDX-License-Identifier: Apache-2.0

//! Embedded schema migration runner for the PostgreSQL session store.
//!
//! Migrations run inside one `READ COMMITTED` transaction under a per-schema
//! two-argument transaction advisory lock whose class stays disjoint from the
//! one-argument renewal lock space. The caller selects the target schema on
//! the connection's `search_path`; a missing current schema is refused without
//! fallback.
//!
//! Inside the lock the runner ensures `session_schema_migrations` exists,
//! validates its column types before reading rows, verifies that the recorded
//! versions match an exact prefix of the caller's ordered migration slice,
//! applies only the pending suffix, records each version, and commits all
//! changes together.

use tokio_postgres::error::SqlState;
use tokio_postgres::types::Type;
use tokio_postgres::{Client, GenericClient, IsolationLevel, Transaction};

use crate::store_seal::SealingKeys;

pub(crate) mod grants;

pub(crate) use grants::{GrantOutcome, RuntimeGrantError};

/// Advisory lock class for session store migrations, in PostgreSQL's
/// two-argument advisory lock space (`pg_locks.objsubid = 2`), which stays
/// disjoint from the one-argument renewal lock space. The second key is
/// `hashtext(current_schema())`, so schemas migrate independently.
const MIGRATION_LOCK_CLASS: i32 = 0x7365_736d; // "sesm"

/// Ordered embedded SQL migrations for the PostgreSQL session store.
pub(crate) const STORE_MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("migrations/0001_store.sql")),
    (2, include_str!("migrations/0002_sign_out.sql")),
];

const _: () = assert!(versions_increase(STORE_MIGRATIONS));

/// Sealed tables counted by `key_version` on startup after migrations.
const KEY_VERSION_COUNT_QUERIES: [(&str, &str); 2] = [
    (
        "sessions",
        "SELECT key_version, count(*) FROM sessions GROUP BY key_version ORDER BY key_version",
    ),
    (
        "pending_sign_ins",
        "SELECT key_version, count(*) FROM pending_sign_ins GROUP BY key_version ORDER BY key_version",
    ),
];

/// Why applying the session store's embedded migrations was refused. Carries
/// no database error text, SQL, schema name, or value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MigrationError {
    /// The connection has no current schema on its `search_path`.
    MissingSchema,
    /// The migration role may not create the store's tables in its schema.
    InsufficientPrivilege,
    /// `session_schema_migrations` already exists with an incompatible shape
    /// or unreadable version value.
    IncompatibleLedger,
    /// The recorded versions are not an exact prefix of the known ordered
    /// migrations, or the provided migrations are not positive and strictly
    /// increasing.
    SchemaVersion,
    /// Another database session kept a lock on a session table for longer than
    /// the migration lock timeout.
    TableLocked,
    /// The database could not be asked, a migration statement failed, or the
    /// transaction did not commit.
    Unavailable,
}

/// Ensures `session_schema_migrations` exists in the caller's current schema
/// and applies every pending migration from `migrations` in one
/// `READ COMMITTED` transaction under a per-schema two-argument advisory lock.
#[cfg(all(test, feature = "postgres-test"))]
pub(crate) async fn migrate(
    client: &mut Client,
    migrations: &[(i64, &str)],
) -> Result<(), MigrationError> {
    if !versions_increase(migrations) {
        return Err(MigrationError::SchemaVersion);
    }
    let transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .await
        .map_err(|_| MigrationError::Unavailable)?;
    if let Err(error) = migrate_in(&transaction, migrations).await {
        transaction
            .rollback()
            .await
            .map_err(|_| MigrationError::Unavailable)?;
        return Err(error);
    }
    transaction
        .commit()
        .await
        .map_err(|_| MigrationError::Unavailable)
}

/// Applies the baseline store migrations and ensures `runtime_role` holds the
/// privileges the store requires in the current schema, in one `READ
/// COMMITTED` transaction under the per-schema migration and grant advisory
/// locks.
pub(crate) async fn migrate_and_grant(
    client: &mut Client,
    runtime_role: &str,
) -> Result<GrantOutcome, RuntimeGrantError> {
    let transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .await
        .map_err(|_| RuntimeGrantError::Unavailable)?;
    let outcome = match migrate_in(&transaction, STORE_MIGRATIONS).await {
        Ok(schema) => grants::ensure_runtime_privileges(&transaction, &schema, runtime_role).await,
        Err(error) => Err(RuntimeGrantError::Migration(error)),
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            transaction
                .rollback()
                .await
                .map_err(|_| RuntimeGrantError::Unavailable)?;
            return Err(error);
        }
    };
    transaction
        .commit()
        .await
        .map_err(|_| RuntimeGrantError::Unavailable)?;
    if let GrantOutcome::Granted { privileges } = outcome {
        tracing::info!(
            role = runtime_role,
            privileges,
            "granted the runtime role the privileges it lacked"
        );
    }
    Ok(outcome)
}

async fn migrate_in(
    transaction: &Transaction<'_>,
    migrations: &[(i64, &str)],
) -> Result<String, MigrationError> {
    let schema = current_schema(transaction).await?;
    transaction
        .execute(
            "SELECT pg_advisory_xact_lock($1, hashtext($2))",
            &[&MIGRATION_LOCK_CLASS, &schema],
        )
        .await
        .map_err(|_| MigrationError::Unavailable)?;
    // Set after the migration lock, so it bounds only the waits for table
    // locks and starts that migrate at once still wait for each other.
    transaction
        .batch_execute(registry_platform_postgres::migration_lock_timeout_sql())
        .await
        .map_err(|_| MigrationError::Unavailable)?;
    transaction
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS session_schema_migrations ( \
             version bigint PRIMARY KEY CHECK (version > 0), \
             applied_at timestamptz NOT NULL \
             );",
        )
        .await
        .map_err(|error| refused_statement(&error))?;
    let applied = read_applied_versions(transaction).await?;
    let prefix_matches = applied.len() <= migrations.len()
        && applied
            .iter()
            .zip(migrations.iter())
            .all(|(recorded, (known, _))| recorded == known);
    if !prefix_matches {
        return Err(MigrationError::SchemaVersion);
    }
    for &(version, sql) in &migrations[applied.len()..] {
        transaction
            .batch_execute(sql)
            .await
            .map_err(|error| refused_statement(&error))?;
        transaction
            .execute(
                "INSERT INTO session_schema_migrations (version, applied_at) \
                 VALUES ($1, statement_timestamp())",
                &[&version],
            )
            .await
            .map_err(|error| failed_statement(&error))?;
    }
    Ok(schema)
}

/// Why a migration statement failed: a privilege the migration role lacks,
/// a table lock, or anything else.
fn refused_statement(error: &tokio_postgres::Error) -> MigrationError {
    if error.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE) {
        MigrationError::InsufficientPrivilege
    } else {
        failed_statement(error)
    }
}

/// Why a statement failed that needs no privilege of its own: a table lock
/// another session holds, or anything else.
fn failed_statement(error: &tokio_postgres::Error) -> MigrationError {
    if error.code() == Some(&SqlState::LOCK_NOT_AVAILABLE) {
        MigrationError::TableLocked
    } else {
        MigrationError::Unavailable
    }
}

async fn current_schema(transaction: &Transaction<'_>) -> Result<String, MigrationError> {
    let row = transaction
        .query_one("SELECT current_schema()", &[])
        .await
        .map_err(|_| MigrationError::Unavailable)?;
    row.try_get::<_, Option<String>>(0)
        .map_err(|_| MigrationError::Unavailable)?
        .filter(|schema| !schema.is_empty())
        .ok_or(MigrationError::MissingSchema)
}

async fn read_applied_versions(transaction: &Transaction<'_>) -> Result<Vec<i64>, MigrationError> {
    let statement = transaction
        .prepare("SELECT version, applied_at FROM session_schema_migrations ORDER BY version")
        .await
        .map_err(|error| match error.code() {
            Some(
                &SqlState::UNDEFINED_COLUMN
                | &SqlState::WRONG_OBJECT_TYPE
                | &SqlState::UNDEFINED_FUNCTION,
            ) => MigrationError::IncompatibleLedger,
            _ => failed_statement(&error),
        })?;
    let columns = statement.columns();
    if columns.len() != 2
        || columns[0].type_() != &Type::INT8
        || columns[1].type_() != &Type::TIMESTAMPTZ
    {
        return Err(MigrationError::IncompatibleLedger);
    }
    let rows = transaction
        .query(&statement, &[])
        .await
        .map_err(|_| MigrationError::Unavailable)?;
    let mut applied = Vec::with_capacity(rows.len());
    for row in &rows {
        let version = row
            .try_get::<_, i64>(0)
            .map_err(|_| MigrationError::IncompatibleLedger)?;
        applied.push(version);
    }
    Ok(applied)
}

/// Returns whether `migrations` carries strictly increasing positive versions.
const fn versions_increase(migrations: &[(i64, &str)]) -> bool {
    let mut previous = 0_i64;
    let mut index = 0;
    while index < migrations.len() {
        let version = migrations[index].0;
        if version <= previous {
            return false;
        }
        previous = version;
        index += 1;
    }
    true
}

/// Counts rows in `sessions` and `pending_sign_ins` by `key_version` after the
/// baseline migration and logs one warning per `(table, version)` not named by
/// `keys`. Unknown versions never refuse startup and no row is changed.
pub(crate) async fn warn_unconfigured_key_versions(
    client: &impl GenericClient,
    keys: &SealingKeys,
) -> Result<(), MigrationError> {
    let mut unconfigured = Vec::new();
    for (table, sql) in KEY_VERSION_COUNT_QUERIES {
        let rows = client
            .query(sql, &[])
            .await
            .map_err(|_| MigrationError::Unavailable)?;
        for row in &rows {
            let raw_version = row
                .try_get::<_, i64>(0)
                .map_err(|_| MigrationError::Unavailable)?;
            let raw_count = row
                .try_get::<_, i64>(1)
                .map_err(|_| MigrationError::Unavailable)?;
            let (version, count) = checked_version_count(raw_version, raw_count)?;
            if !keys.names_version(version) {
                unconfigured.push((table, version, count));
            }
        }
    }
    for (table, version, count) in unconfigured {
        emit_unconfigured_key_version(table, version, count);
    }
    Ok(())
}

fn checked_version_count(raw_version: i64, raw_count: i64) -> Result<(u32, u64), MigrationError> {
    let version = u32::try_from(raw_version).map_err(|_| MigrationError::Unavailable)?;
    let count = u64::try_from(raw_count).map_err(|_| MigrationError::Unavailable)?;
    Ok((version, count))
}

fn emit_unconfigured_key_version(table: &'static str, version: u32, count: u64) {
    tracing::warn!(
        table,
        version,
        count,
        "rows are sealed under a key version this configuration does not name"
    );
}

#[cfg(all(test, feature = "postgres-test"))]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    use tokio::sync::Barrier;
    use tokio_postgres::Client;
    use zeroize::Zeroizing;

    use super::*;
    use crate::store_postgres::tests::{
        capture_store_logs, connect, fresh_key, guarded, ok, Scratch,
    };
    use crate::store_postgres::{renewal_lock_key, try_renewal_lock};
    use crate::store_seal::{SealingKey, SealingKeys, NONCE_BYTES};

    const UNCONFIGURED_KEY_VERSION_MESSAGE: &str =
        "rows are sealed under a key version this configuration does not name";

    const V1_SQL: &str = "CREATE TABLE test_items ( \
         id integer PRIMARY KEY, \
         note text NOT NULL); \
         INSERT INTO test_items (id, note) VALUES (1, 'first');";

    const V2_SQL: &str = "ALTER TABLE test_items ADD COLUMN step integer NOT NULL DEFAULT 2; \
         INSERT INTO test_items (id, note, step) VALUES (2, 'second', 2);";

    const V3_SQL: &str = "INSERT INTO test_items (id, note, step) VALUES (3, 'third', 3);";

    const MIGRATIONS: [(i64, &str); 2] = [(1, V1_SQL), (2, V2_SQL)];

    const THREE_MIGRATIONS: [(i64, &str); 3] = [(1, V1_SQL), (2, V2_SQL), (3, V3_SQL)];

    pub(super) async fn empty_schema() -> Scratch {
        Scratch::create("session_mig", "", "create a scratch migration schema").await
    }

    pub(super) async fn recorded_versions(client: &Client) -> Vec<i64> {
        let rows = ok(
            guarded(
                client.query(
                    "SELECT version FROM session_schema_migrations ORDER BY version",
                    &[],
                ),
                "read the migration ledger in time",
            )
            .await,
            "read the migration ledger",
        );
        rows.iter()
            .map(|row| ok(row.try_get::<_, i64>(0), "read a ledger version"))
            .collect()
    }

    async fn item_count(client: &Client) -> i64 {
        let row = ok(
            guarded(
                client.query_one("SELECT count(*) FROM test_items", &[]),
                "count test items in time",
            )
            .await,
            "count test items",
        );
        ok(row.try_get::<_, i64>(0), "read item count")
    }

    async fn relation_exists(client: &Client, name: &str) -> bool {
        let row = ok(
            guarded(
                client.query_one("SELECT to_regclass($1)::text", &[&name]),
                "look up relation in time",
            )
            .await,
            "look up relation",
        );
        ok(row.try_get::<_, Option<String>>(0), "read relation name").is_some()
    }

    #[test]
    fn migration_versions_must_be_positive_and_strictly_increasing() {
        assert!(versions_increase(&[]));
        assert!(versions_increase(&[(1, "")]));
        assert!(versions_increase(&[(1, ""), (2, ""), (10, "")]));

        assert!(!versions_increase(&[(0, "")]));
        assert!(!versions_increase(&[(-1, "")]));
        assert!(!versions_increase(&[(1, ""), (1, "")]));
        assert!(!versions_increase(&[(2, ""), (1, "")]));
    }

    #[tokio::test]
    async fn repeated_and_incremental_runs_apply_each_migration_once() {
        let schema = empty_schema().await;
        let mut client = schema.connect().await;

        assert_eq!(
            guarded(
                migrate(&mut client, &MIGRATIONS[..1]),
                "apply the first migration in time",
            )
            .await,
            Ok(())
        );
        assert_eq!(recorded_versions(&client).await, vec![1]);
        assert_eq!(item_count(&client).await, 1);

        // Repeating the same slice applies nothing again; re-running V1_SQL
        // would fail because `CREATE TABLE test_items` is not idempotent.
        assert_eq!(
            guarded(
                migrate(&mut client, &MIGRATIONS[..1]),
                "repeat the first migration in time",
            )
            .await,
            Ok(())
        );
        assert_eq!(recorded_versions(&client).await, vec![1]);
        assert_eq!(item_count(&client).await, 1);

        // Extending the slice applies only the pending suffix.
        assert_eq!(
            guarded(
                migrate(&mut client, &MIGRATIONS),
                "apply the pending suffix in time",
            )
            .await,
            Ok(())
        );
        assert_eq!(recorded_versions(&client).await, vec![1, 2]);
        assert_eq!(item_count(&client).await, 2);

        // Repeating the full slice is a no-op.
        assert_eq!(
            guarded(
                migrate(&mut client, &MIGRATIONS),
                "repeat the full migration set in time",
            )
            .await,
            Ok(())
        );
        assert_eq!(recorded_versions(&client).await, vec![1, 2]);
        assert_eq!(item_count(&client).await, 2);

        schema.drop().await;
    }

    #[tokio::test]
    async fn a_migration_stops_waiting_for_a_held_table_lock() {
        let schema = empty_schema().await;
        let mut client = schema.connect().await;
        assert_eq!(migrate(&mut client, &MIGRATIONS[..1]).await, Ok(()));
        let reader = schema.connect().await;
        ok(
            reader
                .batch_execute("BEGIN; SELECT * FROM test_items")
                .await,
            "hold the table with a long read",
        );

        let refused = guarded(
            migrate(&mut client, &MIGRATIONS),
            "the wait for the table lock is bounded",
        )
        .await;
        assert_eq!(refused, Err(MigrationError::TableLocked));
        assert!(RuntimeGrantError::Migration(MigrationError::TableLocked)
            .to_string()
            .contains("another database session holds a lock on a session table"));
        assert_eq!(recorded_versions(&client).await, vec![1]);

        ok(reader.batch_execute("COMMIT").await, "end the long read");
        assert_eq!(migrate(&mut client, &MIGRATIONS).await, Ok(()));
        assert_eq!(recorded_versions(&client).await, vec![1, 2]);
        schema.drop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_fresh_runs_serialize_and_commit_once() {
        const REPLICAS: usize = 4;
        for _ in 0..4 {
            let schema = empty_schema().await;
            let start = Arc::new(Barrier::new(REPLICAS));
            let mut tasks = Vec::with_capacity(REPLICAS);
            for _ in 0..REPLICAS {
                let mut client = schema.connect().await;
                let start = Arc::clone(&start);
                tasks.push(tokio::spawn(async move {
                    start.wait().await;
                    guarded(
                        migrate(&mut client, &MIGRATIONS),
                        "concurrent fresh migration completes in time",
                    )
                    .await
                }));
            }
            for task in tasks {
                let outcome = ok(task.await, "join concurrent migration task");
                assert_eq!(outcome, Ok(()));
            }
            let verifier = schema.connect().await;
            assert_eq!(recorded_versions(&verifier).await, vec![1, 2]);
            assert_eq!(item_count(&verifier).await, 2);
            schema.drop().await;
        }
    }

    #[tokio::test]
    async fn the_migration_lock_is_two_argument_per_schema_and_independent_from_renewals() {
        let first = empty_schema().await;
        let second = empty_schema().await;
        let mut first_client = first.connect().await;
        let mut holder = connect().await;

        let hash_row = ok(
            guarded(
                holder.query_one("SELECT hashtext($1)", &[&first.name]),
                "hash schema name in time",
            )
            .await,
            "hash schema name",
        );
        let schema_hash = ok(hash_row.try_get::<_, i32>(0), "read schema hash");

        // Build a session key whose first eight bytes carry the exact same
        // bits as (MIGRATION_LOCK_CLASS, hashtext(first.name)) in the
        // one-argument renewal lock space.
        let mut renewal_key = [0_u8; 32];
        renewal_key[..4].copy_from_slice(&MIGRATION_LOCK_CLASS.to_be_bytes());
        renewal_key[4..8].copy_from_slice(&schema_hash.to_be_bytes());

        let renewal_tx = ok(holder.transaction().await, "open renewal lock transaction");
        assert_eq!(try_renewal_lock(&renewal_tx, &renewal_key).await, Ok(()));

        // The two-argument migration lock does not contend with the
        // one-argument renewal lock.
        assert_eq!(
            guarded(
                migrate(&mut first_client, &MIGRATIONS[..1]),
                "migrate under held renewal lock in time",
            )
            .await,
            Ok(())
        );
        ok(renewal_tx.commit().await, "release renewal lock");

        // Holding the two-argument lock on `second` serializes `second`
        // without blocking `first`.
        let blocker_tx = ok(holder.transaction().await, "open blocker transaction");
        ok(
            guarded(
                blocker_tx.execute(
                    "SELECT pg_advisory_xact_lock($1, hashtext($2))",
                    &[&MIGRATION_LOCK_CLASS, &second.name],
                ),
                "take second schema migration lock in time",
            )
            .await,
            "take second schema migration lock",
        );

        assert_eq!(
            guarded(
                migrate(&mut first_client, &MIGRATIONS),
                "migrate first schema while second is locked",
            )
            .await,
            Ok(())
        );

        let mut second_client = second.connect().await;
        let waiting = tokio::spawn(async move {
            guarded(
                migrate(&mut second_client, &MIGRATIONS),
                "migrate second schema once lock is released",
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!waiting.is_finished());

        ok(blocker_tx.commit().await, "release second schema lock");
        let outcome = ok(waiting.await, "join second schema migration");
        assert_eq!(outcome, Ok(()));
        let verifier = second.connect().await;
        assert_eq!(recorded_versions(&verifier).await, vec![1, 2]);

        first.drop().await;
        second.drop().await;
    }

    #[tokio::test]
    async fn unknown_or_missing_intermediate_versions_are_refused() {
        // Unknown version beyond the applied prefix.
        let unknown_schema = empty_schema().await;
        let mut client = unknown_schema.connect().await;
        assert_eq!(
            guarded(
                migrate(&mut client, &MIGRATIONS[..1]),
                "apply baseline in time",
            )
            .await,
            Ok(())
        );
        ok(
            guarded(
                client.execute(
                    "INSERT INTO session_schema_migrations (version, applied_at) VALUES (99, now())",
                    &[],
                ),
                "insert unknown version in time",
            )
            .await,
            "insert unknown version",
        );
        assert_eq!(
            guarded(
                migrate(&mut client, &MIGRATIONS),
                "refuse unknown version in time",
            )
            .await,
            Err(MigrationError::SchemaVersion)
        );
        assert_eq!(recorded_versions(&client).await, vec![1, 99]);
        assert_eq!(item_count(&client).await, 1);
        unknown_schema.drop().await;

        // Applied ledger carries a version newer than the known slice.
        let ahead_schema = empty_schema().await;
        let mut ahead = ahead_schema.connect().await;
        assert_eq!(
            guarded(
                migrate(&mut ahead, &THREE_MIGRATIONS),
                "apply three migrations in time",
            )
            .await,
            Ok(())
        );
        assert_eq!(
            guarded(
                migrate(&mut ahead, &MIGRATIONS),
                "refuse newer ledger in time",
            )
            .await,
            Err(MigrationError::SchemaVersion)
        );
        assert_eq!(recorded_versions(&ahead).await, vec![1, 2, 3]);
        ahead_schema.drop().await;

        // Missing intermediate version (`[1, 3]` instead of `[1, 2, 3]`).
        let gap_schema = empty_schema().await;
        let mut gap = gap_schema.connect().await;
        assert_eq!(
            guarded(
                migrate(&mut gap, &MIGRATIONS[..1]),
                "apply v1 before simulating gap",
            )
            .await,
            Ok(())
        );
        ok(
            guarded(
                gap.execute(
                    "INSERT INTO session_schema_migrations (version, applied_at) VALUES (3, now())",
                    &[],
                ),
                "insert version 3 leaving gap at 2",
            )
            .await,
            "insert version 3 leaving gap at 2",
        );
        assert_eq!(
            guarded(
                migrate(&mut gap, &THREE_MIGRATIONS),
                "refuse missing intermediate version in time",
            )
            .await,
            Err(MigrationError::SchemaVersion)
        );
        assert_eq!(recorded_versions(&gap).await, vec![1, 3]);
        assert_eq!(item_count(&gap).await, 1);
        gap_schema.drop().await;

        // Missing baseline version (`[2]` instead of `[1, 2]`).
        let no_base_schema = empty_schema().await;
        let mut no_base = no_base_schema.connect().await;
        assert_eq!(
            guarded(
                migrate(&mut no_base, &MIGRATIONS),
                "apply baseline and v2 in time",
            )
            .await,
            Ok(())
        );
        ok(
            guarded(
                no_base.execute(
                    "DELETE FROM session_schema_migrations WHERE version = 1",
                    &[],
                ),
                "delete baseline row in time",
            )
            .await,
            "delete baseline row",
        );
        assert_eq!(
            guarded(
                migrate(&mut no_base, &THREE_MIGRATIONS),
                "refuse missing baseline in time",
            )
            .await,
            Err(MigrationError::SchemaVersion)
        );
        assert_eq!(recorded_versions(&no_base).await, vec![2]);
        assert_eq!(item_count(&no_base).await, 2);
        no_base_schema.drop().await;
    }

    #[tokio::test]
    async fn incompatible_ledger_table_types_are_refused_without_panicking() {
        let foreign_ledgers = [
            "CREATE TABLE session_schema_migrations (version varchar PRIMARY KEY); \
             INSERT INTO session_schema_migrations VALUES ('20240101000000');",
            "CREATE TABLE session_schema_migrations ( \
             version varchar PRIMARY KEY, \
             applied_at timestamptz NOT NULL);",
            "CREATE TABLE session_schema_migrations ( \
             version varchar PRIMARY KEY, \
             applied_at timestamptz NOT NULL); \
             INSERT INTO session_schema_migrations VALUES ('20240101000000', now());",
            "CREATE TABLE session_schema_migrations ( \
             version integer PRIMARY KEY, \
             applied_at timestamptz NOT NULL); \
             INSERT INTO session_schema_migrations VALUES (1, now());",
            "CREATE TABLE session_schema_migrations ( \
             version bigint PRIMARY KEY, \
             applied_at text NOT NULL);",
            "CREATE TABLE session_schema_migrations ( \
             version bigint, \
             applied_at timestamptz NOT NULL); \
             INSERT INTO session_schema_migrations VALUES (NULL, now());",
        ];

        for ddl in foreign_ledgers {
            let schema = Scratch::create(
                "session_mig_bad",
                ddl,
                "create a scratch schema with an incompatible ledger",
            )
            .await;
            let mut client = schema.connect().await;
            assert_eq!(
                guarded(
                    migrate(&mut client, &MIGRATIONS),
                    "refuse incompatible ledger in time",
                )
                .await,
                Err(MigrationError::IncompatibleLedger)
            );
            assert!(!relation_exists(&client, "test_items").await);
            schema.drop().await;
        }
    }

    #[tokio::test]
    async fn an_interrupted_migration_commits_neither_schema_nor_ledger_changes() {
        // Interruption in a later migration statement rolls back earlier
        // migrations and the ledger table creation.
        let sql_fail_schema = empty_schema().await;
        let mut sql_fail = sql_fail_schema.connect().await;
        let broken: [(i64, &str); 2] = [(1, V1_SQL), (2, "SELECT 1 / 0;")];
        assert_eq!(
            guarded(
                migrate(&mut sql_fail, &broken),
                "interrupted SQL migration fails in time",
            )
            .await,
            Err(MigrationError::Unavailable)
        );
        assert!(!relation_exists(&sql_fail, "test_items").await);
        assert!(!relation_exists(&sql_fail, "session_schema_migrations").await);
        sql_fail_schema.drop().await;

        // Interruption while recording a migration's ledger row rolls back
        // both schema changes and any earlier version rows in the same run.
        let trigger_ddl = "CREATE TABLE session_schema_migrations ( \
             version bigint PRIMARY KEY CHECK (version > 0), \
             applied_at timestamptz NOT NULL); \
             CREATE FUNCTION interrupt_ledger() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN \
                 IF NEW.version = 2 THEN \
                     RAISE EXCEPTION 'interrupted before ledger row committed'; \
                 END IF; \
                 RETURN NEW; \
             END; $$; \
             CREATE TRIGGER interrupt_ledger BEFORE INSERT ON session_schema_migrations \
             FOR EACH ROW EXECUTE FUNCTION interrupt_ledger();";
        let trigger_schema = Scratch::create(
            "session_mig_int",
            trigger_ddl,
            "create schema with interrupting ledger trigger",
        )
        .await;
        let mut client = trigger_schema.connect().await;
        assert_eq!(
            guarded(
                migrate(&mut client, &MIGRATIONS),
                "interrupted ledger insert fails in time",
            )
            .await,
            Err(MigrationError::Unavailable)
        );
        assert!(!relation_exists(&client, "test_items").await);
        assert!(recorded_versions(&client).await.is_empty());

        // Once the interruption is removed, the next startup applies the
        // complete set cleanly.
        ok(
            guarded(
                client.batch_execute("DROP TRIGGER interrupt_ledger ON session_schema_migrations"),
                "drop interrupting trigger in time",
            )
            .await,
            "drop interrupting trigger",
        );
        assert_eq!(
            guarded(
                migrate(&mut client, &MIGRATIONS),
                "apply migrations after interruption ends",
            )
            .await,
            Ok(())
        );
        assert_eq!(recorded_versions(&client).await, vec![1, 2]);
        assert_eq!(item_count(&client).await, 2);
        trigger_schema.drop().await;

        // Interruption at commit rolls back both schema and ledger rows.
        let commit_ddl = "CREATE TABLE session_schema_migrations ( \
             version bigint PRIMARY KEY CHECK (version > 0), \
             applied_at timestamptz NOT NULL); \
             CREATE FUNCTION refuse_ledger_commit() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN RAISE EXCEPTION 'synthetic commit refusal'; END; $$; \
             CREATE CONSTRAINT TRIGGER refuse_ledger_commit \
             AFTER INSERT ON session_schema_migrations \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW \
             EXECUTE FUNCTION refuse_ledger_commit();";
        let commit_schema = Scratch::create(
            "session_mig_cmt",
            commit_ddl,
            "create schema refusing ledger commit",
        )
        .await;
        let mut commit_client = commit_schema.connect().await;
        assert_eq!(
            guarded(
                migrate(&mut commit_client, &MIGRATIONS),
                "refused commit fails in time",
            )
            .await,
            Err(MigrationError::Unavailable)
        );
        assert!(!relation_exists(&commit_client, "test_items").await);
        assert!(recorded_versions(&commit_client).await.is_empty());
        commit_schema.drop().await;
    }

    #[tokio::test]
    async fn a_missing_current_schema_is_refused_without_fallback() {
        let suffix = format!("{:016x}", renewal_lock_key(&fresh_key()));
        let probe_table = format!("session_missing_probe_{suffix}");
        let probe_sql = format!("CREATE TABLE {probe_table} (id integer PRIMARY KEY);");
        let probe = [(1, probe_sql.as_str())];

        // Empty search_path.
        let mut empty_path = connect().await;
        ok(
            guarded(
                empty_path.batch_execute("SET search_path TO ''"),
                "clear search_path in time",
            )
            .await,
            "clear search_path",
        );
        assert_eq!(
            guarded(
                migrate(&mut empty_path, &probe),
                "refuse empty search_path in time",
            )
            .await,
            Err(MigrationError::MissingSchema)
        );
        let ping_row = ok(
            empty_path.query_one("SELECT 1", &[]).await,
            "connection stays usable after missing schema refusal",
        );
        assert_eq!(ok(ping_row.try_get::<_, i32>(0), "read ping result"), 1);

        // Nonexistent schema on search_path.
        let missing_name = format!("session_missing_schema_{suffix}");
        let mut missing_path = connect().await;
        ok(
            guarded(
                missing_path.batch_execute(&format!("SET search_path TO {missing_name}")),
                "set nonexistent search_path in time",
            )
            .await,
            "set nonexistent search_path",
        );
        assert_eq!(
            guarded(
                migrate(&mut missing_path, &probe),
                "refuse nonexistent schema in time",
            )
            .await,
            Err(MigrationError::MissingSchema)
        );

        // Scratch schema dropped before migration runs.
        let dropped = empty_schema().await;
        let mut dropped_client = dropped.connect().await;
        dropped.drop().await;
        assert_eq!(
            guarded(
                migrate(&mut dropped_client, &probe),
                "refuse dropped schema in time",
            )
            .await,
            Err(MigrationError::MissingSchema)
        );

        // Confirm no fallback schema (such as `public`) received the probe table.
        let check = connect().await;
        let count_row = ok(
            guarded(
                check.query_one(
                    "SELECT count(*) FROM pg_class WHERE relname = $1",
                    &[&probe_table],
                ),
                "verify probe table absent in time",
            )
            .await,
            "verify probe table absent",
        );
        assert_eq!(ok(count_row.try_get::<_, i64>(0), "read probe count"), 0);
    }

    pub(super) fn assert_sql_state<T>(
        result: Result<T, tokio_postgres::Error>,
        expected: &SqlState,
        what: &str,
    ) {
        let error = match result {
            Ok(_) => panic!("{what}: expected rejection"),
            Err(error) => error,
        };
        assert_eq!(error.code(), Some(expected), "{what}");
    }

    #[test]
    fn store_migrations_starts_at_baseline_version_one() {
        let versions: Vec<i64> = STORE_MIGRATIONS
            .iter()
            .map(|(version, _)| *version)
            .collect();
        assert_eq!(versions, [1, 2]);
        assert!(versions_increase(STORE_MIGRATIONS));
        assert!(STORE_MIGRATIONS
            .iter()
            .all(|(_, sql)| !sql.trim().is_empty()));
    }

    async fn row_count(client: &Client, table: &str) -> i64 {
        let row = ok(
            guarded(
                client.query_one(&format!("SELECT count(*) FROM {table}"), &[]),
                "count rows in time",
            )
            .await,
            "count rows",
        );
        ok(row.try_get::<_, i64>(0), "read the row count")
    }

    async fn store_row_counts(client: &Client) -> [i64; 3] {
        [
            row_count(client, "sessions").await,
            row_count(client, "pending_sign_ins").await,
            row_count(client, "review_tokens").await,
        ]
    }

    /// One session, its review entry, and one sign-in in progress.
    async fn add_store_rows(client: &Client) {
        insert_session_versions(client, &[7]).await;
        insert_pending_versions(client, &[7]).await;
        ok(
            guarded(
                client.execute(
                    "INSERT INTO review_tokens (bearer_digest, session_key, expires_at) \
                     SELECT session_key, session_key, statement_timestamp() + interval '1 hour' \
                     FROM sessions",
                    &[],
                ),
                "add a review entry in time",
            )
            .await,
            "add a review entry",
        );
    }

    #[tokio::test]
    async fn upgrading_signs_everyone_out_once() {
        let schema = empty_schema().await;
        let mut client = schema.connect().await;
        assert_eq!(
            guarded(
                migrate(&mut client, &STORE_MIGRATIONS[..1]),
                "apply the baseline in time",
            )
            .await,
            Ok(())
        );
        add_store_rows(&client).await;
        assert_eq!(store_row_counts(&client).await, [1, 1, 1]);

        assert_eq!(
            guarded(migrate(&mut client, STORE_MIGRATIONS), "upgrade in time").await,
            Ok(())
        );
        assert_eq!(recorded_versions(&client).await, vec![1, 2]);
        assert_eq!(store_row_counts(&client).await, [0, 0, 0]);

        // Rows written after the upgrade stay through a second run.
        add_store_rows(&client).await;
        assert_eq!(
            guarded(migrate(&mut client, STORE_MIGRATIONS), "rerun in time").await,
            Ok(())
        );
        assert_eq!(recorded_versions(&client).await, vec![1, 2]);
        assert_eq!(store_row_counts(&client).await, [1, 1, 1]);
        schema.drop().await;
    }

    #[tokio::test]
    async fn store_baseline_migration_is_idempotent_and_creates_only_the_ruled_indexes() {
        let schema = empty_schema().await;
        let mut client = schema.connect().await;

        assert_eq!(
            guarded(
                migrate(&mut client, STORE_MIGRATIONS),
                "apply baseline store migration in time",
            )
            .await,
            Ok(())
        );
        assert_eq!(recorded_versions(&client).await, vec![1, 2]);

        assert_eq!(
            guarded(
                migrate(&mut client, STORE_MIGRATIONS),
                "repeat baseline store migration in time",
            )
            .await,
            Ok(())
        );
        assert_eq!(recorded_versions(&client).await, vec![1, 2]);

        let table_rows = ok(
            guarded(
                client.query(
                    "SELECT c.relname::text \
                     FROM pg_catalog.pg_class AS c \
                     JOIN pg_catalog.pg_namespace AS ns ON ns.oid = c.relnamespace \
                     WHERE ns.nspname = current_schema() \
                       AND c.relkind = 'r' \
                       AND c.relname <> 'session_schema_migrations' \
                     ORDER BY c.relname",
                    &[],
                ),
                "read store tables in time",
            )
            .await,
            "read store tables",
        );
        let tables: Vec<String> = table_rows
            .iter()
            .map(|row| ok(row.try_get::<_, String>(0), "read table name"))
            .collect();
        assert_eq!(
            tables,
            vec!["pending_sign_ins", "review_tokens", "sessions"]
        );

        let index_rows = ok(
            guarded(
                client.query(
                    "SELECT \
                         table_class.relname::text, \
                         idx.indisprimary, \
                         ( \
                             SELECT array_agg( \
                                 pg_catalog.pg_get_indexdef(idx.indexrelid, position, false) \
                                 ORDER BY position \
                             ) \
                             FROM pg_catalog.generate_series(1, idx.indnatts) AS positions(position) \
                         ) \
                     FROM pg_catalog.pg_index AS idx \
                     JOIN pg_catalog.pg_class AS table_class ON table_class.oid = idx.indrelid \
                     JOIN pg_catalog.pg_namespace AS ns ON ns.oid = table_class.relnamespace \
                     WHERE ns.nspname = current_schema() \
                       AND table_class.relname <> 'session_schema_migrations'",
                    &[],
                ),
                "read store indexes in time",
            )
            .await,
            "read store indexes",
        );
        let mut indexes: Vec<(String, bool, Vec<String>)> = index_rows
            .iter()
            .map(|row| {
                (
                    ok(row.try_get::<_, String>(0), "read index table"),
                    ok(row.try_get::<_, bool>(1), "read index primary flag"),
                    ok(row.try_get::<_, Vec<String>>(2), "read index columns"),
                )
            })
            .collect();
        indexes.sort_by(|left, right| {
            (&left.0, !left.1, &left.2).cmp(&(&right.0, !right.1, &right.2))
        });

        let expected: Vec<(String, bool, Vec<String>)> = vec![
            (
                "pending_sign_ins".to_owned(),
                true,
                vec!["flow_key".to_owned()],
            ),
            (
                "review_tokens".to_owned(),
                true,
                vec!["bearer_digest".to_owned(), "session_key".to_owned()],
            ),
            (
                "review_tokens".to_owned(),
                false,
                vec!["session_key".to_owned()],
            ),
            ("sessions".to_owned(), true, vec!["session_key".to_owned()]),
            ("sessions".to_owned(), false, vec!["deadline".to_owned()]),
            (
                "sessions".to_owned(),
                false,
                vec!["person_digest".to_owned()],
            ),
        ];
        assert_eq!(indexes, expected);

        schema.drop().await;
    }

    #[tokio::test]
    async fn store_baseline_rows_preserve_identity_order_renew_defaults_boundaries_and_cascade() {
        let schema = empty_schema().await;
        let mut client = schema.connect().await;
        assert_eq!(
            guarded(
                migrate(&mut client, STORE_MIGRATIONS),
                "apply baseline store migration in time",
            )
            .await,
            Ok(())
        );

        let person = fresh_key();
        let first_session = fresh_key();
        let second_session = fresh_key();
        let rolled_back_session = fresh_key();
        let nonce = [0x24_u8; NONCE_BYTES];
        let sealed = [0xaa_u8; 32];
        let max_version = i64::from(u32::MAX);

        let first = ok(
            guarded(
                client.query_one(
                    "INSERT INTO sessions ( \
                         session_key, person_digest, deadline, last_seen, \
                         key_version, nonce, sealed \
                     ) VALUES ( \
                         $1, $2, statement_timestamp() + interval '1 hour', \
                         statement_timestamp(), $3, $4, $5 \
                     ) RETURNING admitted, renew_failures, renew_retry_at, key_version",
                    &[
                        &first_session.as_slice(),
                        &person.as_slice(),
                        &0_i64,
                        &nonce.as_slice(),
                        &sealed.as_slice(),
                    ],
                ),
                "insert first session in time",
            )
            .await,
            "insert first session",
        );
        let first_admitted: i64 = ok(first.try_get(0), "read first admitted");
        assert_eq!(ok(first.try_get::<_, i32>(1), "read renew_failures"), 0);
        assert!(ok(
            first.try_get::<_, Option<SystemTime>>(2),
            "read renew_retry_at"
        )
        .is_none());
        assert_eq!(ok(first.try_get::<_, i64>(3), "read min key_version"), 0);

        // `admitted` is GENERATED ALWAYS AS IDENTITY, so explicit values are refused.
        assert_sql_state(
            guarded(
                client.execute(
                    "INSERT INTO sessions ( \
                         session_key, person_digest, admitted, deadline, last_seen, \
                         key_version, nonce, sealed \
                     ) VALUES ( \
                         $1, $2, 999, statement_timestamp() + interval '1 hour', \
                         statement_timestamp(), 0, $3, $4 \
                     )",
                    &[
                        &second_session.as_slice(),
                        &person.as_slice(),
                        &nonce.as_slice(),
                        &sealed.as_slice(),
                    ],
                ),
                "refuse explicit admitted value in time",
            )
            .await,
            &SqlState::from_code("428C9"),
            "explicit admitted insert",
        );

        // A rolled-back insert advances the identity sequence; gaps are allowed
        // while subsequent inserts remain strictly ordered.
        let rolled_back = ok(
            guarded(client.transaction(), "open rollback transaction in time").await,
            "open rollback transaction",
        );
        ok(
            guarded(
                rolled_back.execute(
                    "INSERT INTO sessions ( \
                         session_key, person_digest, deadline, last_seen, \
                         key_version, nonce, sealed \
                     ) VALUES ( \
                         $1, $2, statement_timestamp() + interval '1 hour', \
                         statement_timestamp(), 0, $3, $4 \
                     )",
                    &[
                        &rolled_back_session.as_slice(),
                        &person.as_slice(),
                        &nonce.as_slice(),
                        &sealed.as_slice(),
                    ],
                ),
                "insert rolled-back session in time",
            )
            .await,
            "insert rolled-back session",
        );
        ok(
            guarded(rolled_back.rollback(), "roll back gap insert in time").await,
            "roll back gap insert",
        );

        let second = ok(
            guarded(
                client.query_one(
                    "INSERT INTO sessions ( \
                         session_key, person_digest, deadline, last_seen, \
                         key_version, nonce, sealed \
                     ) VALUES ( \
                         $1, $2, statement_timestamp() + interval '1 hour', \
                         statement_timestamp(), $3, $4, $5 \
                     ) RETURNING admitted, renew_failures, renew_retry_at, key_version",
                    &[
                        &second_session.as_slice(),
                        &person.as_slice(),
                        &max_version,
                        &nonce.as_slice(),
                        &sealed.as_slice(),
                    ],
                ),
                "insert second session in time",
            )
            .await,
            "insert second session",
        );
        let second_admitted: i64 = ok(second.try_get(0), "read second admitted");
        assert!(second_admitted > first_admitted + 1);
        assert_eq!(ok(second.try_get::<_, i32>(1), "read renew_failures"), 0);
        assert!(ok(
            second.try_get::<_, Option<SystemTime>>(2),
            "read renew_retry_at"
        )
        .is_none());
        assert_eq!(
            ok(second.try_get::<_, i64>(3), "read max key_version"),
            max_version
        );

        // Pending sign-ins accept both boundary key versions.
        for version in [0_i64, max_version] {
            let flow = fresh_key();
            let row = ok(
                guarded(
                    client.query_one(
                        "INSERT INTO pending_sign_ins ( \
                             flow_key, deadline, key_version, nonce, sealed \
                         ) VALUES ( \
                             $1, statement_timestamp() + interval '5 minutes', $2, $3, $4 \
                         ) RETURNING key_version",
                        &[
                            &flow.as_slice(),
                            &version,
                            &nonce.as_slice(),
                            &sealed.as_slice(),
                        ],
                    ),
                    "insert boundary pending sign-in in time",
                )
                .await,
                "insert boundary pending sign-in",
            );
            assert_eq!(
                ok(row.try_get::<_, i64>(0), "read pending key_version"),
                version
            );
        }

        // Review tokens allow one bearer across two sessions and multiple
        // bearers per session, reject duplicate (bearer_digest, session_key),
        // and cascade on session deletion.
        let bearer_a = fresh_key();
        let bearer_b = fresh_key();
        for (bearer, session) in [
            (&bearer_a, &first_session),
            (&bearer_a, &second_session),
            (&bearer_b, &first_session),
        ] {
            let inserted = ok(
                guarded(
                    client.execute(
                        "INSERT INTO review_tokens (bearer_digest, session_key, expires_at) \
                         VALUES ($1, $2, statement_timestamp() + interval '5 minutes')",
                        &[&bearer.as_slice(), &session.as_slice()],
                    ),
                    "insert review token in time",
                )
                .await,
                "insert review token",
            );
            assert_eq!(inserted, 1);
        }
        assert_sql_state(
            guarded(
                client.execute(
                    "INSERT INTO review_tokens (bearer_digest, session_key, expires_at) \
                     VALUES ($1, $2, statement_timestamp() + interval '5 minutes')",
                    &[&bearer_a.as_slice(), &first_session.as_slice()],
                ),
                "refuse duplicate review token in time",
            )
            .await,
            &SqlState::UNIQUE_VIOLATION,
            "duplicate (bearer_digest, session_key)",
        );

        let deleted = ok(
            guarded(
                client.execute(
                    "DELETE FROM sessions WHERE session_key = $1",
                    &[&first_session.as_slice()],
                ),
                "delete first session in time",
            )
            .await,
            "delete first session",
        );
        assert_eq!(deleted, 1);

        let remaining = ok(
            guarded(
                client.query("SELECT bearer_digest, session_key FROM review_tokens", &[]),
                "read remaining review tokens in time",
            )
            .await,
            "read remaining review tokens",
        );
        assert_eq!(remaining.len(), 1);
        assert_eq!(
            ok(
                remaining[0].try_get::<_, &[u8]>(0),
                "read remaining bearer_digest"
            ),
            bearer_a.as_slice()
        );
        assert_eq!(
            ok(
                remaining[0].try_get::<_, &[u8]>(1),
                "read remaining session_key"
            ),
            second_session.as_slice()
        );

        schema.drop().await;
    }

    #[tokio::test]
    async fn store_baseline_tables_reject_out_of_range_versions_and_bad_lengths() {
        let schema = empty_schema().await;
        let mut client = schema.connect().await;
        assert_eq!(
            guarded(
                migrate(&mut client, STORE_MIGRATIONS),
                "apply baseline store migration in time",
            )
            .await,
            Ok(())
        );

        let valid_session = fresh_key();
        let valid_person = fresh_key();
        let valid_bearer = fresh_key();
        let valid_nonce = [0x24_u8; NONCE_BYTES];
        let sealed = [0xbb_u8; 32];
        let short_digest = [0x11_u8; 31];
        let long_digest = [0x11_u8; 33];
        let short_nonce = [0x22_u8; NONCE_BYTES - 1];
        let long_nonce = [0x22_u8; NONCE_BYTES + 1];
        let above_u32 = i64::from(u32::MAX) + 1;

        ok(
            guarded(
                client.execute(
                    "INSERT INTO sessions ( \
                         session_key, person_digest, deadline, last_seen, \
                         key_version, nonce, sealed \
                     ) VALUES ( \
                         $1, $2, statement_timestamp() + interval '1 hour', \
                         statement_timestamp(), 1, $3, $4 \
                     )",
                    &[
                        &valid_session.as_slice(),
                        &valid_person.as_slice(),
                        &valid_nonce.as_slice(),
                        &sealed.as_slice(),
                    ],
                ),
                "insert parent session in time",
            )
            .await,
            "insert parent session",
        );

        struct BadSession<'a> {
            session_key: &'a [u8],
            person_digest: &'a [u8],
            version: i64,
            nonce: &'a [u8],
            case: &'a str,
        }

        let fresh_session = fresh_key();
        let bad_sessions = [
            BadSession {
                session_key: &fresh_session,
                person_digest: &valid_person,
                version: -1,
                nonce: &valid_nonce,
                case: "sessions key_version -1",
            },
            BadSession {
                session_key: &fresh_session,
                person_digest: &valid_person,
                version: above_u32,
                nonce: &valid_nonce,
                case: "sessions key_version u32::MAX + 1",
            },
            BadSession {
                session_key: &short_digest,
                person_digest: &valid_person,
                version: 1,
                nonce: &valid_nonce,
                case: "sessions 31-byte session_key",
            },
            BadSession {
                session_key: &long_digest,
                person_digest: &valid_person,
                version: 1,
                nonce: &valid_nonce,
                case: "sessions 33-byte session_key",
            },
            BadSession {
                session_key: &fresh_session,
                person_digest: &short_digest,
                version: 1,
                nonce: &valid_nonce,
                case: "sessions 31-byte person_digest",
            },
            BadSession {
                session_key: &fresh_session,
                person_digest: &long_digest,
                version: 1,
                nonce: &valid_nonce,
                case: "sessions 33-byte person_digest",
            },
            BadSession {
                session_key: &fresh_session,
                person_digest: &valid_person,
                version: 1,
                nonce: &short_nonce,
                case: "sessions short nonce",
            },
            BadSession {
                session_key: &fresh_session,
                person_digest: &valid_person,
                version: 1,
                nonce: &long_nonce,
                case: "sessions long nonce",
            },
        ];
        for bad in bad_sessions {
            assert_sql_state(
                guarded(
                    client.execute(
                        "INSERT INTO sessions ( \
                             session_key, person_digest, deadline, last_seen, \
                             key_version, nonce, sealed \
                         ) VALUES ( \
                             $1, $2, statement_timestamp() + interval '1 hour', \
                             statement_timestamp(), $3, $4, $5 \
                         )",
                        &[
                            &bad.session_key,
                            &bad.person_digest,
                            &bad.version,
                            &bad.nonce,
                            &sealed.as_slice(),
                        ],
                    ),
                    "reject invalid session row in time",
                )
                .await,
                &SqlState::CHECK_VIOLATION,
                bad.case,
            );
        }

        let valid_flow = fresh_key();
        let bad_pending: [(&[u8], i64, &[u8], &str); 6] = [
            (&valid_flow, -1, &valid_nonce, "pending key_version -1"),
            (
                &valid_flow,
                above_u32,
                &valid_nonce,
                "pending key_version u32::MAX + 1",
            ),
            (&short_digest, 1, &valid_nonce, "pending 31-byte flow_key"),
            (&long_digest, 1, &valid_nonce, "pending 33-byte flow_key"),
            (&valid_flow, 1, &short_nonce, "pending short nonce"),
            (&valid_flow, 1, &long_nonce, "pending long nonce"),
        ];
        for (flow_key, version, nonce, case) in bad_pending {
            assert_sql_state(
                guarded(
                    client.execute(
                        "INSERT INTO pending_sign_ins ( \
                             flow_key, deadline, key_version, nonce, sealed \
                         ) VALUES ( \
                             $1, statement_timestamp() + interval '5 minutes', $2, $3, $4 \
                         )",
                        &[&flow_key, &version, &nonce, &sealed.as_slice()],
                    ),
                    "reject invalid pending row in time",
                )
                .await,
                &SqlState::CHECK_VIOLATION,
                case,
            );
        }

        let bad_review_lengths: [(&[u8], &[u8], &str); 4] = [
            (
                &short_digest,
                &valid_session,
                "review_tokens 31-byte bearer_digest",
            ),
            (
                &long_digest,
                &valid_session,
                "review_tokens 33-byte bearer_digest",
            ),
            (
                &valid_bearer,
                &short_digest,
                "review_tokens 31-byte session_key",
            ),
            (
                &valid_bearer,
                &long_digest,
                "review_tokens 33-byte session_key",
            ),
        ];
        for (bearer, session, case) in bad_review_lengths {
            assert_sql_state(
                guarded(
                    client.execute(
                        "INSERT INTO review_tokens (bearer_digest, session_key, expires_at) \
                         VALUES ($1, $2, statement_timestamp() + interval '5 minutes')",
                        &[&bearer, &session],
                    ),
                    "reject invalid review token length in time",
                )
                .await,
                &SqlState::CHECK_VIOLATION,
                case,
            );
        }

        let unknown_session = fresh_key();
        assert_sql_state(
            guarded(
                client.execute(
                    "INSERT INTO review_tokens (bearer_digest, session_key, expires_at) \
                     VALUES ($1, $2, statement_timestamp() + interval '5 minutes')",
                    &[&valid_bearer.as_slice(), &unknown_session.as_slice()],
                ),
                "reject missing parent session in time",
            )
            .await,
            &SqlState::FOREIGN_KEY_VIOLATION,
            "review_tokens missing parent session",
        );

        schema.drop().await;
    }

    #[tokio::test]
    async fn applied_at_uses_statement_timestamp_and_broken_rollback_is_unavailable() {
        let timed_schema = empty_schema().await;
        let mut timed_client = timed_schema.connect().await;
        let timed: [(i64, &str); 2] = [(1, "SELECT 1;"), (2, "SELECT pg_sleep(0.02);")];
        assert_eq!(
            guarded(
                migrate(&mut timed_client, &timed),
                "apply timed migrations in time",
            )
            .await,
            Ok(())
        );
        let row = ok(
            guarded(
                timed_client.query_one(
                    "SELECT (SELECT applied_at FROM session_schema_migrations WHERE version = 2) \
                     > (SELECT applied_at FROM session_schema_migrations WHERE version = 1)",
                    &[],
                ),
                "compare applied_at timestamps in time",
            )
            .await,
            "compare applied_at timestamps",
        );
        assert!(ok(row.try_get::<_, bool>(0), "read timestamp comparison"));
        timed_schema.drop().await;

        let broken_schema = empty_schema().await;
        let mut broken_client = broken_schema.connect().await;
        let broken: [(i64, &str); 1] = [(1, "SELECT pg_terminate_backend(pg_backend_pid());")];
        assert_eq!(
            guarded(
                migrate(&mut broken_client, &broken),
                "terminated migration connection fails in time",
            )
            .await,
            Err(MigrationError::Unavailable)
        );
        let check = broken_schema.connect().await;
        assert!(!relation_exists(&check, "session_schema_migrations").await);
        broken_schema.drop().await;
    }

    fn assert_unconfigured_warnings(events: &[serde_json::Value], expected: &[(&str, u32, u64)]) {
        assert_eq!(events.len(), expected.len());
        for (event, &(table, version, count)) in events.iter().zip(expected.iter()) {
            assert_eq!(
                event.get("level").and_then(serde_json::Value::as_str),
                Some("WARN")
            );
            let fields = ok(
                event
                    .get("fields")
                    .and_then(serde_json::Value::as_object)
                    .ok_or(()),
                "captured warning fields",
            );
            assert_eq!(fields.len(), 4);
            assert_eq!(
                fields.get("message").and_then(serde_json::Value::as_str),
                Some(UNCONFIGURED_KEY_VERSION_MESSAGE)
            );
            assert_eq!(
                fields.get("table").and_then(serde_json::Value::as_str),
                Some(table)
            );
            assert_eq!(
                fields.get("version").and_then(serde_json::Value::as_u64),
                Some(u64::from(version))
            );
            assert_eq!(
                fields.get("count").and_then(serde_json::Value::as_u64),
                Some(count)
            );
        }
    }

    fn sealing_keys(current: u32, previous: Option<u32>) -> SealingKeys {
        ok(
            SealingKeys::new(
                SealingKey::new(current, Zeroizing::new([0x33; 32])),
                previous.map(|version| SealingKey::new(version, Zeroizing::new([0x44; 32]))),
            ),
            "build sealing keys",
        )
    }

    async fn migrated_store_schema() -> (Scratch, Client) {
        let schema = empty_schema().await;
        let mut client = schema.connect().await;
        assert_eq!(
            guarded(
                migrate(&mut client, STORE_MIGRATIONS),
                "apply baseline store migration in time",
            )
            .await,
            Ok(())
        );
        (schema, client)
    }

    async fn insert_session_versions(client: &Client, versions: &[i64]) {
        let person = fresh_key();
        let nonce = [0x24_u8; NONCE_BYTES];
        let sealed = b"synthetic-session-canary";
        for &version in versions {
            let session = fresh_key();
            ok(
                guarded(
                    client.execute(
                        "INSERT INTO sessions ( \
                             session_key, person_digest, deadline, last_seen, \
                             key_version, nonce, sealed \
                         ) VALUES ( \
                             $1, $2, statement_timestamp() + interval '1 hour', \
                             statement_timestamp(), $3, $4, $5 \
                         )",
                        &[
                            &session.as_slice(),
                            &person.as_slice(),
                            &version,
                            &nonce.as_slice(),
                            &sealed.as_slice(),
                        ],
                    ),
                    "insert session row in time",
                )
                .await,
                "insert session row",
            );
        }
    }

    async fn insert_pending_versions(client: &Client, versions: &[i64]) {
        let nonce = [0x24_u8; NONCE_BYTES];
        let sealed = b"synthetic-pending-canary";
        for &version in versions {
            let flow = fresh_key();
            ok(
                guarded(
                    client.execute(
                        "INSERT INTO pending_sign_ins ( \
                             flow_key, deadline, key_version, nonce, sealed \
                         ) VALUES ( \
                             $1, statement_timestamp() + interval '5 minutes', $2, $3, $4 \
                         )",
                        &[
                            &flow.as_slice(),
                            &version,
                            &nonce.as_slice(),
                            &sealed.as_slice(),
                        ],
                    ),
                    "insert pending row in time",
                )
                .await,
                "insert pending row",
            );
        }
    }

    async fn table_version_counts(client: &Client, table: &str) -> Vec<(i64, i64)> {
        let sql = match table {
            "sessions" => {
                "SELECT key_version, count(*) FROM sessions GROUP BY key_version ORDER BY key_version"
            }
            "pending_sign_ins" => {
                "SELECT key_version, count(*) FROM pending_sign_ins GROUP BY key_version ORDER BY key_version"
            }
            _ => panic!("unexpected table name"),
        };
        let rows = ok(
            guarded(client.query(sql, &[]), "read version counts in time").await,
            "read version counts",
        );
        rows.iter()
            .map(|row| {
                (
                    ok(row.try_get::<_, i64>(0), "read key_version"),
                    ok(row.try_get::<_, i64>(1), "read count"),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn unconfigured_key_version_warning_format_and_decode_bounds() {
        assert_eq!(checked_version_count(0, 1), Ok((0, 1)));
        assert_eq!(
            checked_version_count(i64::from(u32::MAX), 42),
            Ok((u32::MAX, 42))
        );
        assert_eq!(
            checked_version_count(-1, 1),
            Err(MigrationError::Unavailable)
        );
        assert_eq!(
            checked_version_count(i64::from(u32::MAX) + 1, 1),
            Err(MigrationError::Unavailable)
        );
        assert_eq!(
            checked_version_count(1, -1),
            Err(MigrationError::Unavailable)
        );

        let ((), raw, events) = capture_store_logs(async {
            emit_unconfigured_key_version("sessions", 9, 3);
            emit_unconfigured_key_version("pending_sign_ins", u32::MAX, 2);
        })
        .await;
        assert_unconfigured_warnings(
            &events,
            &[("sessions", 9, 3), ("pending_sign_ins", u32::MAX, 2)],
        );
        assert!(raw.contains(UNCONFIGURED_KEY_VERSION_MESSAGE));
    }

    #[tokio::test]
    async fn startup_key_version_check_warns_once_per_unconfigured_table_version_without_blocking_or_mutating(
    ) {
        let (schema, client) = migrated_store_schema().await;
        let both_keys = sealing_keys(2, Some(1));

        // Empty tables emit no warnings and do not refuse startup.
        let (outcome, _, events) = capture_store_logs(guarded(
            warn_unconfigured_key_versions(&client, &both_keys),
            "check empty tables in time",
        ))
        .await;
        assert_eq!(outcome, Ok(()));
        assert!(events.is_empty());

        // Rows sealed under either current or previous emit no warning.
        insert_session_versions(&client, &[1, 2]).await;
        insert_pending_versions(&client, &[1, 2]).await;
        let (outcome, _, events) = capture_store_logs(guarded(
            warn_unconfigured_key_versions(&client, &both_keys),
            "check configured versions in time",
        ))
        .await;
        assert_eq!(outcome, Ok(()));
        assert!(events.is_empty());

        // Rows sealed under unconfigured versions warn once per (table, version)
        // with exact counts, never block startup, never expose row bytes, and
        // never mutate either table.
        let max_version = i64::from(u32::MAX);
        insert_session_versions(&client, &[0, 0, 9, 9, 9]).await;
        insert_pending_versions(&client, &[max_version, max_version]).await;

        let sessions_before = table_version_counts(&client, "sessions").await;
        let pending_before = table_version_counts(&client, "pending_sign_ins").await;

        let (outcome, raw, events) = capture_store_logs(guarded(
            warn_unconfigured_key_versions(&client, &both_keys),
            "check mixed versions in time",
        ))
        .await;
        assert_eq!(outcome, Ok(()));
        assert_unconfigured_warnings(
            &events,
            &[
                ("sessions", 0, 2),
                ("sessions", 9, 3),
                ("pending_sign_ins", u32::MAX, 2),
            ],
        );
        assert!(!raw.contains("canary"));
        assert!(!raw.contains("synthetic"));
        assert_eq!(
            table_version_counts(&client, "sessions").await,
            sessions_before
        );
        assert_eq!(
            table_version_counts(&client, "pending_sign_ins").await,
            pending_before
        );

        // Removing the previous key causes its rows to warn in both tables while
        // the current key remains silent.
        let current_only = sealing_keys(2, None);
        let (outcome, _, events) = capture_store_logs(guarded(
            warn_unconfigured_key_versions(&client, &current_only),
            "check after removing previous key in time",
        ))
        .await;
        assert_eq!(outcome, Ok(()));
        assert_unconfigured_warnings(
            &events,
            &[
                ("sessions", 0, 2),
                ("sessions", 1, 1),
                ("sessions", 9, 3),
                ("pending_sign_ins", 1, 1),
                ("pending_sign_ins", u32::MAX, 2),
            ],
        );

        schema.drop().await;
    }

    #[tokio::test]
    async fn startup_key_version_check_fails_visibly_on_query_and_decode_errors() {
        let keys = sealing_keys(2, Some(1));

        // Missing tables fail with Unavailable and emit no warnings.
        let missing = empty_schema().await;
        let missing_client = missing.connect().await;
        let (outcome, _, events) = capture_store_logs(guarded(
            warn_unconfigured_key_versions(&missing_client, &keys),
            "fail on missing tables in time",
        ))
        .await;
        assert_eq!(outcome, Err(MigrationError::Unavailable));
        assert!(events.is_empty());
        missing.drop().await;

        // A lost connection fails with Unavailable and emits no warnings.
        let (lost_schema, lost_client) = migrated_store_schema().await;
        insert_session_versions(&lost_client, &[9]).await;
        assert!(guarded(
            lost_client.execute("SELECT pg_terminate_backend(pg_backend_pid())", &[]),
            "terminate backend in time",
        )
        .await
        .is_err());
        let (outcome, _, events) = capture_store_logs(guarded(
            warn_unconfigured_key_versions(&lost_client, &keys),
            "fail on lost connection in time",
        ))
        .await;
        assert_eq!(outcome, Err(MigrationError::Unavailable));
        assert!(events.is_empty());
        lost_schema.drop().await;

        // Out-of-range key_version values or incompatible column types fail with
        // Unavailable without emitting partial warnings from the first table.
        let decode_cases = [
            "CREATE TABLE sessions (key_version bigint NOT NULL); \
             CREATE TABLE pending_sign_ins (key_version bigint NOT NULL); \
             INSERT INTO sessions VALUES (9); \
             INSERT INTO pending_sign_ins VALUES (-1);"
                .to_owned(),
            format!(
                "CREATE TABLE sessions (key_version bigint NOT NULL); \
                 CREATE TABLE pending_sign_ins (key_version bigint NOT NULL); \
                 INSERT INTO sessions VALUES (9); \
                 INSERT INTO pending_sign_ins VALUES ({});",
                i64::from(u32::MAX) + 1
            ),
            "CREATE TABLE sessions (key_version text NOT NULL); \
             CREATE TABLE pending_sign_ins (key_version bigint NOT NULL); \
             INSERT INTO sessions VALUES ('v1');"
                .to_owned(),
        ];
        for ddl in decode_cases {
            let bad = Scratch::create(
                "session_ver_bad",
                &ddl,
                "create schema with invalid key_version rows",
            )
            .await;
            let bad_client = bad.connect().await;
            let (outcome, _, events) = capture_store_logs(guarded(
                warn_unconfigured_key_versions(&bad_client, &keys),
                "fail on invalid key_version in time",
            ))
            .await;
            assert_eq!(outcome, Err(MigrationError::Unavailable));
            assert!(events.is_empty());
            bad.drop().await;
        }
    }
}
