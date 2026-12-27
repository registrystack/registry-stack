// SPDX-License-Identifier: Apache-2.0

//! Runtime privilege grants for the PostgreSQL session store.
//!
//! Runs inside the migration transaction after the baseline schema is in place,
//! under its own per-schema two-argument advisory lock disjoint from both the
//! renewal lock space and the migration lock class. Grants only the privileges
//! the runtime role lacks on the three application tables and `USAGE` on the
//! current schema, never touches the migration ledger or sequences, refuses to
//! grant automatically when the runtime role has non-exempt members, and
//! rechecks every privilege before commit.

use std::fmt;

use tokio_postgres::error::SqlState;
use tokio_postgres::Transaction;

use super::MigrationError;

/// Advisory lock class for session store runtime grants, in PostgreSQL's
/// two-argument advisory lock space (`pg_locks.objsubid = 2`), disjoint from
/// both the one-argument renewal lock space and `MIGRATION_LOCK_CLASS`. The
/// second key is `hashtext(current_schema())`, so schemas serialize
/// independently.
const GRANT_LOCK_CLASS: i32 = 0x7365_7367; // "sesg"

const _: () = assert!(GRANT_LOCK_CLASS != super::MIGRATION_LOCK_CLASS);

/// Application tables of the PostgreSQL session store that the runtime role
/// reads and writes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum StoreTable {
    Sessions,
    PendingSignIns,
    ReviewTokens,
}

impl StoreTable {
    pub(crate) const ALL: [Self; 3] = [Self::Sessions, Self::PendingSignIns, Self::ReviewTokens];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Sessions => "sessions",
            Self::PendingSignIns => "pending_sign_ins",
            Self::ReviewTokens => "review_tokens",
        }
    }
}

/// Table privileges the runtime role requires on each store application table.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum TablePrivilege {
    Select,
    Insert,
    Update,
    Delete,
}

impl TablePrivilege {
    pub(crate) const ALL: [Self; 4] = [Self::Select, Self::Insert, Self::Update, Self::Delete];

    pub(crate) const fn sql(self) -> &'static str {
        match self {
            Self::Select => "SELECT",
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
        }
    }
}

/// One privilege the runtime role lacks in the current migration schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MissingPrivilege {
    /// The runtime role lacks `USAGE` on the current schema.
    SchemaUsage,
    /// The runtime role lacks `privilege` on `table`.
    Table {
        table: StoreTable,
        privilege: TablePrivilege,
    },
}

/// What the runtime-grant step did inside the migration transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GrantOutcome {
    /// Migration and runtime share one role, so no grant was issued.
    SameRole,
    /// The runtime role already held every required privilege, so no grant was
    /// issued.
    AlreadyGranted,
    /// Missing privileges were granted and verified before commit.
    Granted { privileges: usize },
}

/// Why migrating and granting the runtime role was refused. Carries no raw
/// driver error text, SQL, schema name, role name, or connection details.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RuntimeGrantError {
    /// Applying the baseline migration failed before grants were checked.
    Migration(MigrationError),
    /// The named runtime role does not exist in `pg_roles`.
    UnknownRuntimeRole,
    /// The runtime role lacks privileges and has non-exempt members, so no
    /// privilege was granted automatically.
    RuntimeRoleHasMembers { missing: Vec<MissingPrivilege> },
    /// The runtime role still lacks required privileges after the grant step.
    MissingPrivileges { missing: Vec<MissingPrivilege> },
    /// The database could not be asked, a statement failed unexpectedly, or
    /// the transaction did not commit.
    Unavailable,
}

impl fmt::Display for RuntimeGrantError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Migration(MigrationError::MissingSchema) => formatter.write_str(
                "the migration connection has no current schema on its search_path: create \
                 the schema, give the migration role USAGE and CREATE on it, and name it first \
                 on the role's search_path",
            ),
            Self::Migration(MigrationError::InsufficientPrivilege) => formatter.write_str(
                "the migration role may not create the session tables in its schema: grant it \
                 CREATE on the schema, or migrate as the schema's owner",
            ),
            Self::Migration(MigrationError::IncompatibleLedger) => {
                formatter.write_str("session_schema_migrations has an incompatible layout")
            }
            Self::Migration(MigrationError::SchemaVersion) => formatter.write_str(
                "the recorded session schema versions do not match the known migrations",
            ),
            Self::Migration(MigrationError::TableLocked) => formatter.write_str(
                "another database session holds a lock on a session table; end it and start again",
            ),
            Self::Migration(MigrationError::Unavailable) | Self::Unavailable => {
                formatter.write_str("the session store database is unavailable")
            }
            Self::UnknownRuntimeRole => {
                formatter.write_str("the runtime database role does not exist")
            }
            Self::RuntimeRoleHasMembers { missing } => write!(
                formatter,
                "the runtime role has members, so no privilege was granted automatically; \
                 it lacks {}; grant them by hand",
                format_missing_privileges(missing)
            ),
            Self::MissingPrivileges { missing } => write!(
                formatter,
                "the runtime role lacks {}",
                format_missing_privileges(missing)
            ),
        }
    }
}

impl std::error::Error for RuntimeGrantError {}

fn missing_table_privileges(
    missing: &[MissingPrivilege],
    table: StoreTable,
) -> Vec<TablePrivilege> {
    missing
        .iter()
        .filter_map(|item| match item {
            MissingPrivilege::Table {
                table: missing_table,
                privilege,
            } if *missing_table == table => Some(*privilege),
            _ => None,
        })
        .collect()
}

fn format_missing_privileges(missing: &[MissingPrivilege]) -> String {
    let mut parts = Vec::new();
    for table in StoreTable::ALL {
        let privileges: Vec<&str> = missing_table_privileges(missing, table)
            .into_iter()
            .map(TablePrivilege::sql)
            .collect();
        if !privileges.is_empty() {
            parts.push(format!("{} on {}", privileges.join(", "), table.name()));
        }
    }
    if missing.contains(&MissingPrivilege::SchemaUsage) {
        parts.push("USAGE on schema".to_owned());
    }
    parts.join("; ")
}

/// Quotes one PostgreSQL identifier safely.
fn quote_identifier(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

struct GrantStep {
    sql: String,
    attempted: Vec<MissingPrivilege>,
}

fn grant_steps(schema: &str, runtime_role: &str, missing: &[MissingPrivilege]) -> Vec<GrantStep> {
    let quoted_schema = quote_identifier(schema);
    let quoted_grantee = quote_identifier(runtime_role);
    let mut steps = Vec::new();
    for table in StoreTable::ALL {
        let privileges = missing_table_privileges(missing, table);
        if privileges.is_empty() {
            continue;
        }
        let privilege_sql: Vec<&str> = privileges.iter().map(|privilege| privilege.sql()).collect();
        steps.push(GrantStep {
            sql: format!(
                "GRANT {} ON TABLE {quoted_schema}.{} TO {quoted_grantee}",
                privilege_sql.join(", "),
                table.name(),
            ),
            attempted: privileges
                .into_iter()
                .map(|privilege| MissingPrivilege::Table { table, privilege })
                .collect(),
        });
    }
    if missing.contains(&MissingPrivilege::SchemaUsage) {
        steps.push(GrantStep {
            sql: format!("GRANT USAGE ON SCHEMA {quoted_schema} TO {quoted_grantee}"),
            attempted: vec![MissingPrivilege::SchemaUsage],
        });
    }
    steps
}

/// Ensures `runtime_role` holds every privilege the session store requires in
/// `schema`, inside an active migration transaction.
///
/// Acquires its own per-schema transaction advisory lock disjoint from the
/// renewal and migration locks. Grants only missing privileges on the three
/// store tables and `USAGE` on `schema`, refuses automatic grants when
/// `runtime_role` has non-exempt members, and rechecks every privilege before
/// returning so a silent non-owner `GRANT` warning cannot commit a shortfall.
pub(super) async fn ensure_runtime_privileges(
    transaction: &Transaction<'_>,
    schema: &str,
    runtime_role: &str,
) -> Result<GrantOutcome, RuntimeGrantError> {
    transaction
        .execute(
            "SELECT pg_catalog.pg_advisory_xact_lock($1, pg_catalog.hashtext($2))",
            &[&GRANT_LOCK_CLASS, &schema],
        )
        .await
        .map_err(|_| RuntimeGrantError::Unavailable)?;

    let migration_role = current_user(transaction).await?;
    let schema_oid = schema_oid(transaction, schema).await?;
    let role_oid = role_oid(transaction, runtime_role).await?;
    let missing = lacking_privileges(transaction, role_oid, schema_oid).await?;

    if runtime_role == migration_role {
        return if missing.is_empty() {
            Ok(GrantOutcome::SameRole)
        } else {
            Err(RuntimeGrantError::MissingPrivileges { missing })
        };
    }
    if missing.is_empty() {
        return Ok(GrantOutcome::AlreadyGranted);
    }

    if has_non_exempt_members(transaction, role_oid).await? {
        tracing::warn!(
            role = runtime_role,
            "the runtime role has members, so no privilege is granted to it automatically"
        );
        return Err(RuntimeGrantError::RuntimeRoleHasMembers { missing });
    }

    for step in grant_steps(schema, runtime_role, &missing) {
        if let Err(error) = transaction.batch_execute(&step.sql).await {
            return Err(grant_sql_state_error(error.code(), step.attempted));
        }
    }

    let still_missing = lacking_privileges(transaction, role_oid, schema_oid).await?;
    if !still_missing.is_empty() {
        return Err(RuntimeGrantError::MissingPrivileges {
            missing: still_missing,
        });
    }

    Ok(GrantOutcome::Granted {
        privileges: missing.len(),
    })
}

async fn current_user(transaction: &Transaction<'_>) -> Result<String, RuntimeGrantError> {
    transaction
        .query_one("SELECT current_user::text", &[])
        .await
        .map_err(|_| RuntimeGrantError::Unavailable)?
        .try_get::<_, String>(0)
        .map_err(|_| RuntimeGrantError::Unavailable)
}

async fn schema_oid(transaction: &Transaction<'_>, schema: &str) -> Result<u32, RuntimeGrantError> {
    transaction
        .query_opt(
            "SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = $1",
            &[&schema],
        )
        .await
        .map_err(|_| RuntimeGrantError::Unavailable)?
        .ok_or(RuntimeGrantError::Migration(MigrationError::MissingSchema))?
        .try_get::<_, u32>(0)
        .map_err(|_| RuntimeGrantError::Unavailable)
}

async fn role_oid(
    transaction: &Transaction<'_>,
    runtime_role: &str,
) -> Result<u32, RuntimeGrantError> {
    transaction
        .query_opt(
            "SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1",
            &[&runtime_role],
        )
        .await
        .map_err(|_| RuntimeGrantError::Unavailable)?
        .ok_or(RuntimeGrantError::UnknownRuntimeRole)?
        .try_get::<_, u32>(0)
        .map_err(|_| RuntimeGrantError::Unavailable)
}

async fn lacking_privileges(
    transaction: &Transaction<'_>,
    role_oid: u32,
    schema_oid: u32,
) -> Result<Vec<MissingPrivilege>, RuntimeGrantError> {
    let mut missing = Vec::new();
    let privilege_names = TablePrivilege::ALL.map(TablePrivilege::sql);
    let privilege_names = privilege_names.as_slice();
    for table in StoreTable::ALL {
        let rows = transaction
            .query(
                "SELECT coalesce( \
                     pg_catalog.has_table_privilege($1::oid, c.oid, wanted.privilege), \
                     false \
                 ) \
                 FROM unnest($4::text[]) WITH ORDINALITY AS wanted(privilege, position) \
                 LEFT JOIN pg_catalog.pg_class AS c \
                   ON c.relnamespace = $2::oid \
                  AND c.relname = $3 \
                  AND c.relkind IN ('r', 'p') \
                 ORDER BY wanted.position",
                &[&role_oid, &schema_oid, &table.name(), &privilege_names],
            )
            .await
            .map_err(|_| RuntimeGrantError::Unavailable)?;
        if rows.len() != TablePrivilege::ALL.len() {
            return Err(RuntimeGrantError::Unavailable);
        }
        for (privilege, row) in TablePrivilege::ALL.iter().zip(rows.iter()) {
            let held = row
                .try_get::<_, bool>(0)
                .map_err(|_| RuntimeGrantError::Unavailable)?;
            if !held {
                missing.push(MissingPrivilege::Table {
                    table,
                    privilege: *privilege,
                });
            }
        }
    }
    let usage = transaction
        .query_one(
            "SELECT pg_catalog.has_schema_privilege($1::oid, $2::oid, 'USAGE')",
            &[&role_oid, &schema_oid],
        )
        .await
        .map_err(|_| RuntimeGrantError::Unavailable)?
        .try_get::<_, bool>(0)
        .map_err(|_| RuntimeGrantError::Unavailable)?;
    if !usage {
        missing.push(MissingPrivilege::SchemaUsage);
    }
    Ok(missing)
}

/// Whether `role_oid` has any member other than a leaf administrator holding
/// `ADMIN OPTION` on it with no members of its own, matching the Adapter rule.
async fn has_non_exempt_members(
    transaction: &Transaction<'_>,
    role_oid: u32,
) -> Result<bool, RuntimeGrantError> {
    transaction
        .query_one(
            "SELECT EXISTS ( \
                 SELECT 1 \
                 FROM pg_catalog.pg_auth_members AS m \
                 WHERE m.roleid = $1::oid \
                   AND NOT EXISTS ( \
                       SELECT 1 \
                       FROM pg_catalog.pg_auth_members AS a \
                       WHERE a.roleid = $1::oid \
                         AND a.member = m.member \
                         AND a.admin_option \
                         AND NOT EXISTS ( \
                             SELECT 1 \
                             FROM pg_catalog.pg_auth_members AS g \
                             WHERE g.roleid = a.member \
                         ) \
                   ) \
             )",
            &[&role_oid],
        )
        .await
        .map_err(|_| RuntimeGrantError::Unavailable)?
        .try_get::<_, bool>(0)
        .map_err(|_| RuntimeGrantError::Unavailable)
}

fn grant_sql_state_error(
    code: Option<&SqlState>,
    attempted: Vec<MissingPrivilege>,
) -> RuntimeGrantError {
    if code == Some(&SqlState::INSUFFICIENT_PRIVILEGE) {
        RuntimeGrantError::MissingPrivileges { missing: attempted }
    } else {
        RuntimeGrantError::Unavailable
    }
}

#[cfg(all(test, feature = "postgres-test"))]
mod tests {
    use std::collections::BTreeSet;
    use std::future::Future;
    use std::time::{Duration, SystemTime};

    use tokio::time::Instant;
    use tokio_postgres::error::SqlState;
    use tokio_postgres::types::{FromSql, ToSql};
    use tokio_postgres::{Client, GenericClient};

    use super::*;
    use crate::store_payload::{
        ActingForPayload, GrantPayload, PendingSignInPayload, SessionPayload,
    };
    use crate::store_postgres::migrations::tests::{
        assert_sql_state, empty_schema, recorded_versions,
    };
    use crate::store_postgres::migrations::{migrate, migrate_and_grant, STORE_MIGRATIONS};
    use crate::store_postgres::pending::{
        self, insert_pending_sign_in, sweep_pending_sign_ins, take_pending_sign_in,
        PendingInsertError, PendingTake,
    };
    use crate::store_postgres::review::{self, review_read, sweep_review_bearers, ReviewFound};
    use crate::store_postgres::sessions::admission::tests as admission_tests;
    use crate::store_postgres::sessions::{
        self, apply_renewed, clear_acting_for, ended_among, insert_session, note_unavailable,
        read_session, remove_session, session_count, set_acting_for, sweep_sessions, ApplyRenewed,
        ClearActingFor, NewSession, ReadSession, RenewedGrant, SessionInsert, SessionInsertError,
        SessionRemoval, SetActingFor,
    };
    use crate::store_postgres::tests::{
        capture_store_logs, connect, fresh_key, guarded, hold_renewal_lock, is_free, keys, ok,
    };
    use crate::store_postgres::{renewal_lock_key, try_renewal_lock, wait_renewal_lock};
    use crate::store_seal::{SealingKeys, NONCE_BYTES};

    const RUNTIME_ROLE_HAS_MEMBERS_WARNING: &str =
        "the runtime role has members, so no privilege is granted to it automatically";
    const GRANTED_INFO_MESSAGE: &str = "granted the runtime role the privileges it lacked";

    fn unique_role_name(prefix: &str) -> String {
        format!("{prefix}_{:016x}", renewal_lock_key(&fresh_key()))
    }

    fn table_priv(table: StoreTable, privilege: TablePrivilege) -> MissingPrivilege {
        MissingPrivilege::Table { table, privilege }
    }

    async fn guarded_ok<T, E>(future: impl Future<Output = Result<T, E>>, label: &str) -> T {
        ok(guarded(future, &format!("{label} in time")).await, label)
    }

    async fn guarded_err<T, E>(future: impl Future<Output = Result<T, E>>, label: &str) -> E {
        match guarded(future, &format!("{label} in time")).await {
            Ok(_) => panic!("{label}: expected error"),
            Err(error) => error,
        }
    }

    async fn exec_batch(client: &impl GenericClient, sql: &str, label: &str) {
        guarded_ok(client.client().batch_execute(sql), label).await;
    }

    async fn exec_one(
        client: &impl GenericClient,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
        label: &str,
    ) {
        assert_eq!(
            guarded_ok(client.execute(sql, params), label).await,
            1,
            "{label}: expected one affected row"
        );
    }

    async fn query_scalar<T>(
        client: &impl GenericClient,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
        label: &str,
    ) -> T
    where
        T: for<'a> FromSql<'a>,
    {
        let row = guarded_ok(client.query_one(sql, params), label).await;
        ok(row.try_get(0), label)
    }

    async fn read_live(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        key: &[u8; 32],
    ) -> Box<ReadSession> {
        let read = guarded_ok(
            read_session(client, sealing_keys, key, sessions::tests::IDLE, false),
            "read live session under granted runtime role",
        )
        .await;
        assert!(read.ended.is_none() && read.unreadable == 0);
        ok(read.session.ok_or(()), "session is live under runtime role")
    }

    async fn assert_insufficient_privilege<T>(
        future: impl Future<Output = Result<T, tokio_postgres::Error>>,
        timeout_label: &str,
        failure_label: &str,
    ) {
        assert_sql_state(
            guarded(future, timeout_label).await,
            &SqlState::INSUFFICIENT_PRIVILEGE,
            failure_label,
        );
    }

    async fn assert_active_runtime_role(client: &Client, runtime_role: &str, migration_role: &str) {
        let row = guarded_ok(
            client.query_one(
                "SELECT current_user::text, session_user::text, rolsuper \
                 FROM pg_catalog.pg_roles \
                 WHERE rolname = current_user",
                &[],
            ),
            "verify active split runtime role",
        )
        .await;
        let active: String = ok(row.try_get(0), "read active current_user");
        let session_user: String = ok(row.try_get(1), "read session_user");
        let is_super: bool = ok(row.try_get(2), "read active role rolsuper");
        assert_eq!(active, runtime_role);
        assert_eq!(session_user, migration_role);
        assert_ne!(active, session_user);
        assert!(!is_super, "runtime role must not be a superuser");
    }

    async fn create_scratch_roles(client: &Client, roles: &[&str]) {
        for &role in roles {
            let quoted = quote_identifier(role);
            exec_batch(
                client,
                &format!("CREATE ROLE {quoted} NOLOGIN"),
                "create scratch role",
            )
            .await;
        }
    }

    async fn drop_scratch_roles(roles: &[&str]) {
        let client = connect().await;
        for &role in roles {
            let quoted = quote_identifier(role);
            exec_batch(&client, &format!("DROP ROLE {quoted}"), "drop scratch role").await;
        }
    }

    async fn acl_grantees(client: &Client, schema: &str) -> BTreeSet<String> {
        let rows = guarded_ok(
            client.query(
                "SELECT (CASE a.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END) \
                        || (CASE WHEN a.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END) \
                 FROM pg_catalog.pg_class AS c \
                 JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace \
                 CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) AS a \
                 WHERE n.nspname = $1 \
                   AND c.relkind IN ('r', 'p', 'S') \
                   AND a.grantee <> c.relowner \
                 UNION \
                 SELECT (CASE a.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END) \
                        || (CASE WHEN a.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END) \
                 FROM pg_catalog.pg_namespace AS n \
                 CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) AS a \
                 WHERE n.nspname = $1 \
                   AND a.grantee <> n.nspowner",
                &[&schema],
            ),
            "read ACL grantees",
        )
        .await;
        rows.iter()
            .map(|row| ok(row.try_get::<_, String>(0), "read ACL grantee"))
            .collect()
    }

    async fn catalog_acl_snapshot(client: &Client, schema: &str) -> Vec<(String, String, String)> {
        let rows = guarded_ok(
            client.query(
                "SELECT c.relname::text, coalesce(c.relacl::text, ''), c.xmin::text \
                 FROM pg_catalog.pg_class AS c \
                 JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace \
                 WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'S') \
                 UNION ALL \
                 SELECT '__schema__', coalesce(n.nspacl::text, ''), n.xmin::text \
                 FROM pg_catalog.pg_namespace AS n \
                 WHERE n.nspname = $1 \
                 ORDER BY 1",
                &[&schema],
            ),
            "read catalog ACL snapshot",
        )
        .await;
        rows.iter()
            .map(|row| {
                (
                    ok(row.try_get::<_, String>(0), "read object name"),
                    ok(row.try_get::<_, String>(1), "read object acl"),
                    ok(row.try_get::<_, String>(2), "read object xmin"),
                )
            })
            .collect()
    }

    fn all_table_privileges(table: StoreTable) -> Vec<MissingPrivilege> {
        TablePrivilege::ALL
            .into_iter()
            .map(|privilege| table_priv(table, privilege))
            .collect()
    }

    fn all_missing_privileges() -> Vec<MissingPrivilege> {
        let mut missing = Vec::with_capacity(13);
        for table in StoreTable::ALL {
            missing.extend(all_table_privileges(table));
        }
        missing.push(MissingPrivilege::SchemaUsage);
        missing
    }

    async fn run_migrate(client: &mut Client, label: &str) {
        assert_eq!(
            guarded(migrate(client, STORE_MIGRATIONS), label).await,
            Ok(())
        );
    }

    async fn assert_grant(
        client: &mut Client,
        runtime_role: &str,
        expected: Result<GrantOutcome, RuntimeGrantError>,
        label: &str,
    ) {
        assert_eq!(
            guarded(migrate_and_grant(client, runtime_role), label).await,
            expected
        );
    }

    async fn assert_silent_grant(
        client: &mut Client,
        runtime_role: &str,
        expected: GrantOutcome,
        label: &str,
    ) {
        let (outcome, _, events) =
            capture_store_logs(guarded(migrate_and_grant(client, runtime_role), label)).await;
        assert_eq!(outcome, Ok(expected));
        assert!(events.is_empty());
    }

    fn assert_single_log_event(
        events: &[serde_json::Value],
        level: &str,
        message: &str,
        role: &str,
    ) {
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].get("level").and_then(serde_json::Value::as_str),
            Some(level)
        );
        let fields = events[0].get("fields");
        assert_eq!(
            fields
                .and_then(|fields| fields.get("message"))
                .and_then(serde_json::Value::as_str),
            Some(message)
        );
        assert_eq!(
            fields
                .and_then(|fields| fields.get("role"))
                .and_then(serde_json::Value::as_str),
            Some(role)
        );
    }

    async fn assert_members_refused(
        client: &mut Client,
        runtime_role: &str,
        expected_missing: Vec<MissingPrivilege>,
        label: &str,
    ) -> String {
        let (outcome, _, events) =
            capture_store_logs(guarded(migrate_and_grant(client, runtime_role), label)).await;
        assert_eq!(
            outcome,
            Err(RuntimeGrantError::RuntimeRoleHasMembers {
                missing: expected_missing,
            })
        );
        assert_single_log_event(
            &events,
            "WARN",
            RUNTIME_ROLE_HAS_MEMBERS_WARNING,
            runtime_role,
        );
        outcome
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default()
    }

    async fn assert_refused_and_rolled_back(
        client: &mut Client,
        schema: &str,
        migrator: &str,
        runtime: &str,
        expected_missing: Vec<MissingPrivilege>,
        expected_message: &str,
        label: &str,
    ) {
        let before = catalog_acl_snapshot(client, schema).await;
        exec_batch(
            client,
            &format!("SET ROLE {}", quote_identifier(migrator)),
            "switch to migrator role",
        )
        .await;
        let outcome = guarded(migrate_and_grant(client, runtime), label).await;
        exec_batch(client, "RESET ROLE", "reset migrator role").await;

        assert_eq!(
            outcome,
            Err(RuntimeGrantError::MissingPrivileges {
                missing: expected_missing,
            })
        );
        assert_eq!(
            outcome
                .err()
                .map(|error| error.to_string())
                .unwrap_or_default(),
            expected_message
        );
        assert!(!acl_grantees(client, schema).await.contains(runtime));
        assert_eq!(catalog_acl_snapshot(client, schema).await, before);
    }

    fn assert_insufficient_refusal(
        attempted: &[MissingPrivilege],
        expected_missing: Vec<MissingPrivilege>,
        expected_display: &str,
    ) {
        let refusal =
            grant_sql_state_error(Some(&SqlState::INSUFFICIENT_PRIVILEGE), attempted.to_vec());
        assert_eq!(
            refusal,
            RuntimeGrantError::MissingPrivileges {
                missing: expected_missing,
            }
        );
        assert_eq!(refusal.to_string(), expected_display);
    }

    #[test]
    fn quote_identifier_escapes_embedded_quotes_and_preserves_role_names() {
        assert_eq!(quote_identifier("runtime"), "\"runtime\"");
        assert_eq!(quote_identifier("Session Role"), "\"Session Role\"");
        assert_eq!(
            quote_identifier("a\"; DROP ROLE x; --"),
            "\"a\"\"; DROP ROLE x; --\""
        );
    }

    #[test]
    fn grant_error_display_names_missing_tables_privileges_and_schema_usage_without_leaks() {
        let missing_review = RuntimeGrantError::MissingPrivileges {
            missing: vec![
                table_priv(StoreTable::ReviewTokens, TablePrivilege::Insert),
                table_priv(StoreTable::ReviewTokens, TablePrivilege::Delete),
            ],
        };
        let rendered_review = missing_review.to_string();
        assert!(rendered_review.contains("INSERT, DELETE on review_tokens"));
        assert!(!rendered_review.contains("USAGE on schema"));

        let missing_schema = RuntimeGrantError::MissingPrivileges {
            missing: vec![MissingPrivilege::SchemaUsage],
        };
        assert!(missing_schema.to_string().contains("USAGE on schema"));

        let members = RuntimeGrantError::RuntimeRoleHasMembers {
            missing: vec![
                table_priv(StoreTable::Sessions, TablePrivilege::Select),
                table_priv(StoreTable::PendingSignIns, TablePrivilege::Update),
                MissingPrivilege::SchemaUsage,
            ],
        };
        let rendered_members = members.to_string();
        assert!(rendered_members.contains("members"));
        assert!(rendered_members.contains("SELECT on sessions"));
        assert!(rendered_members.contains("UPDATE on pending_sign_ins"));
        assert!(rendered_members.contains("USAGE on schema"));

        assert!(RuntimeGrantError::UnknownRuntimeRole
            .to_string()
            .contains("runtime"));
        assert!(RuntimeGrantError::Migration(MigrationError::MissingSchema)
            .to_string()
            .contains("search_path"));
        assert!(RuntimeGrantError::Unavailable
            .to_string()
            .contains("unavailable"));
    }

    #[test]
    fn hard_insufficient_privilege_names_only_the_attempted_table_or_schema_privileges() {
        let full_steps = grant_steps("app_schema", "runtime", &all_missing_privileges());
        assert_eq!(full_steps.len(), 4);
        assert_eq!(
            full_steps[2].sql,
            "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE \"app_schema\".review_tokens TO \"runtime\""
        );
        assert_insufficient_refusal(
            &full_steps[2].attempted,
            all_table_privileges(StoreTable::ReviewTokens),
            "the runtime role lacks SELECT, INSERT, UPDATE, DELETE on review_tokens",
        );

        assert_eq!(
            full_steps[3].sql,
            "GRANT USAGE ON SCHEMA \"app_schema\" TO \"runtime\""
        );
        assert_insufficient_refusal(
            &full_steps[3].attempted,
            vec![MissingPrivilege::SchemaUsage],
            "the runtime role lacks USAGE on schema",
        );

        // Partial shortfall names only the attempted missing privileges on the
        // failing table or schema, and non-permission SQLSTATEs stay Unavailable.
        let partial_review = vec![
            table_priv(StoreTable::ReviewTokens, TablePrivilege::Insert),
            table_priv(StoreTable::ReviewTokens, TablePrivilege::Delete),
        ];
        let mut partial = partial_review.clone();
        partial.push(MissingPrivilege::SchemaUsage);
        let partial_steps = grant_steps("app_schema", "runtime", &partial);
        assert_eq!(partial_steps.len(), 2);
        assert_insufficient_refusal(
            &partial_steps[0].attempted,
            partial_review,
            "the runtime role lacks INSERT, DELETE on review_tokens",
        );
        assert_eq!(
            grant_sql_state_error(
                Some(&SqlState::CONNECTION_FAILURE),
                partial_steps[0].attempted.clone(),
            ),
            RuntimeGrantError::Unavailable
        );
        assert_eq!(
            grant_sql_state_error(None, partial_steps[1].attempted.clone()),
            RuntimeGrantError::Unavailable
        );
    }

    #[tokio::test]
    async fn split_role_grants_cover_all_three_tables_and_schema_usage_without_sequence_or_ledger_privileges(
    ) {
        let schema = empty_schema().await;
        let mut client = schema.connect().await;
        let runtime_role = unique_role_name("session_grant_rt");
        let quoted_role = format!(
            "session_grant_Quoted \"Role\"_{:016x}",
            renewal_lock_key(&fresh_key())
        );
        create_scratch_roles(&client, &[&runtime_role, &quoted_role]).await;

        let (outcome, _, events) = capture_store_logs(guarded(
            migrate_and_grant(&mut client, &runtime_role),
            "migrate and grant split role in time",
        ))
        .await;
        assert_eq!(outcome, Ok(GrantOutcome::Granted { privileges: 13 }));
        assert_eq!(recorded_versions(&client).await, vec![1, 2]);
        assert_single_log_event(&events, "INFO", GRANTED_INFO_MESSAGE, &runtime_role);

        // Only the runtime role received grants: no PUBLIC, no WITH GRANT OPTION.
        assert_eq!(
            acl_grantees(&client, &schema.name).await,
            BTreeSet::from([runtime_role.clone()])
        );

        // Schema has USAGE only (never CREATE); migration ledger and identity
        // sequence receive zero privileges.
        let checks = guarded_ok(
            client.query_one(
                "SELECT \
                     pg_catalog.has_schema_privilege($1, current_schema(), 'USAGE'), \
                     pg_catalog.has_schema_privilege($1, current_schema(), 'CREATE'), \
                     pg_catalog.has_table_privilege($1, 'session_schema_migrations', 'SELECT'), \
                     pg_catalog.has_table_privilege($1, 'session_schema_migrations', 'INSERT'), \
                     pg_catalog.has_table_privilege($1, 'session_schema_migrations', 'UPDATE'), \
                     pg_catalog.has_table_privilege($1, 'session_schema_migrations', 'DELETE'), \
                     pg_catalog.has_sequence_privilege( \
                         $1, pg_catalog.pg_get_serial_sequence('sessions', 'admitted'), 'USAGE' \
                     ), \
                     pg_catalog.has_sequence_privilege( \
                         $1, pg_catalog.pg_get_serial_sequence('sessions', 'admitted'), 'SELECT' \
                     ), \
                     pg_catalog.has_sequence_privilege( \
                         $1, pg_catalog.pg_get_serial_sequence('sessions', 'admitted'), 'UPDATE' \
                     )",
                &[&runtime_role],
            ),
            "check runtime role privilege boundaries",
        )
        .await;
        assert!(ok(checks.try_get::<_, bool>(0), "schema USAGE"));
        for idx in 1..9 {
            assert!(
                !ok(checks.try_get::<_, bool>(idx), "disallowed privilege"),
                "privilege check index {idx} must be false"
            );
        }

        // Switch to the split runtime role via SET ROLE (no credentials) and
        // exercise SELECT/INSERT/UPDATE/DELETE across all three tables,
        // including the identity column on `sessions`.
        exec_batch(
            &client,
            &format!("SET ROLE {}", quote_identifier(&runtime_role)),
            "set runtime role",
        )
        .await;

        let session_key = fresh_key();
        let person_digest = fresh_key();
        let flow_key = fresh_key();
        let bearer_digest = fresh_key();
        let nonce = [0x24_u8; NONCE_BYTES];
        let sealed = [0xaa_u8; 32];

        let admitted: i64 = query_scalar(
            &client,
            "INSERT INTO sessions ( \
                 session_key, person_digest, deadline, last_seen, \
                 key_version, nonce, sealed \
             ) VALUES ( \
                 $1, $2, statement_timestamp() + interval '1 hour', \
                 statement_timestamp(), 1, $3, $4 \
             ) RETURNING admitted",
            &[
                &session_key.as_slice(),
                &person_digest.as_slice(),
                &nonce.as_slice(),
                &sealed.as_slice(),
            ],
            "insert session as runtime role",
        )
        .await;
        assert!(admitted > 0);
        exec_one(
            &client,
            "UPDATE sessions SET renew_failures = 1 WHERE session_key = $1",
            &[&session_key.as_slice()],
            "update session as runtime role",
        )
        .await;
        let renew_failures: i32 = query_scalar(
            &client,
            "SELECT renew_failures FROM sessions WHERE session_key = $1",
            &[&session_key.as_slice()],
            "select session as runtime role",
        )
        .await;
        assert_eq!(renew_failures, 1);

        exec_one(
            &client,
            "INSERT INTO pending_sign_ins ( \
                 flow_key, deadline, key_version, nonce, sealed \
             ) VALUES ( \
                 $1, statement_timestamp() + interval '5 minutes', 1, $2, $3 \
             )",
            &[&flow_key.as_slice(), &nonce.as_slice(), &sealed.as_slice()],
            "insert pending as runtime role",
        )
        .await;
        exec_one(
            &client,
            "UPDATE pending_sign_ins SET key_version = 2 WHERE flow_key = $1",
            &[&flow_key.as_slice()],
            "update pending as runtime role",
        )
        .await;
        let pending_count: i64 = query_scalar(
            &client,
            "SELECT count(*) FROM pending_sign_ins WHERE flow_key = $1",
            &[&flow_key.as_slice()],
            "select pending as runtime role",
        )
        .await;
        assert_eq!(pending_count, 1);
        exec_one(
            &client,
            "DELETE FROM pending_sign_ins WHERE flow_key = $1",
            &[&flow_key.as_slice()],
            "delete pending as runtime role",
        )
        .await;

        exec_one(
            &client,
            "INSERT INTO review_tokens (bearer_digest, session_key, expires_at) \
             VALUES ($1, $2, statement_timestamp() + interval '5 minutes')",
            &[&bearer_digest.as_slice(), &session_key.as_slice()],
            "insert review token as runtime role",
        )
        .await;
        exec_one(
            &client,
            "UPDATE review_tokens \
             SET expires_at = statement_timestamp() + interval '10 minutes' \
             WHERE bearer_digest = $1 AND session_key = $2",
            &[&bearer_digest.as_slice(), &session_key.as_slice()],
            "update review token as runtime role",
        )
        .await;
        let review_count: i64 = query_scalar(
            &client,
            "SELECT count(*) FROM review_tokens WHERE bearer_digest = $1",
            &[&bearer_digest.as_slice()],
            "select review token as runtime role",
        )
        .await;
        assert_eq!(review_count, 1);
        exec_one(
            &client,
            "DELETE FROM review_tokens WHERE bearer_digest = $1 AND session_key = $2",
            &[&bearer_digest.as_slice(), &session_key.as_slice()],
            "delete review token as runtime role",
        )
        .await;
        exec_one(
            &client,
            "DELETE FROM sessions WHERE session_key = $1",
            &[&session_key.as_slice()],
            "delete session as runtime role",
        )
        .await;

        // Runtime role is refused on the migration ledger, schema CREATE, and
        // direct identity-sequence access.
        assert_insufficient_privilege(
            client.query("SELECT version FROM session_schema_migrations", &[]),
            "refuse ledger read as runtime role in time",
            "runtime role must not read session_schema_migrations",
        )
        .await;
        assert_insufficient_privilege(
            client.batch_execute("CREATE TABLE forbidden_probe (id integer)"),
            "refuse schema CREATE as runtime role in time",
            "runtime role must not have CREATE on schema",
        )
        .await;
        assert_insufficient_privilege(
            client.query_one(
                "SELECT nextval(pg_catalog.pg_get_serial_sequence('sessions', 'admitted')::regclass)",
                &[],
            ),
            "refuse direct sequence nextval as runtime role in time",
            "runtime role must not have sequence USAGE",
        )
        .await;

        exec_batch(&client, "RESET ROLE", "reset role").await;

        // A role name containing spaces, uppercase letters, and embedded
        // double quotes is safely quoted and granted.
        assert_grant(
            &mut client,
            &quoted_role,
            Ok(GrantOutcome::Granted { privileges: 13 }),
            "grant quoted role name in time",
        )
        .await;
        assert_eq!(
            acl_grantees(&client, &schema.name).await,
            BTreeSet::from([runtime_role.clone(), quoted_role.clone()])
        );

        schema.drop().await;
        drop_scratch_roles(&[&runtime_role, &quoted_role]).await;
    }

    #[tokio::test]
    async fn split_runtime_role_is_refused_before_grant_and_serves_store_calls_after_grant() {
        let schema = empty_schema().await;
        let mut migrator_client = schema.connect().await;
        let runtime_role = unique_role_name("session_grant_store");
        create_scratch_roles(&migrator_client, &[&runtime_role]).await;
        let migration_role: String = query_scalar(
            &migrator_client,
            "SELECT current_user::text",
            &[],
            "read migration role",
        )
        .await;
        assert_ne!(migration_role, runtime_role);

        // Migrate first without granting the split runtime role so the test
        // proves the runtime connection enforces grants and cannot bypass them.
        run_migrate(
            &mut migrator_client,
            "migrate schema before granting runtime role in time",
        )
        .await;
        assert!(acl_grantees(&migrator_client, &schema.name)
            .await
            .is_empty());

        let mut runtime_client = schema.connect().await;
        exec_batch(
            &runtime_client,
            &format!("SET ROLE {}", quote_identifier(&runtime_role)),
            "set split runtime role",
        )
        .await;
        assert_active_runtime_role(&runtime_client, &runtime_role, &migration_role).await;

        let store = SplitStore::new(&runtime_client).await;
        assert_store_refused_before_grant(&mut runtime_client, &store, &schema.name).await;

        // Grant the split runtime role through the real migration helper, then
        // exercise the real store functions on the same runtime connection.
        assert_grant(
            &mut migrator_client,
            &runtime_role,
            Ok(GrantOutcome::Granted { privileges: 13 }),
            "grant split runtime role for store exercise in time",
        )
        .await;
        assert_eq!(
            acl_grantees(&migrator_client, &schema.name).await,
            BTreeSet::from([runtime_role.clone()])
        );
        assert_active_runtime_role(&runtime_client, &runtime_role, &migration_role).await;
        let visible_schema: Option<String> = query_scalar(
            &runtime_client,
            "SELECT current_schema()",
            &[],
            "verify runtime schema search_path after grant",
        )
        .await;
        assert_eq!(visible_schema.as_deref(), Some(schema.name.as_str()));

        insert_and_take_pending_sign_in(&mut runtime_client, &store).await;
        admit_and_read_back_session(&mut runtime_client, &store).await;
        take_both_renewal_locks(&mut runtime_client, &migrator_client, &store.session_key).await;
        rewrite_session(&mut runtime_client, &migrator_client, &store).await;
        sweep_and_remove_sessions(&mut runtime_client, &migrator_client, &store).await;
        sweep_expired_pending_sign_in(&mut runtime_client, &migrator_client, &store.sealing_keys)
            .await;

        assert_active_runtime_role(&runtime_client, &runtime_role, &migration_role).await;
        assert_insufficient_privilege(
            runtime_client.query("SELECT version FROM session_schema_migrations", &[]),
            "refuse ledger read on runtime store client in time",
            "runtime role must remain unable to read session_schema_migrations",
        )
        .await;

        exec_batch(&runtime_client, "RESET ROLE", "reset split runtime role").await;
        schema.drop().await;
        drop_scratch_roles(&[&runtime_role]).await;
    }

    /// One person's pending sign-in, session and review bearer, as the split
    /// runtime role stores, reads, rewrites and sweeps them.
    struct SplitStore {
        sealing_keys: SealingKeys,
        flow_key: [u8; 32],
        pending_payload: PendingSignInPayload,
        session_key: [u8; 32],
        session_payload: SessionPayload,
        deadline: time::OffsetDateTime,
        review_expires: time::OffsetDateTime,
        review_bearer: [u8; 32],
    }

    impl SplitStore {
        async fn new(runtime_client: &Client) -> Self {
            let deadline = review::tests::from_database_now(runtime_client, 3_600).await;
            let review_expires = review::tests::from_database_now(runtime_client, 1_200).await;
            let session_payload = admission_tests::person_payload_with_review(
                admission_tests::ISSUER,
                "alice",
                "split",
                review_expires,
            );
            let review_bearer = admission_tests::bearer_digest(
                review_grant(&session_payload).access_token.as_str(),
            );
            Self {
                sealing_keys: keys(),
                flow_key: fresh_key(),
                pending_payload: pending::tests::payload("split"),
                session_key: fresh_key(),
                session_payload,
                deadline,
                review_expires,
                review_bearer,
            }
        }

        fn new_session(&self) -> NewSession<'_> {
            NewSession {
                key: &self.session_key,
                payload: &self.session_payload,
                deadline: self.deadline,
            }
        }

        /// Asserts that `found` is the admitted session, naming only `label`
        /// on failure.
        fn assert_session(&self, found: &ReadSession, label: &str) {
            assert!(
                found.key == self.session_key
                    && found.payload.kind == self.session_payload.kind
                    && found.payload.issuer == self.session_payload.issuer
                    && found.payload.subject == self.session_payload.subject
                    && found.payload.grants.len() == self.session_payload.grants.len()
                    && sessions::tests::refresh_token(&found.payload)
                        == sessions::tests::refresh_token(&self.session_payload),
                "{label}"
            );
        }
    }

    fn review_grant(payload: &SessionPayload) -> &GrantPayload {
        ok(
            payload
                .grants
                .iter()
                .find(|grant| grant.audience == admission_tests::REVIEW_AUDIENCE)
                .ok_or(()),
            "fixture payload carries the review audience grant",
        )
    }

    /// Admits `session` with its review bearer registered.
    async fn admit(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        session: NewSession<'_>,
    ) -> Result<SessionInsert, SessionInsertError> {
        insert_session(
            client,
            sealing_keys,
            session,
            sessions::tests::IDLE,
            5,
            Some(admission_tests::REVIEW_AUDIENCE),
        )
        .await
    }

    async fn insert_pending(
        client: &Client,
        sealing_keys: &SealingKeys,
        flow_key: &[u8; 32],
        payload: &PendingSignInPayload,
    ) -> Result<(), PendingInsertError> {
        insert_pending_sign_in(
            client,
            sealing_keys,
            flow_key,
            payload,
            pending::tests::LIFETIME,
            5,
        )
        .await
    }

    /// Whether `opened` is the pending sign-in `expected`, by its routing
    /// values, state and refresh token.
    fn pending_matches(opened: &PendingSignInPayload, expected: &PendingSignInPayload) -> bool {
        opened.kind == expected.kind
            && opened.return_to == expected.return_to
            && opened.audiences == expected.audiences
            && opened.hop == expected.hop
            && opened.state.as_str() == expected.state.as_str()
            && pending::tests::refresh_token(opened) == pending::tests::refresh_token(expected)
    }

    /// Before the grant the runtime role cannot reach the sessions table, and
    /// every store call fails without handing back a payload or a session.
    async fn assert_store_refused_before_grant(
        runtime_client: &mut Client,
        store: &SplitStore,
        schema: &str,
    ) {
        let quoted_schema = quote_identifier(schema);
        assert_insufficient_privilege(
            runtime_client.query(&format!("SELECT 1 FROM {quoted_schema}.sessions"), &[]),
            "refuse pre-grant session table access in time",
            "runtime role must not bypass missing grants before migrate_and_grant",
        )
        .await;
        assert_eq!(
            guarded_err(
                insert_pending(
                    runtime_client,
                    &store.sealing_keys,
                    &store.flow_key,
                    &store.pending_payload,
                ),
                "refuse pre-grant pending insert",
            )
            .await,
            PendingInsertError::Unavailable
        );
        assert!(
            guarded_err(
                take_pending_sign_in(runtime_client, &store.sealing_keys, &store.flow_key),
                "refuse pre-grant pending take",
            )
            .await
            .payload
            .is_none(),
            "pre-grant pending take must fail without returning a payload"
        );
        assert!(
            guarded_err(
                admit(runtime_client, &store.sealing_keys, store.new_session()),
                "refuse pre-grant session admission",
            )
            .await
            .replaced
            .is_empty(),
            "pre-grant session admission must fail without replacing sessions"
        );
        assert!(
            guarded_err(
                read_session(
                    runtime_client,
                    &store.sealing_keys,
                    &store.session_key,
                    sessions::tests::IDLE,
                    false,
                ),
                "refuse pre-grant session read",
            )
            .await
            .sessions
            .is_empty(),
            "pre-grant session read must fail"
        );
        assert!(
            guarded_err(
                review_read(
                    runtime_client,
                    &store.sealing_keys,
                    &store.review_bearer,
                    Some(admission_tests::REVIEW_AUDIENCE),
                    sessions::tests::IDLE,
                ),
                "refuse pre-grant review read",
            )
            .await
            .sessions
            .is_empty(),
            "pre-grant review read must fail"
        );
    }

    /// A pending sign-in is taken once with the payload it was inserted with,
    /// and is gone on replay.
    async fn insert_and_take_pending_sign_in(runtime_client: &mut Client, store: &SplitStore) {
        guarded_ok(
            insert_pending(
                runtime_client,
                &store.sealing_keys,
                &store.flow_key,
                &store.pending_payload,
            ),
            "insert pending sign-in under granted runtime role",
        )
        .await;
        match guarded_ok(
            take_pending_sign_in(runtime_client, &store.sealing_keys, &store.flow_key),
            "take pending sign-in under granted runtime role",
        )
        .await
        {
            PendingTake::Live(opened) => assert!(
                pending_matches(&opened, &store.pending_payload),
                "taken pending sign-in matches inserted payload under runtime role"
            ),
            other => panic!("expected live pending sign-in under runtime role, got {other:?}"),
        }
        assert!(matches!(
            guarded_ok(
                take_pending_sign_in(runtime_client, &store.sealing_keys, &store.flow_key),
                "replay pending take under granted runtime role",
            )
            .await,
            PendingTake::Missing
        ));
    }

    /// The session is admitted with its review bearer registered, reads back
    /// by cookie and by review bearer, and is the only live session.
    async fn admit_and_read_back_session(runtime_client: &mut Client, store: &SplitStore) {
        assert!(
            matches!(
                guarded_ok(
                    admit(runtime_client, &store.sealing_keys, store.new_session()),
                    "admit session with review registration under granted runtime role",
                )
                .await,
                SessionInsert::Admitted {
                    replaced,
                    unreadable: 0,
                } if replaced.is_empty()
            ),
            "session admission under granted runtime role must admit without evictions"
        );

        let cookie_read = guarded_ok(
            read_session(
                runtime_client,
                &store.sealing_keys,
                &store.session_key,
                sessions::tests::IDLE,
                true,
            ),
            "read session under granted runtime role",
        )
        .await;
        assert!(cookie_read.ended.is_none());
        assert_eq!(cookie_read.unreadable, 0);
        let read_back = ok(
            cookie_read.session.ok_or(()),
            "admitted session is readable by cookie under runtime role",
        );
        store.assert_session(
            &read_back,
            "cookie read-back matches admitted session under runtime role",
        );

        let review_back = guarded_ok(
            review_read(
                runtime_client,
                &store.sealing_keys,
                &store.review_bearer,
                Some(admission_tests::REVIEW_AUDIENCE),
                sessions::tests::IDLE,
            ),
            "read session by review bearer under granted runtime role",
        )
        .await;
        assert!(review_back.ended.is_empty());
        assert_eq!(review_back.unreadable, 0);
        match review_back.found {
            ReviewFound::One(found) => store.assert_session(
                &found,
                "review read-back matches admitted session under runtime role",
            ),
            other => panic!("expected one review session under runtime role, got {other:?}"),
        }

        let never_stored = fresh_key();
        assert!(
            guarded_ok(
                ended_among(
                    runtime_client,
                    &[store.session_key, never_stored],
                    sessions::tests::IDLE,
                ),
                "ask ended sessions under granted runtime role",
            )
            .await
                == vec![never_stored],
            "only the never-stored key is ended"
        );
        assert_eq!(
            guarded_ok(
                session_count(runtime_client),
                "count sessions under granted runtime role",
            )
            .await,
            1
        );
    }

    /// Both renewal lock APIs set their transaction settings and take the
    /// advisory lock as the runtime role.
    async fn take_both_renewal_locks(runtime_client: &mut Client, probe: &Client, key: &[u8; 32]) {
        let held = hold_renewal_lock(runtime_client, probe, key).await;
        guarded_ok(held.rollback(), "release tried renewal lock").await;
        let waiting = guarded_ok(
            runtime_client.transaction(),
            "open waiting renewal transaction",
        )
        .await;
        assert_eq!(
            guarded(
                wait_renewal_lock(&waiting, key, Instant::now() + Duration::from_secs(5)),
                "wait for renewal lock under granted runtime role in time",
            )
            .await,
            Ok(())
        );
        assert!(!is_free(probe, key).await);
        guarded_ok(waiting.rollback(), "release waited renewal lock").await;
    }

    /// Rewrites and backoff update the session row as the runtime role.
    async fn rewrite_session(
        runtime_client: &mut Client,
        migrator_client: &Client,
        store: &SplitStore,
    ) {
        let SplitStore {
            sealing_keys,
            session_key,
            review_bearer,
            review_expires,
            ..
        } = store;
        guarded_ok(
            note_unavailable(runtime_client, session_key),
            "note issuer unavailable under granted runtime role",
        )
        .await;
        let noted = read_live(runtime_client, sealing_keys, session_key).await;
        assert!(noted.renew_retry_at.is_some(), "backoff is stored");
        let choice = || ActingForPayload {
            register: "urn:register:split".to_owned(),
            party: "party-split".to_owned(),
        };
        assert_eq!(
            guarded_ok(
                set_acting_for(
                    runtime_client,
                    sealing_keys,
                    session_key,
                    sessions::tests::IDLE,
                    None,
                    choice(),
                ),
                "set acting-for under granted runtime role",
            )
            .await,
            SetActingFor::Stored
        );
        match guarded_ok(
            clear_acting_for(
                runtime_client,
                sealing_keys,
                session_key,
                sessions::tests::IDLE,
            ),
            "clear acting-for under granted runtime role",
        )
        .await
        {
            ClearActingFor::Cleared(previous) => assert!(
                previous.register == choice().register && previous.party == choice().party,
                "cleared choice is the stored one"
            ),
            other => panic!("expected cleared choice under runtime role, got {other:?}"),
        }

        // Renewing the review grant with its same bearer moves the stored
        // review entry's expiry through the upsert and clears the backoff.
        let renewed_expires = review::tests::from_database_now(runtime_client, 2_400).await;
        assert!(matches!(
            guarded_ok(
                apply_renewed(
                    runtime_client,
                    sealing_keys,
                    session_key,
                    sessions::tests::IDLE,
                    admission_tests::REVIEW_AUDIENCE,
                    Some(admission_tests::REVIEW_AUDIENCE),
                    RenewedGrant {
                        access_token: review_grant(&store.session_payload).access_token.clone(),
                        expires_at: renewed_expires,
                        refresh_token: None,
                    },
                ),
                "apply renewed review grant under granted runtime role",
            )
            .await,
            ApplyRenewed::Stored
        ));
        let renewed = read_live(runtime_client, sealing_keys, session_key).await;
        assert!(renewed.renew_retry_at.is_none(), "backoff is cleared");
        assert!(renewed.payload.acting_for.is_none());
        store.assert_session(&renewed, "renewed session keeps its person and grants");
        let moved_entries: i64 = query_scalar(
            migrator_client,
            "SELECT count(*) FROM review_tokens \
             WHERE session_key = $1 AND bearer_digest = $2 AND expires_at > $3",
            &[
                &session_key.as_slice(),
                &review_bearer.as_slice(),
                &SystemTime::from(*review_expires),
            ],
            "count moved review entries",
        )
        .await;
        assert_eq!(moved_entries, 1);
    }

    /// A second session's expired review entry is swept, then the first
    /// session's removal cascades to its own review entry, and the expired
    /// second session is swept last.
    async fn sweep_and_remove_sessions(
        runtime_client: &mut Client,
        migrator_client: &Client,
        store: &SplitStore,
    ) {
        let SplitStore {
            sealing_keys,
            session_key,
            session_payload,
            ..
        } = store;
        let swept_key = fresh_key();
        let swept_payload = admission_tests::person_payload_with_review(
            admission_tests::ISSUER,
            "bob",
            "split-swept",
            store.review_expires,
        );
        assert!(matches!(
            guarded_ok(
                admit(
                    runtime_client,
                    sealing_keys,
                    NewSession {
                        key: &swept_key,
                        payload: &swept_payload,
                        deadline: store.deadline,
                    },
                ),
                "admit second session under granted runtime role",
            )
            .await,
            SessionInsert::Admitted { .. }
        ));
        exec_one(
            migrator_client,
            "UPDATE review_tokens SET expires_at = now() - interval '1 second' \
             WHERE session_key = $1",
            &[&swept_key.as_slice()],
            "expire second session's review entry",
        )
        .await;
        assert_eq!(
            guarded_ok(
                sweep_review_bearers(runtime_client, 10, Instant::now() + Duration::from_secs(10)),
                "sweep review entries under granted runtime role",
            )
            .await,
            1
        );
        match guarded_ok(
            remove_session(runtime_client, sealing_keys, session_key),
            "remove session under granted runtime role",
        )
        .await
        {
            SessionRemoval::Removed(payload) => assert!(
                payload.subject == session_payload.subject
                    && sessions::tests::refresh_token(&payload)
                        == sessions::tests::refresh_token(session_payload),
                "removed payload is the admitted one"
            ),
            other => panic!("expected removed session under runtime role, got {other:?}"),
        }
        let remaining_entries: i64 = query_scalar(
            migrator_client,
            "SELECT count(*) FROM review_tokens",
            &[],
            "count remaining review entries",
        )
        .await;
        assert_eq!(remaining_entries, 0, "removal cascades to review entries");

        sessions::tests::change(
            migrator_client,
            &swept_key,
            "deadline = now() - interval '1 second'",
            None,
        )
        .await;
        let swept = guarded_ok(
            sweep_sessions(
                runtime_client,
                sealing_keys,
                sessions::tests::IDLE,
                10,
                Instant::now() + Duration::from_secs(10),
            ),
            "sweep sessions under granted runtime role",
        )
        .await;
        assert_eq!(swept.unreadable, 0);
        assert!(
            swept.sessions.len() == 1 && swept.sessions[0].key == swept_key,
            "sweep takes only the expired session"
        );
        assert_eq!(
            guarded_ok(
                session_count(runtime_client),
                "count no sessions under granted runtime role",
            )
            .await,
            0
        );
    }

    /// An expired pending sign-in is swept with its payload.
    async fn sweep_expired_pending_sign_in(
        runtime_client: &mut Client,
        migrator_client: &Client,
        sealing_keys: &SealingKeys,
    ) {
        let swept_flow_key = fresh_key();
        let swept_pending = pending::tests::payload("split-swept");
        guarded_ok(
            insert_pending(
                runtime_client,
                sealing_keys,
                &swept_flow_key,
                &swept_pending,
            ),
            "insert pending sign-in to sweep under granted runtime role",
        )
        .await;
        exec_one(
            migrator_client,
            "UPDATE pending_sign_ins SET deadline = now() - interval '1 second' \
             WHERE flow_key = $1",
            &[&swept_flow_key.as_slice()],
            "expire pending sign-in",
        )
        .await;
        let swept_pending_sign_ins = guarded_ok(
            sweep_pending_sign_ins(
                runtime_client,
                sealing_keys,
                10,
                Instant::now() + Duration::from_secs(10),
            ),
            "sweep pending sign-ins under granted runtime role",
        )
        .await;
        assert_eq!(swept_pending_sign_ins.unreadable, 0);
        assert!(
            swept_pending_sign_ins.payloads.len() == 1
                && pending_matches(&swept_pending_sign_ins.payloads[0], &swept_pending),
            "pending sweep takes only the expired sign-in"
        );
    }

    #[tokio::test]
    async fn second_start_does_nothing_and_partial_shortfall_grants_only_missing_privileges() {
        let schema = empty_schema().await;
        let mut client = schema.connect().await;
        let runtime_role = unique_role_name("session_grant_repeat");
        create_scratch_roles(&client, &[&runtime_role]).await;

        assert_grant(
            &mut client,
            &runtime_role,
            Ok(GrantOutcome::Granted { privileges: 13 }),
            "initial migrate and grant in time",
        )
        .await;
        let before = catalog_acl_snapshot(&client, &schema.name).await;

        // Second start issues no GRANT, changes no catalog row, and emits no log.
        assert_silent_grant(
            &mut client,
            &runtime_role,
            GrantOutcome::AlreadyGranted,
            "second migrate and grant in time",
        )
        .await;
        assert_eq!(catalog_acl_snapshot(&client, &schema.name).await, before);

        // Revoking two privileges causes the next start to grant only those two.
        let quoted_role = quote_identifier(&runtime_role);
        exec_batch(
            &client,
            &format!(
                "REVOKE UPDATE ON TABLE sessions FROM {quoted_role}; \
                 REVOKE DELETE ON TABLE review_tokens FROM {quoted_role};"
            ),
            "revoke two privileges",
        )
        .await;
        assert_grant(
            &mut client,
            &runtime_role,
            Ok(GrantOutcome::Granted { privileges: 2 }),
            "grant only revoked privileges in time",
        )
        .await;

        schema.drop().await;
        drop_scratch_roles(&[&runtime_role]).await;
    }

    #[tokio::test]
    async fn same_role_issues_no_grant_and_keeps_acl_unchanged() {
        let schema = empty_schema().await;
        let mut client = schema.connect().await;
        let same_role: String = query_scalar(
            &client,
            "SELECT current_user::text",
            &[],
            "read current_user",
        )
        .await;

        assert_silent_grant(
            &mut client,
            &same_role,
            GrantOutcome::SameRole,
            "migrate and grant with same role in time",
        )
        .await;
        assert_eq!(recorded_versions(&client).await, vec![1, 2]);
        assert!(acl_grantees(&client, &schema.name).await.is_empty());

        schema.drop().await;
    }

    #[tokio::test]
    async fn runtime_role_members_rule_refuses_plain_members_and_allows_leaf_admin_option() {
        // Plain member on a fresh schema: fixed warning, named error, rollback.
        let fresh_schema = empty_schema().await;
        let mut fresh_client = fresh_schema.connect().await;
        let membered_role = unique_role_name("session_grant_membered");
        let plain_member = unique_role_name("session_grant_member");
        create_scratch_roles(&fresh_client, &[&membered_role, &plain_member]).await;
        exec_batch(
            &fresh_client,
            &format!(
                "GRANT {} TO {}",
                quote_identifier(&membered_role),
                quote_identifier(&plain_member),
            ),
            "grant plain membership",
        )
        .await;

        let rendered = assert_members_refused(
            &mut fresh_client,
            &membered_role,
            all_missing_privileges(),
            "refuse membered role on fresh schema in time",
        )
        .await;
        assert!(rendered.contains("sessions"));
        assert!(rendered.contains("pending_sign_ins"));
        assert!(rendered.contains("review_tokens"));
        assert!(rendered.contains("USAGE on schema"));
        assert!(acl_grantees(&fresh_client, &fresh_schema.name)
            .await
            .is_empty());

        // On an already-migrated schema where all privileges except DELETE on
        // pending_sign_ins were granted by hand, refusal names only that gap,
        // and hand-granting the last privilege allows startup with no warning.
        run_migrate(
            &mut fresh_client,
            "migrate schema for partial hand-grant test in time",
        )
        .await;
        let quoted_membered = quote_identifier(&membered_role);
        let quoted_schema = quote_identifier(&fresh_schema.name);
        exec_batch(
            &fresh_client,
            &format!(
                "GRANT USAGE ON SCHEMA {quoted_schema} TO {quoted_membered}; \
                 GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE sessions TO {quoted_membered}; \
                 GRANT SELECT, INSERT, UPDATE ON TABLE pending_sign_ins TO {quoted_membered}; \
                 GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE review_tokens TO {quoted_membered};"
            ),
            "hand-grant all except pending DELETE",
        )
        .await;
        let _ = assert_members_refused(
            &mut fresh_client,
            &membered_role,
            vec![table_priv(
                StoreTable::PendingSignIns,
                TablePrivilege::Delete,
            )],
            "refuse membered role missing one privilege in time",
        )
        .await;

        exec_batch(
            &fresh_client,
            &format!("GRANT DELETE ON TABLE pending_sign_ins TO {quoted_membered};"),
            "hand-grant remaining privilege",
        )
        .await;
        assert_silent_grant(
            &mut fresh_client,
            &membered_role,
            GrantOutcome::AlreadyGranted,
            "accept hand-granted membered role in time",
        )
        .await;

        // Provisioned CREATEROLE administrator (two pg_auth_members rows, one
        // with ADMIN OPTION and one plain, and no members of its own) is
        // exempt, so automatic grants proceed.
        let admin_schema = empty_schema().await;
        let mut admin_client = admin_schema.connect().await;
        let admin_role = unique_role_name("session_grant_admin");
        let provisioned_role = unique_role_name("session_grant_prov");
        exec_batch(
            &admin_client,
            &format!(
                "CREATE ROLE {} NOLOGIN CREATEROLE",
                quote_identifier(&admin_role)
            ),
            "create createrole admin",
        )
        .await;
        let create_tx = guarded_ok(admin_client.transaction(), "open createrole tx").await;
        exec_batch(
            &create_tx,
            &format!(
                "SET LOCAL ROLE {}; \
                 SET LOCAL createrole_self_grant = 'set,inherit'; \
                 CREATE ROLE {} NOLOGIN;",
                quote_identifier(&admin_role),
                quote_identifier(&provisioned_role),
            ),
            "create provisioned runtime role",
        )
        .await;
        guarded_ok(create_tx.commit(), "commit provisioned runtime role").await;

        let admin_rows = guarded_ok(
            admin_client.query(
                "SELECT m.admin_option \
                 FROM pg_catalog.pg_auth_members AS m \
                 JOIN pg_catalog.pg_roles AS r ON r.oid = m.roleid \
                 JOIN pg_catalog.pg_roles AS a ON a.oid = m.member \
                 WHERE r.rolname = $1 AND a.rolname = $2 \
                 ORDER BY m.admin_option",
                &[&provisioned_role, &admin_role],
            ),
            "verify two-row admin membership",
        )
        .await;
        let admin_flags: Vec<bool> = admin_rows
            .iter()
            .map(|row| ok(row.try_get::<_, bool>(0), "read admin_option"))
            .collect();
        assert_eq!(admin_flags, vec![false, true]);

        assert_grant(
            &mut admin_client,
            &provisioned_role,
            Ok(GrantOutcome::Granted { privileges: 13 }),
            "grant provisioned role with leaf admin in time",
        )
        .await;

        // Once the administrator itself has a member, it is no longer exempt.
        let behind_role = unique_role_name("session_grant_behind");
        let chained_role = unique_role_name("session_grant_chained");
        create_scratch_roles(&admin_client, &[&behind_role, &chained_role]).await;
        exec_batch(
            &admin_client,
            &format!(
                "GRANT {} TO {} WITH ADMIN OPTION; \
                 GRANT {} TO {};",
                quote_identifier(&chained_role),
                quote_identifier(&admin_role),
                quote_identifier(&admin_role),
                quote_identifier(&behind_role),
            ),
            "grant chained admin membership",
        )
        .await;
        let _ = assert_members_refused(
            &mut admin_client,
            &chained_role,
            all_missing_privileges(),
            "refuse admin with members of its own in time",
        )
        .await;
        assert!(!acl_grantees(&admin_client, &admin_schema.name)
            .await
            .contains(&chained_role));

        fresh_schema.drop().await;
        admin_schema.drop().await;
        drop_scratch_roles(&[
            &plain_member,
            &membered_role,
            &behind_role,
            &chained_role,
            &provisioned_role,
            &admin_role,
        ])
        .await;
    }

    #[tokio::test]
    async fn recheck_rolls_back_and_names_missing_table_or_schema_usage_and_rejects_unknown_role() {
        let schema = empty_schema().await;
        let mut client = schema.connect().await;
        let missing_role = unique_role_name("session_grant_absent");

        // Unknown role and reserved `public` are rejected without grants.
        assert_grant(
            &mut client,
            "public",
            Err(RuntimeGrantError::UnknownRuntimeRole),
            "reject public pseudo-role in time",
        )
        .await;
        assert_grant(
            &mut client,
            &missing_role,
            Err(RuntimeGrantError::UnknownRuntimeRole),
            "reject nonexistent role in time",
        )
        .await;
        assert!(acl_grantees(&client, &schema.name).await.is_empty());

        // Migrate as owner, then hand ownership of everything except
        // `review_tokens` to a non-superuser migrator. First, with no rights
        // on `review_tokens`, PostgreSQL fails the table GRANT with a hard
        // INSUFFICIENT_PRIVILEGE error; the refusal must name only the
        // attempted missing privileges on `review_tokens` without raw driver
        // text and roll back the earlier table grants.
        run_migrate(&mut client, "migrate schema for non-owner test in time").await;
        let migrator = unique_role_name("session_grant_migrator");
        let runtime = unique_role_name("session_grant_target");
        create_scratch_roles(&client, &[&migrator, &runtime]).await;

        let owner: String =
            query_scalar(&client, "SELECT current_user::text", &[], "read owner role").await;
        let quoted_schema = quote_identifier(&schema.name);
        let quoted_migrator = quote_identifier(&migrator);
        let quoted_owner = quote_identifier(&owner);

        exec_batch(
            &client,
            &format!(
                "ALTER SCHEMA {quoted_schema} OWNER TO {quoted_migrator}; \
                 ALTER TABLE sessions OWNER TO {quoted_migrator}; \
                 ALTER TABLE pending_sign_ins OWNER TO {quoted_migrator}; \
                 GRANT SELECT ON TABLE session_schema_migrations TO {quoted_migrator};"
            ),
            "assign partial ownership to migrator",
        )
        .await;
        assert_refused_and_rolled_back(
            &mut client,
            &schema.name,
            &migrator,
            &runtime,
            all_table_privileges(StoreTable::ReviewTokens),
            "the runtime role lacks SELECT, INSERT, UPDATE, DELETE on review_tokens",
            "refuse unowned review_tokens with no migrator rights in time",
        )
        .await;

        // Next, give the migrator SELECT without GRANT OPTION on
        // `review_tokens` (and nothing to `runtime`), so PostgreSQL turns the
        // non-owner GRANT into a silent warning no-op. Post-grant recheck must
        // catch the specific `review_tokens` shortfall and roll back the
        // partial grants on the other tables and schema.
        exec_batch(
            &client,
            &format!("GRANT SELECT ON TABLE review_tokens TO {quoted_migrator};"),
            "grant non-grantable SELECT on review_tokens to migrator",
        )
        .await;
        assert_refused_and_rolled_back(
            &mut client,
            &schema.name,
            &migrator,
            &runtime,
            all_table_privileges(StoreTable::ReviewTokens),
            "the runtime role lacks SELECT, INSERT, UPDATE, DELETE on review_tokens",
            "fail on unowned review_tokens warning in time",
        )
        .await;

        // Now give migrator ownership of all three tables, but return schema
        // ownership to owner with only USAGE, CREATE (no GRANT OPTION).
        // Recheck must name `SchemaUsage` and roll back all three table grants.
        exec_batch(
            &client,
            &format!(
                "ALTER TABLE review_tokens OWNER TO {quoted_migrator}; \
                 ALTER SCHEMA {quoted_schema} OWNER TO {quoted_owner}; \
                 GRANT USAGE, CREATE ON SCHEMA {quoted_schema} TO {quoted_migrator};"
            ),
            "assign table-only ownership to migrator",
        )
        .await;
        assert_refused_and_rolled_back(
            &mut client,
            &schema.name,
            &migrator,
            &runtime,
            vec![MissingPrivilege::SchemaUsage],
            "the runtime role lacks USAGE on schema",
            "fail on unowned schema USAGE in time",
        )
        .await;

        schema.drop().await;
        drop_scratch_roles(&[&migrator, &runtime]).await;
    }

    #[tokio::test]
    async fn grant_lock_is_per_schema_disjoint_from_renewal_and_migration_and_scopes_to_current_schema(
    ) {
        let first = empty_schema().await;
        let second = empty_schema().await;
        let mut first_client = first.connect().await;
        let mut holder = connect().await;
        let runtime_role = unique_role_name("session_grant_lock");
        create_scratch_roles(&first_client, &[&runtime_role]).await;

        let schema_hash: i32 = query_scalar(
            &holder,
            "SELECT hashtext($1)",
            &[&first.name],
            "hash first schema name",
        )
        .await;

        // Build a one-argument renewal key with the same bits as
        // (GRANT_LOCK_CLASS, hashtext(first.name)).
        let mut renewal_key = [0_u8; 32];
        renewal_key[..4].copy_from_slice(&GRANT_LOCK_CLASS.to_be_bytes());
        renewal_key[4..8].copy_from_slice(&schema_hash.to_be_bytes());

        let renewal_tx = guarded_ok(holder.transaction(), "open renewal lock tx").await;
        assert_eq!(try_renewal_lock(&renewal_tx, &renewal_key).await, Ok(()));
        assert_grant(
            &mut first_client,
            &runtime_role,
            Ok(GrantOutcome::Granted { privileges: 13 }),
            "migrate and grant under held renewal lock in time",
        )
        .await;
        guarded_ok(renewal_tx.commit(), "release renewal lock").await;

        // Holding GRANT_LOCK_CLASS on `second` does not block migration-only
        // runs on `second`, and does not block `first`, while it serializes
        // `migrate_and_grant` on `second`.
        let blocker_tx = guarded_ok(holder.transaction(), "open grant lock blocker tx").await;
        let _ = guarded_ok(
            blocker_tx.execute(
                "SELECT pg_catalog.pg_advisory_xact_lock($1, pg_catalog.hashtext($2))",
                &[&GRANT_LOCK_CLASS, &second.name],
            ),
            "hold second schema grant lock",
        )
        .await;

        let mut second_mig_client = second.connect().await;
        run_migrate(
            &mut second_mig_client,
            "migration lock stays disjoint from grant lock in time",
        )
        .await;
        assert_grant(
            &mut first_client,
            &runtime_role,
            Ok(GrantOutcome::AlreadyGranted),
            "first schema does not wait on second schema grant lock in time",
        )
        .await;

        // Set search_path to `second, first` to verify grants resolve only in
        // `current_schema()` (`second`) even though `first` is already granted.
        let mut second_grant_client = connect().await;
        exec_batch(
            &second_grant_client,
            &format!(
                "SET search_path TO {}, {}",
                quote_identifier(&second.name),
                quote_identifier(&first.name),
            ),
            "set two-schema search_path",
        )
        .await;
        let runtime_for_task = runtime_role.clone();
        let waiting = tokio::spawn(async move {
            guarded(
                migrate_and_grant(&mut second_grant_client, &runtime_for_task),
                "second schema grant completes once lock releases",
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!waiting.is_finished());

        guarded_ok(blocker_tx.commit(), "release second schema grant lock").await;
        let outcome = ok(waiting.await, "join second schema grant task");
        assert_eq!(outcome, Ok(GrantOutcome::Granted { privileges: 13 }));
        assert_eq!(
            acl_grantees(&second_mig_client, &second.name).await,
            BTreeSet::from([runtime_role.clone()])
        );

        second.drop().await;
        first.drop().await;
        drop_scratch_roles(&[&runtime_role]).await;
    }
}
