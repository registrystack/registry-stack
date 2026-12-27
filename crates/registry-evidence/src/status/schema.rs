//! The ledger's PostgreSQL schema and its migrations.
//!
//! Migrations are applied in one transaction under an advisory lock, in the
//! order of [`MIGRATIONS`], and recorded in the schema's own
//! `schema_migrations` table. A database that records a migration this build
//! does not know is refused rather than written to.

use std::fmt;

use tokio_postgres::IsolationLevel;

use super::error::StatusError;
use super::pools::ReservedPool;

/// The schema the ledger uses unless the deployment names another.
pub const DEFAULT_SCHEMA: &str = "evidence_status";

/// Ordered migrations: a version and the SQL that creates it. The SQL names
/// tables unqualified; it runs with the ledger schema first on the search
/// path.
const MIGRATIONS: [(i64, &str); 4] = [
    (1, include_str!("migrations/0001_lists_and_allocations.sql")),
    (
        2,
        include_str!("migrations/0002_transitions_observations.sql"),
    ),
    (3, include_str!("migrations/0003_operator_requests.sql")),
    (
        4,
        include_str!("migrations/0004_suspended_entries_and_key_versions.sql"),
    ),
];

/// Advisory lock class for migrations; the second key is the schema name's
/// hash, so ledgers in different schemas migrate independently.
const MIGRATION_LOCK_CLASS: i32 = 0x6576_6d31;

/// A validated PostgreSQL schema name: lower-case ASCII letters, digits and
/// underscores, starting with a letter or underscore, at most 63 bytes, and
/// not in the reserved `pg_` namespace. Validation makes it safe to quote into
/// statements.
#[derive(Clone, PartialEq, Eq)]
pub struct SchemaName(String);

impl SchemaName {
    pub fn new(name: &str) -> Result<Self, StatusError> {
        let valid = (1..=63).contains(&name.len())
            && name
                .bytes()
                .next()
                .is_some_and(|first| first.is_ascii_lowercase() || first == b'_')
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            && !name.starts_with("pg_");
        if valid {
            Ok(Self(name.to_owned()))
        } else {
            Err(StatusError::Configuration(
                "the status schema name is not a plain lower-case PostgreSQL identifier",
            ))
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The schema name as a quoted identifier.
    pub(crate) fn quoted(&self) -> String {
        format!("\"{}\"", self.0)
    }
}

impl Default for SchemaName {
    fn default() -> Self {
        Self(DEFAULT_SCHEMA.to_owned())
    }
}

impl fmt::Debug for SchemaName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("SchemaName").field(&self.0).finish()
    }
}

/// Create the schema if needed and apply every migration it lacks.
pub(crate) async fn migrate(
    schema: &SchemaName,
    pool: &ReservedPool,
    runtime_role: &str,
) -> Result<(), StatusError> {
    let mut client = pool.client().await?;
    let transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .await
        .map_err(|error| StatusError::database(&error))?;
    let quoted = schema.quoted();
    transaction
        .execute(
            "SELECT pg_advisory_xact_lock($1, hashtext($2))",
            &[&MIGRATION_LOCK_CLASS, &schema.as_str()],
        )
        .await
        .map_err(|error| StatusError::database(&error))?;
    // Set after the migration lock, so it bounds only the waits for table
    // locks and starts that migrate at once still wait for each other.
    transaction
        .batch_execute(registry_platform_postgres::migration_lock_timeout_sql())
        .await
        .map_err(|error| StatusError::database(&error))?;
    transaction
        .batch_execute(&format!(
            "CREATE SCHEMA IF NOT EXISTS {quoted};
             SET LOCAL search_path TO {quoted};
             CREATE TABLE IF NOT EXISTS schema_migrations (
                 version bigint PRIMARY KEY CHECK (version > 0),
                 applied_at timestamptz NOT NULL
             );"
        ))
        .await
        .map_err(|error| StatusError::database(&error))?;
    let applied: Vec<i64> = transaction
        .query(
            "SELECT version FROM schema_migrations ORDER BY version",
            &[],
        )
        .await
        .map_err(|error| StatusError::database(&error))?
        .iter()
        .map(|row| row.get(0))
        .collect();
    let known: Vec<i64> = MIGRATIONS.iter().map(|(version, _)| *version).collect();
    if applied.len() > known.len() || applied[..] != known[..applied.len()] {
        return Err(StatusError::SchemaVersion);
    }
    for (version, sql) in &MIGRATIONS[applied.len()..] {
        transaction
            .batch_execute(sql)
            .await
            .map_err(|error| StatusError::database(&error))?;
        transaction
            .execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES ($1, now())",
                &[version],
            )
            .await
            .map_err(|error| StatusError::database(&error))?;
    }
    grant_runtime_role(&transaction, runtime_role).await?;
    transaction
        .commit()
        .await
        .map_err(|error| StatusError::database(&error))
}

/// Grant `runtime_role`, when it is not the migrating role, what the
/// runtime reads and writes in the ledger schema: every table and sequence,
/// and the schema's functions. It reads the migration record but never writes
/// it, and it is granted no DELETE on allocations, so an issued entry is never
/// removed through the runtime login. Run on every migration, so a lost
/// grant is restored at the next start.
async fn grant_runtime_role(
    transaction: &tokio_postgres::Transaction<'_>,
    runtime_role: &str,
) -> Result<(), StatusError> {
    let row = transaction
        .query_one(
            "SELECT current_user::text, quote_ident($1), quote_ident(current_schema())",
            &[&runtime_role],
        )
        .await
        .map_err(|error| StatusError::database(&error))?;
    let migration_role: String = row.get(0);
    if migration_role == runtime_role {
        return Ok(());
    }
    let role: String = row.get(1);
    let schema: String = row.get(2);
    let mut statements = vec![format!("GRANT USAGE ON SCHEMA {schema} TO {role}")];
    let relations = transaction
        .query(
            "SELECT c.relname::text, format('%I.%I', n.nspname, c.relname), c.relkind::text
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p', 'S')
             ORDER BY c.relname",
            &[],
        )
        .await
        .map_err(|error| StatusError::database(&error))?;
    for row in relations {
        let table: String = row.get(0);
        let name: String = row.get(1);
        let kind: String = row.get(2);
        statements.push(match (kind.as_str(), table.as_str()) {
            ("S", _) => format!("GRANT USAGE, SELECT ON SEQUENCE {name} TO {role}"),
            (_, "schema_migrations") => format!("GRANT SELECT ON TABLE {name} TO {role}"),
            (_, "allocations") => format!("GRANT SELECT, INSERT, UPDATE ON TABLE {name} TO {role}"),
            _ => format!("GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {name} TO {role}"),
        });
    }
    let functions = transaction
        .query(
            "SELECT format('%I.%I(%s)', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid))
             FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = current_schema() AND p.prokind = 'f' ORDER BY 1",
            &[],
        )
        .await
        .map_err(|error| StatusError::database(&error))?;
    for row in functions {
        let name: String = row.get(0);
        statements.push(format!("GRANT EXECUTE ON FUNCTION {name} TO {role}"));
    }
    transaction
        .batch_execute(&statements.join(";\n"))
        .await
        .map_err(|error| StatusError::database(&error))
}

#[cfg(test)]
mod tests {
    use super::{SchemaName, DEFAULT_SCHEMA};

    #[test]
    fn schema_names_are_plain_lower_case_identifiers() {
        assert_eq!(SchemaName::default().as_str(), DEFAULT_SCHEMA);
        assert_eq!(SchemaName::default().quoted(), "\"evidence_status\"");
        for valid in ["evidence_status", "_ledger", "status_2", &"a".repeat(63)] {
            assert!(SchemaName::new(valid).is_ok(), "{valid}");
        }
        for invalid in [
            "",
            "Evidence",
            "2status",
            "evidence-status",
            "evidence\"status",
            "pg_status",
            "status; DROP",
            &"a".repeat(64),
        ] {
            assert!(SchemaName::new(invalid).is_err(), "{invalid}");
        }
    }
}
