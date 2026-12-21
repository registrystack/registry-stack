// SPDX-License-Identifier: Apache-2.0

//! Concurrent index preparation, ledger tracking, validity checks, and
//! adoption during package activation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio_postgres::{Client, GenericClient, NoTls};

use crate::generated_ddl::{quote_identifier, DdlStatement, DdlStatementKind};
use crate::model::CompiledRegistry;

use super::catalog::MANAGED_SCHEMAS;
use super::config::ConnectionTls;
use super::migration_ledger::statement_checksum;
use super::{
    verify_migration_role, ConnectionConfig, PostgresFailure, PostgresKernelError, RegistryLockKey,
    Result, RuntimeRevoke, SqlIdentifier,
};

pub(crate) const PREPARED_INDEXES_TABLE: &str = "registry_internal.registry_prepared_indexes";

const PROGRESS_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// One internal store index declared as data, without `IF NOT EXISTS`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InternalIndexSpec {
    pub schema: String,
    pub name: String,
    pub table: String,
    pub statement: String,
}

impl InternalIndexSpec {
    pub(crate) const fn static_ref(
        schema: &'static str,
        name: &'static str,
        table: &'static str,
        statement: &'static str,
    ) -> StaticInternalIndexSpec {
        StaticInternalIndexSpec {
            schema,
            name,
            table,
            statement,
        }
    }

    pub(crate) fn qualified_name(&self) -> String {
        format!("{}.{}", self.schema, self.name)
    }

    pub(crate) fn statement_sha256(&self) -> String {
        statement_checksum(&self.statement)
    }
}

/// Const-constructible internal index spec declared beside each store's DDL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StaticInternalIndexSpec {
    pub schema: &'static str,
    pub name: &'static str,
    pub table: &'static str,
    pub statement: &'static str,
}

impl StaticInternalIndexSpec {
    pub(crate) fn into_owned(self) -> InternalIndexSpec {
        InternalIndexSpec {
            schema: self.schema.to_owned(),
            name: self.name.to_owned(),
            table: self.table.to_owned(),
            statement: self.statement.to_owned(),
        }
    }
}

impl From<StaticInternalIndexSpec> for InternalIndexSpec {
    fn from(spec: StaticInternalIndexSpec) -> Self {
        spec.into_owned()
    }
}

impl From<registry_platform_hooks::delivery_schema::DeliveryIndexSpec> for InternalIndexSpec {
    fn from(spec: registry_platform_hooks::delivery_schema::DeliveryIndexSpec) -> Self {
        Self {
            schema: spec.schema,
            name: spec.name,
            table: spec.table,
            statement: spec.statement,
        }
    }
}

impl From<registry_platform_dispatch::postgres::JobIndexSpec> for InternalIndexSpec {
    fn from(spec: registry_platform_dispatch::postgres::JobIndexSpec) -> Self {
        Self {
            schema: spec.schema,
            name: spec.name,
            table: spec.table,
            statement: spec.statement,
        }
    }
}

/// Status of one index in `bregctl plan` and preparation planning.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IndexPreparationStatus {
    ToBuild,
    Prepared,
    InvalidWillRebuild,
    InActivation,
}

impl IndexPreparationStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToBuild => "to build",
            Self::Prepared => "prepared",
            Self::InvalidWillRebuild => "invalid, will rebuild",
            Self::InActivation => "in activation",
        }
    }
}

/// Value-free summary of one index planned for a successor activation.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedIndexPreparation {
    pub index_name: String,
    pub table_name: String,
    pub estimated_rows: u64,
    pub status: IndexPreparationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Operator-facing progress events emitted while preparing indexes before activation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IndexPreparationEvent {
    DroppingAbandoned {
        index_name: String,
    },
    DroppedAbandoned {
        index_name: String,
    },
    DroppingInvalid {
        index_name: String,
    },
    ReusingPrepared {
        index_name: String,
    },
    Building {
        index_name: String,
        table_name: String,
    },
    Progress {
        index_name: String,
        phase: String,
        blocks_done: i64,
        blocks_total: i64,
        tuples_done: i64,
        tuples_total: i64,
        waiting_sessions: Option<i64>,
        oldest_transaction_seconds: Option<i64>,
    },
    Built {
        index_name: String,
    },
    Failed {
        index_name: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PreparedIndexRow {
    pub index_name: String,
    pub table_name: String,
    pub package_digest: String,
    pub statement_sha256: String,
    pub definition: Option<String>,
    pub state: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PreparableIndexItem {
    pub schema: String,
    pub name: String,
    pub table_name: String,
    pub statement_id: Option<String>,
    pub statement_sql: String,
    pub statement_sha256: String,
    pub estimated_rows: u64,
    pub status: IndexPreparationStatus,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct IndexPreparationPlan {
    pub items: Vec<PreparableIndexItem>,
    pub abandoned: Vec<PreparedIndexRow>,
    pub ledger_present: bool,
}

impl IndexPreparationPlan {
    pub(crate) fn planned(&self) -> Vec<PlannedIndexPreparation> {
        self.items
            .iter()
            .map(|item| PlannedIndexPreparation {
                index_name: format!("{}.{}", item.schema, item.name),
                table_name: item.table_name.clone(),
                estimated_rows: item.estimated_rows,
                status: item.status,
                reason: item.reason.clone(),
            })
            .collect()
    }
}

/// Every internal index expected for `registry`, from one shared source of
/// truth used by catalog drift checks and index preparation.
pub(crate) fn expected_internal_indexes(registry: &CompiledRegistry) -> Vec<InternalIndexSpec> {
    let mut specs = Vec::new();
    specs.extend(
        crate::action_evidence_retention::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        crate::attachment_store::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        crate::attachment_verification_worker::job_table()
            .index_specs()
            .into_iter()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        crate::history_commit::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        crate::import_authority::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        crate::ingestion_store::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        crate::mutation::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    if !registry.actions().actions.is_empty() {
        specs.push(InternalIndexSpec::from(
            crate::mutation::IMMEDIATE_ACTION_RESULT_TARGET_INDEX_SPEC,
        ));
    }
    specs.extend(
        super::migration_ledger::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        crate::proposal_store::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        crate::review_store::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        crate::review_store::asks::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        crate::subject_access_log::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        super::timer::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        super::timer_retention::INDEXES
            .iter()
            .copied()
            .map(InternalIndexSpec::from),
    );
    specs.extend(
        registry_platform_hooks::delivery_schema::index_specs(crate::hooks::DELIVERY_SCHEMA)
            .into_iter()
            .map(InternalIndexSpec::from),
    );
    if super::external_projection::enabled(registry) {
        specs.extend(
            super::external_projection::INDEX_SPECS
                .iter()
                .copied()
                .map(InternalIndexSpec::from),
        );
        specs.extend(
            super::external_refresh_queue::INDEX_SPECS
                .iter()
                .copied()
                .map(InternalIndexSpec::from),
        );
    }
    specs
}

/// Creates the `registry_internal.registry_prepared_indexes` ledger table,
/// revokes all privileges from `PUBLIC`, and grants read-only `SELECT` to
/// `runtime_role` so runtime catalog checks can recognize verified prepared indexes.
pub(crate) async fn install_prepared_indexes_table(
    migration: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    migration
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS registry_internal.registry_prepared_indexes (
                 index_name text PRIMARY KEY,
                 table_name text NOT NULL,
                 package_digest text NOT NULL,
                 statement_sha256 text NOT NULL,
                 definition text,
                 state text NOT NULL CHECK (state IN ('building', 'prepared')),
                 recorded_at timestamptz NOT NULL DEFAULT now()
             );
             REVOKE ALL ON TABLE registry_internal.registry_prepared_indexes FROM PUBLIC;",
        )
        .await?;
    let revoke = RuntimeRevoke::detect(migration, runtime_role).await?;
    migration
        .batch_execute(&format!(
            "{}\nGRANT SELECT ON TABLE {PREPARED_INDEXES_TABLE} TO {};",
            revoke.revoke_all_on(&format!("TABLE {PREPARED_INDEXES_TABLE}")),
            runtime_role.quoted(),
        ))
        .await?;
    Ok(())
}

/// Returns whether `registry_internal.registry_prepared_indexes` exists.
pub(crate) async fn prepared_indexes_table_exists(client: &impl GenericClient) -> Result<bool> {
    let exists: bool = client
        .query_one(
            "SELECT pg_catalog.to_regclass('registry_internal.registry_prepared_indexes') IS NOT NULL",
            &[],
        )
        .await?
        .get(0);
    Ok(exists)
}

/// Verifies every index in managed schemas is valid, ready, and live.
/// Refuses the first invalid index by qualified name.
pub(crate) async fn verify_managed_indexes_valid(client: &impl GenericClient) -> Result<()> {
    let row = client
        .query_opt(
            "SELECT n.nspname || '.' || i.relname
             FROM pg_catalog.pg_index x
             JOIN pg_catalog.pg_class t ON t.oid = x.indrelid
             JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
             WHERE n.nspname = ANY($1::text[])
               AND NOT (x.indisvalid AND x.indisready AND x.indislive)
             ORDER BY n.nspname, i.relname
             LIMIT 1",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    if let Some(row) = row {
        return Err(PostgresKernelError::IndexInvalid { index: row.get(0) });
    }
    Ok(())
}

/// Lists all invalid, unready, or non-live indexes in managed schemas.
pub(crate) async fn invalid_managed_indexes(client: &impl GenericClient) -> Result<Vec<String>> {
    let rows = client
        .query(
            "SELECT n.nspname || '.' || i.relname
             FROM pg_catalog.pg_index x
             JOIN pg_catalog.pg_class t ON t.oid = x.indrelid
             JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
             WHERE n.nspname = ANY($1::text[])
               AND NOT (x.indisvalid AND x.indisready AND x.indislive)
             ORDER BY n.nspname, i.relname",
            &[&MANAGED_SCHEMAS],
        )
        .await?;
    Ok(rows.into_iter().map(|row| row.get(0)).collect())
}

/// Reads all rows in `registry_internal.registry_prepared_indexes`, or an
/// empty map when the table does not exist yet (e.g., an older predecessor).
pub(crate) async fn read_prepared_index_rows(
    client: &impl GenericClient,
) -> Result<BTreeMap<String, PreparedIndexRow>> {
    if !prepared_indexes_table_exists(client).await? {
        return Ok(BTreeMap::new());
    }
    let rows = client
        .query(
            "SELECT index_name, table_name, package_digest, statement_sha256, definition, state
             FROM registry_internal.registry_prepared_indexes
             ORDER BY index_name",
            &[],
        )
        .await?;
    let mut map = BTreeMap::new();
    for row in rows {
        let entry = PreparedIndexRow {
            index_name: row.get(0),
            table_name: row.get(1),
            package_digest: row.get(2),
            statement_sha256: row.get(3),
            definition: row.get(4),
            state: row.get(5),
        };
        map.insert(entry.index_name.clone(), entry);
    }
    Ok(map)
}

/// Verifies every `prepared` row in `registry_internal.registry_prepared_indexes`
/// against the live catalog (`indisvalid AND indisready AND indislive` and exact
/// `pg_get_indexdef`). Returns the set of qualified index names accepted as
/// prepared additions while the old package remains active.
pub(crate) async fn verified_prepared_index_names(
    client: &impl GenericClient,
) -> Result<BTreeSet<String>> {
    let rows = read_prepared_index_rows(client).await?;
    if rows.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut accepted = BTreeSet::new();
    for (qualified, entry) in rows {
        if entry.state != "prepared" {
            continue;
        }
        let Some((schema, name)) = qualified.split_once('.') else {
            return Err(PostgresKernelError::PreparedIndexMismatch { index: qualified });
        };
        let live = query_index_state(client, schema, name).await?;
        let Some(live) = live else {
            continue;
        };
        if !(live.valid && live.ready && live.live) {
            return Err(PostgresKernelError::IndexInvalid { index: qualified });
        }
        if entry.definition.as_deref() != Some(live.definition.as_str()) {
            return Err(PostgresKernelError::PreparedIndexMismatch { index: qualified });
        }
        accepted.insert(qualified);
    }
    Ok(accepted)
}

struct LiveIndexState {
    valid: bool,
    ready: bool,
    live: bool,
    definition: String,
}

async fn query_index_state(
    client: &impl GenericClient,
    schema: &str,
    name: &str,
) -> Result<Option<LiveIndexState>> {
    let row = client
        .query_opt(
            "WITH deparse_context AS MATERIALIZED (
                 SELECT pg_catalog.set_config('search_path', 'pg_catalog', true)
             )
             SELECT x.indisvalid,
                    x.indisready,
                    x.indislive,
                    pg_catalog.pg_get_indexdef(i.oid, 0, false)
             FROM deparse_context
             CROSS JOIN pg_catalog.pg_index x
             JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid
             JOIN pg_catalog.pg_class t ON t.oid = x.indrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
             WHERE n.nspname = $1 AND i.relname = $2",
            &[&schema, &name],
        )
        .await?;
    Ok(row.map(|r| LiveIndexState {
        valid: r.get(0),
        ready: r.get(1),
        live: r.get(2),
        definition: r.get(3),
    }))
}

/// Convenience wrapper for const-declared static internal index slices.
pub(crate) async fn ensure_static_internal_indexes(
    client: &impl GenericClient,
    specs: &[StaticInternalIndexSpec],
) -> Result<()> {
    let owned: Vec<InternalIndexSpec> =
        specs.iter().copied().map(InternalIndexSpec::from).collect();
    ensure_internal_indexes(client, &owned).await
}

/// Ensures every internal index declared in `specs` exists, is valid, ready,
/// and live, and adopts (deleting its ledger row) any matching `prepared` entry.
/// Refuses invalid indexes with `IndexInvalid` and mismatched prepared entries
/// with `PreparedIndexMismatch`. Never uses `CREATE INDEX IF NOT EXISTS`.
pub(crate) async fn ensure_internal_indexes(
    client: &impl GenericClient,
    specs: &[InternalIndexSpec],
) -> Result<()> {
    let ledger_exists = prepared_indexes_table_exists(client).await?;
    for spec in specs {
        let qualified = spec.qualified_name();
        let expected_sha256 = spec.statement_sha256();
        let live = query_index_state(client, &spec.schema, &spec.name).await?;
        let prepared = if ledger_exists {
            client
                .query_opt(
                    "SELECT statement_sha256, definition, state
                     FROM registry_internal.registry_prepared_indexes
                     WHERE index_name = $1",
                    &[&qualified],
                )
                .await?
                .map(|r| {
                    (
                        r.get::<_, String>(0),
                        r.get::<_, Option<String>>(1),
                        r.get::<_, String>(2),
                    )
                })
        } else {
            None
        };
        if let Some((recorded_sha, recorded_def, state)) = prepared {
            if state != "prepared" {
                return Err(PostgresKernelError::IndexInvalid { index: qualified });
            }
            let Some(live) = live else {
                return Err(PostgresKernelError::PreparedIndexMismatch { index: qualified });
            };
            if !(live.valid && live.ready && live.live) {
                return Err(PostgresKernelError::IndexInvalid { index: qualified });
            }
            if recorded_sha != expected_sha256
                || recorded_def.as_deref() != Some(live.definition.as_str())
            {
                return Err(PostgresKernelError::PreparedIndexMismatch { index: qualified });
            }
            client
                .execute(
                    "DELETE FROM registry_internal.registry_prepared_indexes WHERE index_name = $1",
                    &[&qualified],
                )
                .await?;
            continue;
        }
        if let Some(live) = live {
            if !(live.valid && live.ready && live.live) {
                return Err(PostgresKernelError::IndexInvalid { index: qualified });
            }
            continue;
        }
        client.batch_execute(&spec.statement).await?;
    }
    Ok(())
}

/// Used during compiled DDL execution: if a `CREATE [UNIQUE] INDEX` statement
/// matches a verified `prepared` row in `registry_prepared_indexes`, verifies
/// checksum, validity, and definition, deletes the ledger row, and skips
/// re-executing the statement. Otherwise returns `Ok(false)` so the caller
/// runs the statement normally.
pub(crate) async fn try_adopt_prepared_index(
    client: &impl GenericClient,
    sql: &str,
    expected_sha256: &str,
) -> Result<bool> {
    let Some((schema, name, _table)) = parse_index_target(sql) else {
        return Ok(false);
    };
    let qualified = format!("{schema}.{name}");
    if !prepared_indexes_table_exists(client).await? {
        return Ok(false);
    }
    let Some(row) = client
        .query_opt(
            "SELECT statement_sha256, definition, state
             FROM registry_internal.registry_prepared_indexes
             WHERE index_name = $1",
            &[&qualified],
        )
        .await?
    else {
        return Ok(false);
    };
    let recorded_sha: String = row.get(0);
    let recorded_def: Option<String> = row.get(1);
    let state: String = row.get(2);
    if state != "prepared" {
        return Err(PostgresKernelError::IndexInvalid { index: qualified });
    }
    let Some(live) = query_index_state(client, &schema, &name).await? else {
        return Err(PostgresKernelError::PreparedIndexMismatch { index: qualified });
    };
    if !(live.valid && live.ready && live.live) {
        return Err(PostgresKernelError::IndexInvalid { index: qualified });
    }
    if recorded_sha != expected_sha256 || recorded_def.as_deref() != Some(live.definition.as_str())
    {
        return Err(PostgresKernelError::PreparedIndexMismatch { index: qualified });
    }
    client
        .execute(
            "DELETE FROM registry_internal.registry_prepared_indexes WHERE index_name = $1",
            &[&qualified],
        )
        .await?;
    Ok(true)
}

/// Parses `(schema, index_name, qualified_table)` from a
/// `CREATE [UNIQUE] INDEX <name> ON <schema>.<table> ...` statement.
pub(crate) fn parse_index_target(sql: &str) -> Option<(String, String, String)> {
    let trimmed = sql.trim_start();
    let rest = strip_ascii_prefix_ci(trimmed, "CREATE")?;
    let rest = rest.trim_start();
    let rest = if let Some(after_unique) = strip_ascii_prefix_ci(rest, "UNIQUE") {
        after_unique.trim_start()
    } else {
        rest
    };
    let rest = strip_ascii_prefix_ci(rest, "INDEX")?.trim_start();
    let (index_name, rest) = read_sql_ident(rest)?;
    let rest = strip_ascii_prefix_ci(rest.trim_start(), "ON")?.trim_start();
    let (schema, rest) = read_sql_ident(rest)?;
    let rest = rest.strip_prefix('.')?;
    let (table, _) = read_sql_ident(rest)?;
    Some((schema.clone(), index_name, format!("{schema}.{table}")))
}

/// Rewrites `CREATE [UNIQUE] INDEX <rest>` to
/// `CREATE [UNIQUE] INDEX CONCURRENTLY <rest>`.
/// Refuses statements that already contain `CONCURRENTLY` or `IF NOT EXISTS`.
pub(crate) fn rewrite_create_index_concurrently(sql: &str) -> Result<String> {
    let trimmed = sql.trim();
    let after_create = strip_ascii_prefix_ci(trimmed, "CREATE").ok_or(
        PostgresKernelError::Configuration("expected CREATE INDEX statement"),
    )?;
    let after_create_ws = after_create.trim_start();
    let (unique_prefix, after_unique) =
        if let Some(rest) = strip_ascii_prefix_ci(after_create_ws, "UNIQUE") {
            ("UNIQUE ", rest.trim_start())
        } else {
            ("", after_create_ws)
        };
    let after_index = strip_ascii_prefix_ci(after_unique, "INDEX").ok_or(
        PostgresKernelError::Configuration("expected CREATE INDEX statement"),
    )?;
    let body = after_index.trim_start();
    if strip_ascii_prefix_ci(body, "CONCURRENTLY").is_some()
        || strip_ascii_prefix_ci(body, "IF").is_some()
    {
        return Err(PostgresKernelError::Configuration(
            "index statement must not use CONCURRENTLY or IF NOT EXISTS",
        ));
    }
    let body = body.trim_end_matches(';').trim_end();
    Ok(format!("CREATE {unique_prefix}INDEX CONCURRENTLY {body}"))
}

fn strip_ascii_prefix_ci<'a>(input: &'a str, word: &str) -> Option<&'a str> {
    if input.len() < word.len() {
        return None;
    }
    let (head, tail) = input.split_at(word.len());
    if !head.eq_ignore_ascii_case(word) {
        return None;
    }
    if tail
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return None;
    }
    Some(tail)
}

fn read_sql_ident(input: &str) -> Option<(String, &str)> {
    if let Some(after_open) = input.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after_open.char_indices();
        while let Some((idx, ch)) = chars.next() {
            if ch == '"' {
                if let Some((_, '"')) = chars.clone().next() {
                    chars.next();
                    out.push('"');
                } else {
                    return (!out.is_empty()).then_some((out, &after_open[idx + 1..]));
                }
            } else {
                out.push(ch);
            }
        }
        None
    } else {
        let end = input
            .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'))
            .unwrap_or(input.len());
        if end == 0 {
            return None;
        }
        Some((input[..end].to_ascii_lowercase(), &input[end..]))
    }
}

/// Extracts column names referenced by a `CREATE [UNIQUE] INDEX` statement
/// (key columns, `INCLUDE` columns, expression columns, and `WHERE` predicates).
/// Returns `None` if the SQL cannot be parsed.
pub(crate) fn index_referenced_columns(sql: &str) -> Option<BTreeSet<String>> {
    use pg_query::protobuf::node::Node as PgNode;
    use pg_query::NodeRef;

    let parsed = pg_query::parse(sql, 0).ok()?;
    let mut columns = BTreeSet::new();
    for (node, _, _, _) in parsed.protobuf.nodes() {
        match node {
            NodeRef::IndexStmt(stmt) => {
                for param in stmt
                    .index_params
                    .iter()
                    .chain(stmt.index_including_params.iter())
                {
                    match param.node.as_ref() {
                        Some(PgNode::IndexElem(elem)) if !elem.name.is_empty() => {
                            columns.insert(elem.name.clone());
                        }
                        Some(PgNode::String(s)) if !s.sval.is_empty() => {
                            columns.insert(s.sval.clone());
                        }
                        _ => {}
                    }
                }
            }
            NodeRef::IndexElem(elem) if !elem.name.is_empty() => {
                columns.insert(elem.name.clone());
            }
            NodeRef::ColumnRef(column) => {
                if let Some(PgNode::String(last)) =
                    column.fields.last().and_then(|f| f.node.as_ref())
                {
                    if !last.sval.is_empty() {
                        columns.insert(last.sval.clone());
                    }
                }
            }
            _ => {}
        }
    }
    Some(columns)
}

async fn query_table_columns(
    client: &impl GenericClient,
    qualified_table: &str,
) -> Result<BTreeSet<String>> {
    let Some((schema, table)) = qualified_table.split_once('.') else {
        return Ok(BTreeSet::new());
    };
    let rows = client
        .query(
            "SELECT a.attname
             FROM pg_catalog.pg_attribute a
             JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = $1
               AND c.relname = $2
               AND a.attnum > 0
               AND NOT a.attisdropped",
            &[&schema, &table],
        )
        .await?;
    Ok(rows.into_iter().map(|r| r.get::<_, String>(0)).collect())
}

/// Classifies every index a successor adds (Record/compiler DDL and newly
/// added internal indexes) and identifies abandoned rows in
/// `registry_internal.registry_prepared_indexes`.
pub(crate) async fn classify_successor_indexes(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    statements: &[DdlStatement],
    rewritten_tables: &BTreeSet<String>,
) -> Result<IndexPreparationPlan> {
    let ledger_present = prepared_indexes_table_exists(client).await?;
    let recorded = read_prepared_index_rows(client).await?;

    let mut needed: Vec<(String, String, String, Option<String>, String, String)> = Vec::new();
    let mut needed_names: BTreeSet<String> = BTreeSet::new();

    for stmt in statements
        .iter()
        .filter(|s| s.kind == DdlStatementKind::Index)
    {
        let Some((schema, name, table)) = parse_index_target(&stmt.sql) else {
            continue;
        };
        let qualified = format!("{schema}.{name}");
        if needed_names.insert(qualified) {
            needed.push((
                schema,
                name,
                table,
                Some(stmt.id.clone()),
                stmt.sql.clone(),
                statement_checksum(&stmt.sql),
            ));
        }
    }

    for spec in expected_internal_indexes(registry) {
        let qualified = spec.qualified_name();
        if needed_names.contains(&qualified) {
            continue;
        }
        let live = query_index_state(client, &spec.schema, &spec.name).await?;
        let has_ledger_row = recorded.contains_key(&qualified);
        // Only include internal indexes that are missing, invalid, or tracked
        // in the prepared-index ledger.
        if live.is_none()
            || has_ledger_row
            || live
                .as_ref()
                .is_some_and(|s| !(s.valid && s.ready && s.live))
        {
            needed_names.insert(qualified);
            needed.push((
                spec.schema,
                spec.name,
                spec.table,
                None,
                spec.statement.clone(),
                statement_checksum(&spec.statement),
            ));
        }
    }

    let mut items = Vec::with_capacity(needed.len());
    let mut preparable_names = BTreeSet::new();
    for (schema, name, table_name, statement_id, statement_sql, statement_sha256) in needed {
        let qualified = format!("{schema}.{name}");
        let (table_exists, estimated_rows) = query_table_stats(client, &table_name).await?;
        let live = query_index_state(client, &schema, &name).await?;
        let ledger_row = recorded.get(&qualified);

        let (status, reason) = if !ledger_present {
            (
                IndexPreparationStatus::InActivation,
                Some("prepared index ledger is installed by this activation".to_owned()),
            )
        } else if !table_exists {
            (
                IndexPreparationStatus::InActivation,
                Some("table is created by this activation".to_owned()),
            )
        } else if rewritten_tables.contains(&table_name) {
            (
                IndexPreparationStatus::InActivation,
                Some("table is rewritten by this activation".to_owned()),
            )
        } else {
            let existing_columns = query_table_columns(client, &table_name).await?;
            let missing_column = index_referenced_columns(&statement_sql)
                .is_none_or(|cols| cols.iter().any(|c| !existing_columns.contains(c)));
            if missing_column {
                (
                    IndexPreparationStatus::InActivation,
                    Some("column is added by this activation".to_owned()),
                )
            } else if let Some(live_state) = &live {
                if !(live_state.valid && live_state.ready && live_state.live) {
                    preparable_names.insert(qualified.clone());
                    (IndexPreparationStatus::InvalidWillRebuild, None)
                } else if let Some(row) = ledger_row {
                    if row.state == "prepared"
                        && row.statement_sha256 == statement_sha256
                        && row.definition.as_deref() == Some(live_state.definition.as_str())
                    {
                        preparable_names.insert(qualified.clone());
                        (IndexPreparationStatus::Prepared, None)
                    } else {
                        return Err(PostgresKernelError::PreparedIndexMismatch {
                            index: qualified,
                        });
                    }
                } else {
                    (
                        IndexPreparationStatus::InActivation,
                        Some("redefines an existing index name".to_owned()),
                    )
                }
            } else {
                preparable_names.insert(qualified.clone());
                (IndexPreparationStatus::ToBuild, None)
            }
        };

        items.push(PreparableIndexItem {
            schema,
            name,
            table_name,
            statement_id,
            statement_sql,
            statement_sha256,
            estimated_rows,
            status,
            reason,
        });
    }

    let abandoned = recorded
        .into_values()
        .filter(|row| !preparable_names.contains(&row.index_name))
        .collect();

    Ok(IndexPreparationPlan {
        items,
        abandoned,
        ledger_present,
    })
}

async fn query_table_stats(
    client: &impl GenericClient,
    qualified_table: &str,
) -> Result<(bool, u64)> {
    let Some((schema, table)) = qualified_table.split_once('.') else {
        return Ok((false, 0));
    };
    let row = client
        .query_opt(
            "SELECT GREATEST(c.reltuples, 0)::bigint
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind = 'r'",
            &[&schema, &table],
        )
        .await?;
    Ok(match row {
        Some(r) => (true, u64::try_from(r.get::<_, i64>(0).max(0)).unwrap_or(0)),
        None => (false, 0),
    })
}

/// Session-level advisory lock connection for concurrent index preparation.
/// Runs strictly in autocommit mode, outside any transaction.
pub(crate) struct PreparationConnection {
    client: Client,
    connection_task: tokio::task::JoinHandle<()>,
    lock_key: RegistryLockKey,
    locked: bool,
}

impl PreparationConnection {
    pub(crate) async fn acquire(
        config: &ConnectionConfig,
        registry_id: &str,
        migration_role: &SqlIdentifier,
        lock_timeout: Duration,
    ) -> Result<Self> {
        let lock_key = RegistryLockKey::derive_index_preparation(registry_id)?;
        let (client, connection_task) = connect_autocommit(config).await?;
        if let Err(error) = verify_migration_role(&client, migration_role).await {
            connection_task.abort();
            return Err(error);
        }
        let ms = lock_timeout.as_millis().max(1);
        if let Err(error) = client
            .batch_execute(&format!("SET lock_timeout = '{ms}ms'"))
            .await
        {
            connection_task.abort();
            return Err(error.into());
        }
        let acquired: bool = match client
            .query_one(
                "SELECT pg_catalog.pg_try_advisory_lock($1)",
                &[&lock_key.get()],
            )
            .await
        {
            Ok(row) => row.get(0),
            Err(error) => {
                connection_task.abort();
                return Err(error.into());
            }
        };
        if !acquired {
            connection_task.abort();
            return Err(PostgresKernelError::PreparationInProgress);
        }
        Ok(Self {
            client,
            connection_task,
            lock_key,
            locked: true,
        })
    }

    pub(crate) fn client(&self) -> &Client {
        &self.client
    }

    pub(crate) async fn release(mut self) -> Result<()> {
        if self.locked {
            self.locked = false;
            let _ = self
                .client
                .query_one(
                    "SELECT pg_catalog.pg_advisory_unlock($1)",
                    &[&self.lock_key.get()],
                )
                .await;
        }
        self.connection_task.abort();
        Ok(())
    }
}

impl Drop for PreparationConnection {
    fn drop(&mut self) {
        self.connection_task.abort();
    }
}

async fn connect_autocommit(
    config: &ConnectionConfig,
) -> Result<(Client, tokio::task::JoinHandle<()>)> {
    let raw = config.postgres();
    match config.tls_connector() {
        ConnectionTls::Plaintext => {
            let (client, conn) = raw
                .connect(NoTls)
                .await
                .map_err(|_| PostgresKernelError::Connection)?;
            let task = tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok((client, task))
        }
        ConnectionTls::Rustls(tls) => {
            let (client, conn) = raw
                .connect(tls)
                .await
                .map_err(|_| PostgresKernelError::Connection)?;
            let task = tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok((client, task))
        }
    }
}

/// Drops abandoned prepared indexes, rebuilds invalid indexes, and builds each
/// needed index one at a time in autocommit with `statement_timeout = 0` and
/// progress polling every 10 seconds.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_successor_indexes(
    config: &ConnectionConfig,
    prep: &PreparationConnection,
    registry: &CompiledRegistry,
    package_digest: &str,
    statements: &[DdlStatement],
    rewritten_tables: &BTreeSet<String>,
    lock_timeout: Duration,
    on_event: Option<Arc<dyn Fn(IndexPreparationEvent) + Send + Sync>>,
) -> Result<()> {
    let plan =
        classify_successor_indexes(prep.client(), registry, statements, rewritten_tables).await?;
    if !plan.ledger_present {
        return Ok(());
    }
    let emit = |event: IndexPreparationEvent| {
        if let Some(callback) = &on_event {
            callback(event);
        }
    };
    let lock_ms = lock_timeout.as_millis().max(1);
    let client = prep.client();
    let backend_pid: i32 = client
        .query_one("SELECT pg_catalog.pg_backend_pid()", &[])
        .await?
        .get(0);

    // Drop abandoned prepared indexes before building new ones.
    for abandoned in &plan.abandoned {
        emit(IndexPreparationEvent::DroppingAbandoned {
            index_name: abandoned.index_name.clone(),
        });
        client
            .batch_execute(&format!(
                "SET lock_timeout = '{lock_ms}ms'; SET statement_timeout = 0;"
            ))
            .await?;
        if let Some((schema, name)) = abandoned.index_name.split_once('.') {
            let drop_sql = format!(
                "DROP INDEX CONCURRENTLY IF EXISTS {}.{}",
                quote_identifier(schema),
                quote_identifier(name)
            );
            client.batch_execute(&drop_sql).await.map_err(|error| {
                PostgresKernelError::IndexPreparationFailed {
                    index: abandoned.index_name.clone(),
                    failure: PostgresFailure::from_error(&error),
                }
            })?;
        }
        client
            .execute(
                "DELETE FROM registry_internal.registry_prepared_indexes WHERE index_name = $1",
                &[&abandoned.index_name],
            )
            .await?;
        emit(IndexPreparationEvent::DroppedAbandoned {
            index_name: abandoned.index_name.clone(),
        });
    }

    // Build one index at a time, autocommit, no build timeout.
    for item in &plan.items {
        let qualified = format!("{}.{}", item.schema, item.name);
        match item.status {
            IndexPreparationStatus::InActivation => continue,
            IndexPreparationStatus::Prepared => {
                emit(IndexPreparationEvent::ReusingPrepared {
                    index_name: qualified,
                });
                continue;
            }
            IndexPreparationStatus::InvalidWillRebuild => {
                emit(IndexPreparationEvent::DroppingInvalid {
                    index_name: qualified.clone(),
                });
                client
                    .batch_execute(&format!(
                        "SET lock_timeout = '{lock_ms}ms'; SET statement_timeout = 0;"
                    ))
                    .await?;
                let drop_sql = format!(
                    "DROP INDEX CONCURRENTLY IF EXISTS {}.{}",
                    quote_identifier(&item.schema),
                    quote_identifier(&item.name)
                );
                client.batch_execute(&drop_sql).await.map_err(|error| {
                    PostgresKernelError::IndexPreparationFailed {
                        index: qualified.clone(),
                        failure: PostgresFailure::from_error(&error),
                    }
                })?;
                client
                    .execute(
                        "DELETE FROM registry_internal.registry_prepared_indexes WHERE index_name = $1",
                        &[&qualified],
                    )
                    .await?;
            }
            IndexPreparationStatus::ToBuild => {}
        }

        let concurrent_sql = rewrite_create_index_concurrently(&item.statement_sql)?;
        client
            .execute(
                "INSERT INTO registry_internal.registry_prepared_indexes
                     (index_name, table_name, package_digest, statement_sha256, definition, state, recorded_at)
                 VALUES ($1, $2, $3, $4, NULL, 'building', now())
                 ON CONFLICT (index_name) DO UPDATE
                     SET table_name = EXCLUDED.table_name,
                         package_digest = EXCLUDED.package_digest,
                         statement_sha256 = EXCLUDED.statement_sha256,
                         definition = NULL,
                         state = 'building',
                         recorded_at = now()",
                &[
                    &qualified,
                    &item.table_name,
                    &package_digest,
                    &item.statement_sha256,
                ],
            )
            .await?;

        emit(IndexPreparationEvent::Building {
            index_name: qualified.clone(),
            table_name: item.table_name.clone(),
        });

        client
            .batch_execute(&format!(
                "SET lock_timeout = '{lock_ms}ms'; SET statement_timeout = 0;"
            ))
            .await?;

        let (stop_tx, stop_rx) = oneshot::channel();
        let poller = on_event.as_ref().map(|cb| {
            let poll_config = config.clone();
            let poll_index = qualified.clone();
            let poll_cb = Arc::clone(cb);
            tokio::spawn(poll_create_index_progress(
                poll_config,
                backend_pid,
                poll_index,
                poll_cb,
                stop_rx,
            ))
        });

        let build_result = client.batch_execute(&concurrent_sql).await;
        let _ = stop_tx.send(());
        if let Some(poller) = poller {
            let _ = poller.await;
        }

        if let Err(error) = build_result {
            if let Some(stmt_id) = item.statement_id.as_deref() {
                if let Some(mapped) = super::schema::map_membership_index_error(
                    &error,
                    super::schema::compiled_membership_source(registry, stmt_id),
                ) {
                    emit(IndexPreparationEvent::Failed {
                        index_name: qualified,
                    });
                    return Err(mapped);
                }
            }
            emit(IndexPreparationEvent::Failed {
                index_name: qualified.clone(),
            });
            return Err(PostgresKernelError::IndexPreparationFailed {
                index: qualified,
                failure: PostgresFailure::from_error(&error),
            });
        }

        let live = query_index_state(client, &item.schema, &item.name).await?;
        let Some(live) = live else {
            emit(IndexPreparationEvent::Failed {
                index_name: qualified.clone(),
            });
            return Err(PostgresKernelError::IndexInvalid { index: qualified });
        };
        if !(live.valid && live.ready && live.live) {
            emit(IndexPreparationEvent::Failed {
                index_name: qualified.clone(),
            });
            return Err(PostgresKernelError::IndexInvalid { index: qualified });
        }
        client
            .execute(
                "UPDATE registry_internal.registry_prepared_indexes
                 SET state = 'prepared', definition = $2, recorded_at = now()
                 WHERE index_name = $1",
                &[&qualified, &live.definition],
            )
            .await?;
        emit(IndexPreparationEvent::Built {
            index_name: qualified,
        });
    }

    Ok(())
}

async fn poll_create_index_progress(
    config: ConnectionConfig,
    build_pid: i32,
    index_name: String,
    on_event: Arc<dyn Fn(IndexPreparationEvent) + Send + Sync>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let Ok((poll_client, poll_task)) = connect_autocommit(&config).await else {
        return;
    };
    let mut ticker = tokio::time::interval(PROGRESS_POLL_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // First tick fires immediately; skip it so we report every 10s.
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            _ = ticker.tick() => {
                if let Ok(Some(row)) = poll_client
                    .query_opt(
                        "SELECT phase, blocks_done, blocks_total, tuples_done, tuples_total
                         FROM pg_catalog.pg_stat_progress_create_index
                         WHERE pid = $1",
                        &[&build_pid],
                    )
                    .await
                {
                    let phase: String = row.get(0);
                    let blocks_done: i64 = row.get(1);
                    let blocks_total: i64 = row.get(2);
                    let tuples_done: i64 = row.get(3);
                    let tuples_total: i64 = row.get(4);
                    let (waiting_sessions, oldest_transaction_seconds) = if phase.starts_with("waiting for") {
                        match poll_client
                            .query_one(
                                "SELECT count(*)::bigint,
                                        COALESCE(EXTRACT(EPOCH FROM (now() - min(xact_start)))::bigint, 0)
                                 FROM pg_catalog.pg_stat_activity
                                 WHERE pid <> $1
                                   AND pid <> pg_catalog.pg_backend_pid()
                                   AND (backend_xid IS NOT NULL OR backend_xmin IS NOT NULL)",
                                &[&build_pid],
                            )
                            .await
                        {
                            Ok(wait_row) => (Some(wait_row.get(0)), Some(wait_row.get(1))),
                            Err(_) => (None, None),
                        }
                    } else {
                        (None, None)
                    };
                    on_event(IndexPreparationEvent::Progress {
                        index_name: index_name.clone(),
                        phase,
                        blocks_done,
                        blocks_total,
                        tuples_done,
                        tuples_total,
                        waiting_sessions,
                        oldest_transaction_seconds,
                    });
                }
            }
        }
    }
    poll_task.abort();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_rewrites_create_index_statements() {
        let plain = r#"CREATE INDEX "breg_idx_code" ON registry_data."breg_e_item" ("code")"#;
        assert_eq!(
            parse_index_target(plain),
            Some((
                "registry_data".to_owned(),
                "breg_idx_code".to_owned(),
                "registry_data.breg_e_item".to_owned(),
            ))
        );
        assert_eq!(
            rewrite_create_index_concurrently(plain).unwrap(),
            r#"CREATE INDEX CONCURRENTLY "breg_idx_code" ON registry_data."breg_e_item" ("code")"#
        );

        let unique =
            "CREATE UNIQUE INDEX foo_idx ON registry_internal.foo (a, b) WHERE a IS NOT NULL;";
        assert_eq!(
            rewrite_create_index_concurrently(unique).unwrap(),
            "CREATE UNIQUE INDEX CONCURRENTLY foo_idx ON registry_internal.foo (a, b) WHERE a IS NOT NULL"
        );
        assert!(rewrite_create_index_concurrently(
            "CREATE INDEX IF NOT EXISTS foo_idx ON registry_internal.foo (a)"
        )
        .is_err());
        assert!(rewrite_create_index_concurrently(
            "CREATE INDEX CONCURRENTLY foo_idx ON registry_internal.foo (a)"
        )
        .is_err());
    }

    #[test]
    fn extracts_index_referenced_columns() {
        let simple = r#"CREATE INDEX "idx_a" ON registry_data."t" ("col_a")"#;
        assert_eq!(
            index_referenced_columns(simple),
            Some(BTreeSet::from(["col_a".to_owned()]))
        );

        let multi = r#"CREATE INDEX idx_m ON registry_data.t (a, b) INCLUDE (c)"#;
        assert_eq!(
            index_referenced_columns(multi),
            Some(BTreeSet::from([
                "a".to_owned(),
                "b".to_owned(),
                "c".to_owned(),
            ]))
        );

        let partial = r#"CREATE UNIQUE INDEX idx_p ON registry_data.t (code, principal) WHERE active IS TRUE AND record_lifecycle = 'active'"#;
        assert_eq!(
            index_referenced_columns(partial),
            Some(BTreeSet::from([
                "code".to_owned(),
                "principal".to_owned(),
                "active".to_owned(),
                "record_lifecycle".to_owned(),
            ]))
        );

        let expr = r#"CREATE INDEX idx_e ON registry_data.t (lower(name), (meta ->> 'k'))"#;
        assert_eq!(
            index_referenced_columns(expr),
            Some(BTreeSet::from(["name".to_owned(), "meta".to_owned()]))
        );

        assert_eq!(index_referenced_columns("NOT VALID SQL ((("), None);
    }
}
