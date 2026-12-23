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
pub struct InternalIndexSpec {
    pub schema: String,
    pub name: String,
    pub table: String,
    pub statement: String,
}

impl InternalIndexSpec {
    #[must_use]
    pub const fn static_ref(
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
pub struct StaticInternalIndexSpec {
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
    /// A unique index PostgreSQL enforces from its build onwards, so the
    /// active package refuses repeated values before the successor is active.
    pub refuses_duplicates_before_activation: bool,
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
        /// Whether PostgreSQL refuses repeated values from this build on.
        unique: bool,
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
    /// The index a failed unique build left was dropped.
    DroppedFailedUnique {
        index_name: String,
    },
    /// The index a failed unique build left could not be dropped, and
    /// PostgreSQL may still refuse repeated values for it.
    LeftFailedUnique {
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

impl PreparedIndexRow {
    /// A build or a drop of this index has started and its end is not
    /// recorded.
    fn unfinished(&self) -> bool {
        self.state != "prepared"
    }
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

impl PreparableIndexItem {
    /// Whether preparation leaves this index standing before activation.
    fn stands_before_activation(&self) -> bool {
        self.status != IndexPreparationStatus::InActivation
    }

    fn unique(&self) -> bool {
        creates_unique_index(&self.statement_sql)
    }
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
                refuses_duplicates_before_activation: item.stands_before_activation()
                    && item.unique(),
                reason: item.reason.clone(),
            })
            .collect()
    }

    /// Whether preparation builds or drops an index, rather than only
    /// reusing what stands.
    pub(crate) fn changes_indexes(&self) -> bool {
        self.ledger_present
            && (!self.abandoned.is_empty()
                || self.items.iter().any(|item| {
                    matches!(
                        item.status,
                        IndexPreparationStatus::ToBuild
                            | IndexPreparationStatus::InvalidWillRebuild
                    )
                }))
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
    specs.push(InternalIndexSpec::from(
        registry_platform_hooks::delivery_schema::queue_index_spec(crate::hooks::DELIVERY_SCHEMA),
    ));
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

/// Which indexes a catalog check accepts while they are not valid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UnfinishedIndexes {
    /// Accept an index whose ledger row says `building`. PostgreSQL shows an
    /// index as invalid until its concurrent build ends, and the active
    /// package does not depend on it, so the registry keeps serving.
    AcceptRecorded,
    /// Accept none. An activation never commits over an unfinished index.
    Refuse,
}

/// Every index a compiled registry declares, Record and internal, by
/// qualified name.
pub(crate) fn declared_index_names(registry: &CompiledRegistry) -> BTreeSet<String> {
    registry
        .ddl()
        .statements
        .iter()
        .filter(|statement| statement.kind == DdlStatementKind::Index)
        .filter_map(|statement| parse_index_target(&statement.sql))
        .map(|(schema, name, _)| format!("{schema}.{name}"))
        .chain(
            expected_internal_indexes(registry)
                .iter()
                .map(InternalIndexSpec::qualified_name),
        )
        .collect()
}

/// An index in a managed schema that is not valid, ready, and live.
struct InvalidIndex {
    schema: String,
    name: String,
    /// Backs a primary key or unique constraint, so only a rebuild repairs it.
    backs_constraint: bool,
}

impl InvalidIndex {
    fn qualified_name(&self) -> String {
        format!("{}.{}", self.schema, self.name)
    }

    /// The refusal for this index, with the one statement that repairs it. A
    /// declared index is rebuilt; an index no package declares, such as the
    /// `_ccnew` copy a failed `REINDEX CONCURRENTLY` leaves, is dropped.
    fn refusal(&self, declared: bool) -> PostgresKernelError {
        let verb = if declared || self.backs_constraint {
            "REINDEX INDEX CONCURRENTLY"
        } else {
            "DROP INDEX CONCURRENTLY"
        };
        PostgresKernelError::IndexInvalid {
            index: self.qualified_name(),
            repair: format!(
                "{verb} {}.{}",
                quote_identifier(&self.schema),
                quote_identifier(&self.name)
            ),
        }
    }
}

async fn invalid_managed_indexes(client: &impl GenericClient) -> Result<Vec<InvalidIndex>> {
    let rows = client
        .query(
            "SELECT n.nspname::text, i.relname::text,
                    EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
                             WHERE c.conindid = i.oid AND c.contype IN ('p', 'u', 'x'))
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
    Ok(rows
        .into_iter()
        .map(|row| InvalidIndex {
            schema: row.get(0),
            name: row.get(1),
            backs_constraint: row.get(2),
        })
        .collect())
}

/// Verifies every index in managed schemas is valid, ready, and live, and
/// refuses the first one that is not, naming its repair. `declared` is the
/// index inventory of the package the catalog belongs to.
pub(crate) async fn verify_managed_indexes_valid(
    client: &impl GenericClient,
    declared: &BTreeSet<String>,
    unfinished: UnfinishedIndexes,
) -> Result<()> {
    let invalid = invalid_managed_indexes(client).await?;
    // Read after the index state: a build records itself before it starts.
    let recorded = read_prepared_index_rows(client).await?;
    for index in invalid {
        let qualified = index.qualified_name();
        if unfinished == UnfinishedIndexes::AcceptRecorded
            && recorded
                .get(&qualified)
                .is_some_and(PreparedIndexRow::unfinished)
        {
            continue;
        }
        return Err(index.refusal(declared.contains(&qualified)));
    }
    if unfinished == UnfinishedIndexes::Refuse {
        // A build that finished after its client went away is valid, but no
        // package or ledger row vouches for its definition.
        for (qualified, _) in recorded.iter().filter(|(_, row)| row.unfinished()) {
            let Some((schema, name)) = qualified.split_once('.') else {
                continue;
            };
            if query_index_state(client, schema, name).await?.is_some() {
                return Err(recorded_index_invalid(schema, name));
            }
        }
    }
    Ok(())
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

/// Names of the recorded indexes the active package's catalog may hold beside
/// its own. A `prepared` row must match the live catalog (`indisvalid AND
/// indisready AND indislive` and exact `pg_get_indexdef`). An unfinished row
/// names an index a preparation is building or dropping, whose state changes
/// under the reader, so it is accepted only with
/// [`UnfinishedIndexes::AcceptRecorded`].
pub(crate) async fn verified_prepared_index_names(
    client: &impl GenericClient,
    unfinished: UnfinishedIndexes,
) -> Result<BTreeSet<String>> {
    let rows = read_prepared_index_rows(client).await?;
    if rows.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut accepted = BTreeSet::new();
    for (qualified, entry) in rows {
        if entry.unfinished() {
            if unfinished == UnfinishedIndexes::AcceptRecorded {
                accepted.insert(qualified);
            }
            continue;
        }
        let Some((schema, name)) = qualified.split_once('.') else {
            return Err(PostgresKernelError::PreparedIndexMismatch { index: qualified });
        };
        let live = query_index_state(client, schema, name).await?;
        let Some(live) = live else {
            continue;
        };
        if !live.usable() {
            // The next preparation rebuilds or drops a recorded index, and
            // dropping it by hand is always safe: no active package needs it.
            return Err(recorded_index_invalid(schema, name));
        }
        if entry.definition.as_deref() != Some(live.definition.as_str()) {
            return Err(PostgresKernelError::PreparedIndexMismatch { index: qualified });
        }
        accepted.insert(qualified);
    }
    Ok(accepted)
}

/// The recorded unique indexes that stand while the active package does not
/// declare them, by qualified name. PostgreSQL refuses repeated values for
/// each, or may still do so when its build did not finish.
pub(crate) async fn unactivated_unique_indexes(
    client: &impl GenericClient,
    active_package_digest: &str,
) -> Result<Vec<String>> {
    if !prepared_indexes_table_exists(client).await? {
        return Ok(Vec::new());
    }
    let rows = client
        .query(
            "SELECT p.index_name
             FROM registry_internal.registry_prepared_indexes p
             JOIN pg_catalog.pg_namespace n
               ON n.nspname = pg_catalog.split_part(p.index_name, '.', 1)
             JOIN pg_catalog.pg_class i
               ON i.relnamespace = n.oid
              AND i.relname = pg_catalog.split_part(p.index_name, '.', 2)
             JOIN pg_catalog.pg_index x ON x.indexrelid = i.oid
             WHERE x.indisunique AND p.package_digest <> $1
             ORDER BY p.index_name",
            &[&active_package_digest],
        )
        .await?;
    Ok(rows.into_iter().map(|row| row.get(0)).collect())
}

/// The statement that removes an index by the qualified name a refusal
/// carries.
#[must_use]
pub fn drop_index_statement(qualified: &str) -> String {
    let quoted: Vec<String> = qualified.splitn(2, '.').map(quote_identifier).collect();
    format!("DROP INDEX CONCURRENTLY {}", quoted.join("."))
}

fn recorded_index_invalid(schema: &str, name: &str) -> PostgresKernelError {
    InvalidIndex {
        schema: schema.to_owned(),
        name: name.to_owned(),
        backs_constraint: false,
    }
    .refusal(false)
}

struct LiveIndexState {
    valid: bool,
    ready: bool,
    live: bool,
    definition: String,
}

impl LiveIndexState {
    fn usable(&self) -> bool {
        self.valid && self.ready && self.live
    }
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
pub async fn ensure_static_internal_indexes(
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
                return Err(recorded_index_invalid(&spec.schema, &spec.name));
            }
            let Some(live) = live else {
                return Err(PostgresKernelError::PreparedIndexMismatch { index: qualified });
            };
            if !live.usable() {
                return Err(recorded_index_invalid(&spec.schema, &spec.name));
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
            if !live.usable() {
                return Err(InvalidIndex {
                    schema: spec.schema.clone(),
                    name: spec.name.clone(),
                    backs_constraint: false,
                }
                .refusal(true));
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
        return Err(recorded_index_invalid(&schema, &name));
    }
    let Some(live) = query_index_state(client, &schema, &name).await? else {
        return Err(PostgresKernelError::PreparedIndexMismatch { index: qualified });
    };
    if !live.usable() {
        return Err(recorded_index_invalid(&schema, &name));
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

fn creates_unique_index(sql: &str) -> bool {
    strip_ascii_prefix_ci(sql.trim_start(), "CREATE")
        .and_then(|rest| strip_ascii_prefix_ci(rest.trim_start(), "UNIQUE"))
        .is_some()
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
        if live.is_none() || has_ledger_row || live.as_ref().is_some_and(|state| !state.usable()) {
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
        } else if drops_index(statements, &schema, &name) {
            // The activation's drop would take the prepared index with it.
            (
                IndexPreparationStatus::InActivation,
                Some("this activation drops the index of that name first".to_owned()),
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
                if !live_state.usable() {
                    preparable_names.insert(qualified.clone());
                    (IndexPreparationStatus::InvalidWillRebuild, None)
                } else if let Some(row) = ledger_row {
                    let same_statement = row.statement_sha256 == statement_sha256;
                    // A build whose client went away finishes in PostgreSQL
                    // without anyone recording its definition. The row was
                    // written for this statement before the name existed, so
                    // the finished index is that build's. An unfinished row
                    // for another statement is an earlier package's build.
                    let status = match (row.unfinished(), same_statement) {
                        (true, true) => IndexPreparationStatus::Prepared,
                        (true, false) => IndexPreparationStatus::InvalidWillRebuild,
                        (false, true)
                            if row.definition.as_deref()
                                == Some(live_state.definition.as_str()) =>
                        {
                            IndexPreparationStatus::Prepared
                        }
                        (false, _) => {
                            return Err(PostgresKernelError::PreparedIndexMismatch {
                                index: qualified,
                            });
                        }
                    };
                    preparable_names.insert(qualified.clone());
                    (status, None)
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

    // Any other invalid index would be found only after maintenance began, so
    // it is refused here, for `plan` and `apply` alike.
    let rebuilt: BTreeSet<String> = items
        .iter()
        .filter(|item| item.status == IndexPreparationStatus::InvalidWillRebuild)
        .map(|item| format!("{}.{}", item.schema, item.name))
        .collect();
    for index in invalid_managed_indexes(client).await? {
        let qualified = index.qualified_name();
        if rebuilt.contains(&qualified) || recorded.contains_key(&qualified) {
            continue;
        }
        let declared = declared_index_names(registry).contains(&qualified)
            || drops_index(statements, &index.schema, &index.name);
        return Err(index.refusal(declared));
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

/// Whether the activation itself drops this index, so the active package
/// declares it and the drop still has to find it.
fn drops_index(statements: &[DdlStatement], schema: &str, name: &str) -> bool {
    let target = format!("{schema}.{}", quote_identifier(name));
    let plain = format!("{schema}.{name}");
    statements.iter().any(|statement| {
        statement
            .sql
            .strip_prefix("DROP INDEX IF EXISTS ")
            .is_some_and(|dropped| {
                let dropped = dropped.trim_end_matches(';').trim();
                dropped == target || dropped == plain
            })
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
/// needed index one at a time in autocommit with no timeout and progress
/// polling every 10 seconds. An index is recorded as unfinished before its
/// build or drop starts, so the active package's catalog check accepts it
/// whenever this session or its client ends. The index a failed unique build
/// leaves is dropped at once, because PostgreSQL may enforce it although it is
/// invalid.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_successor_indexes(
    config: &ConnectionConfig,
    prep: &PreparationConnection,
    registry: &CompiledRegistry,
    package_digest: &str,
    plan: &IndexPreparationPlan,
    lock_timeout: Duration,
    on_event: Option<Arc<dyn Fn(IndexPreparationEvent) + Send + Sync>>,
) -> Result<()> {
    if !plan.ledger_present {
        return Ok(());
    }
    let emit = |event: IndexPreparationEvent| {
        if let Some(callback) = &on_event {
            callback(event);
        }
    };
    let client = prep.client();
    let backend_pid: i32 = client
        .query_one("SELECT pg_catalog.pg_backend_pid()", &[])
        .await?
        .get(0);

    let active_package_digest: String = client
        .query_one(
            "SELECT active_package_digest FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await?
        .get(0);

    // Drop abandoned prepared indexes before building new ones.
    for abandoned in &plan.abandoned {
        emit(IndexPreparationEvent::DroppingAbandoned {
            index_name: abandoned.index_name.clone(),
        });
        client
            .execute(
                "UPDATE registry_internal.registry_prepared_indexes
                 SET state = 'building', definition = NULL, recorded_at = now()
                 WHERE index_name = $1",
                &[&abandoned.index_name],
            )
            .await?;
        if let Some((schema, name)) = abandoned.index_name.split_once('.') {
            drop_index_concurrently(client, &abandoned.table_name, schema, name, lock_timeout)
                .await?;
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

    for item in &plan.items {
        let qualified = format!("{}.{}", item.schema, item.name);
        match item.status {
            IndexPreparationStatus::InActivation => continue,
            IndexPreparationStatus::Prepared => {
                // Also records the definition of a build that finished after
                // its client went away.
                record_prepared(client, item, &qualified, package_digest).await?;
                emit(IndexPreparationEvent::ReusingPrepared {
                    index_name: qualified,
                });
                continue;
            }
            IndexPreparationStatus::InvalidWillRebuild | IndexPreparationStatus::ToBuild => {}
        }

        let concurrent_sql = rewrite_create_index_concurrently(&item.statement_sql)?;
        // Preparation records an index before it stands, so an unrecorded one
        // is the active package's own. Its row carries that package and its
        // definition until the rebuild restores it.
        let active_definition = if item.status == IndexPreparationStatus::InvalidWillRebuild {
            let live = query_index_state(client, &item.schema, &item.name).await?;
            let recorded = client
                .query_opt(
                    "SELECT package_digest, definition
                     FROM registry_internal.registry_prepared_indexes
                     WHERE index_name = $1",
                    &[&qualified],
                )
                .await?;
            match recorded {
                None => live.map(|live| live.definition),
                Some(row) if row.get::<_, String>(0) == active_package_digest => row.get(1),
                Some(_) => None,
            }
        } else {
            None
        };
        let recorded_package = if active_definition.is_some() {
            active_package_digest.as_str()
        } else {
            package_digest
        };
        client
            .execute(
                "INSERT INTO registry_internal.registry_prepared_indexes
                     (index_name, table_name, package_digest, statement_sha256, definition, state, recorded_at)
                 VALUES ($1, $2, $3, $4, $5, 'building', now())
                 ON CONFLICT (index_name) DO UPDATE
                     SET table_name = EXCLUDED.table_name,
                         package_digest = EXCLUDED.package_digest,
                         statement_sha256 = EXCLUDED.statement_sha256,
                         definition = EXCLUDED.definition,
                         state = 'building',
                         recorded_at = now()",
                &[
                    &qualified,
                    &item.table_name,
                    &recorded_package,
                    // Until the name is free, the row must not claim that
                    // the index standing under it is this statement's.
                    if item.status == IndexPreparationStatus::InvalidWillRebuild {
                        &UNBUILT_STATEMENT
                    } else {
                        &item.statement_sha256
                    },
                    &active_definition,
                ],
            )
            .await?;
        if item.status == IndexPreparationStatus::InvalidWillRebuild {
            emit(IndexPreparationEvent::DroppingInvalid {
                index_name: qualified.clone(),
            });
            drop_index_concurrently(
                client,
                &item.table_name,
                &item.schema,
                &item.name,
                lock_timeout,
            )
            .await?;
            client
                .execute(
                    "UPDATE registry_internal.registry_prepared_indexes
                     SET statement_sha256 = $2 WHERE index_name = $1",
                    &[&qualified, &item.statement_sha256],
                )
                .await?;
        }

        emit(IndexPreparationEvent::Building {
            index_name: qualified.clone(),
            table_name: item.table_name.clone(),
            unique: item.unique(),
        });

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

        let build_result =
            execute_concurrently(client, &item.table_name, &concurrent_sql, lock_timeout).await;
        let _ = stop_tx.send(());
        if let Some(poller) = poller {
            let _ = poller.await;
        }

        if let Err(error) = build_result {
            emit(IndexPreparationEvent::Failed {
                index_name: qualified.clone(),
            });
            let refuses_duplicates = item.unique()
                && active_definition.is_none()
                && !drop_failed_unique_index(client, item, &qualified, lock_timeout).await;
            if item.unique() && active_definition.is_none() {
                emit(if refuses_duplicates {
                    IndexPreparationEvent::LeftFailedUnique {
                        index_name: qualified.clone(),
                    }
                } else {
                    IndexPreparationEvent::DroppedFailedUnique {
                        index_name: qualified.clone(),
                    }
                });
            }
            if let Some(stmt_id) = item.statement_id.as_deref() {
                if let Some(mapped) = super::schema::map_membership_index_error(
                    &error,
                    super::schema::compiled_membership_source(registry, stmt_id),
                ) {
                    return Err(mapped);
                }
            }
            return Err(PostgresKernelError::IndexPreparationFailed {
                index: qualified,
                failure: Box::new(PostgresFailure::from_error(&error)),
                refuses_duplicates,
            });
        }

        if let Err(error) = record_prepared(client, item, &qualified, package_digest).await {
            emit(IndexPreparationEvent::Failed {
                index_name: qualified,
            });
            return Err(error);
        }
        emit(IndexPreparationEvent::Built {
            index_name: qualified,
        });
    }

    Ok(())
}

/// The statement checksum of a ledger row whose name still holds an index
/// left to drop. It is no statement's checksum.
const UNBUILT_STATEMENT: &str = "none";

/// Drops the index a failed unique build left and forgets its row, and
/// returns whether nothing of it is left. The drop is bounded by
/// `lock_timeout` in every wait, so a transaction that outlasts it delays the
/// refusal by no more than that.
async fn drop_failed_unique_index(
    client: &Client,
    item: &PreparableIndexItem,
    qualified: &str,
    lock_timeout: Duration,
) -> bool {
    let ms = lock_timeout.as_millis().max(1);
    if client
        .batch_execute(&format!("SET lock_timeout = '{ms}ms'"))
        .await
        .is_err()
    {
        return false;
    }
    let dropped = client
        .batch_execute(&format!(
            "DROP INDEX CONCURRENTLY IF EXISTS {}.{}",
            quote_identifier(&item.schema),
            quote_identifier(&item.name)
        ))
        .await;
    if dropped.is_err()
        && !matches!(
            query_index_state(client, &item.schema, &item.name).await,
            Ok(None)
        )
    {
        return false;
    }
    // A row that outlives its index claims nothing: the next preparation
    // builds the index again or forgets the row.
    let _ = client
        .execute(
            "DELETE FROM registry_internal.registry_prepared_indexes WHERE index_name = $1",
            &[&qualified],
        )
        .await;
    true
}

/// Records the finished index with the definition PostgreSQL reports. An index
/// rebuilt for the active package, with the definition that package gave it,
/// needs no row: the active catalog holds it again.
async fn record_prepared(
    client: &Client,
    item: &PreparableIndexItem,
    qualified: &str,
    package_digest: &str,
) -> Result<()> {
    let live = query_index_state(client, &item.schema, &item.name)
        .await?
        .filter(LiveIndexState::usable)
        .ok_or_else(|| recorded_index_invalid(&item.schema, &item.name))?;
    let restored = client
        .execute(
            "DELETE FROM registry_internal.registry_prepared_indexes
             WHERE index_name = $1 AND state = 'building' AND definition = $2
               AND package_digest = (SELECT active_package_digest
                                     FROM registry_internal.registry_state WHERE singleton)",
            &[&qualified, &live.definition],
        )
        .await?;
    if restored == 0 {
        client
            .execute(
                "UPDATE registry_internal.registry_prepared_indexes
                 SET state = 'prepared', definition = $2, package_digest = $3, recorded_at = now()
                 WHERE index_name = $1",
                &[&qualified, &live.definition, &package_digest],
            )
            .await?;
    }
    Ok(())
}

async fn drop_index_concurrently(
    client: &Client,
    table: &str,
    schema: &str,
    name: &str,
    lock_timeout: Duration,
) -> Result<()> {
    let sql = format!(
        "DROP INDEX CONCURRENTLY IF EXISTS {}.{}",
        quote_identifier(schema),
        quote_identifier(name)
    );
    let Err(error) = execute_concurrently(client, table, &sql, lock_timeout).await else {
        return Ok(());
    };
    let refuses_duplicates = client
        .query_opt(
            "SELECT 1
             FROM pg_catalog.pg_index x
             JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = i.relnamespace
             WHERE n.nspname = $1 AND i.relname = $2 AND x.indisunique",
            &[&schema, &name],
        )
        .await
        .is_ok_and(|row| row.is_some());
    Err(PostgresKernelError::IndexPreparationFailed {
        index: format!("{schema}.{name}"),
        failure: Box::new(PostgresFailure::from_error(&error)),
        refuses_duplicates,
    })
}

/// Runs one concurrent index statement on `table`.
///
/// PostgreSQL applies `lock_timeout` to every wait of a concurrent index
/// statement, including the waits for transactions that hold older
/// snapshots, which come after the table has been read. A build must outlast
/// those, so it runs without the timeout. The lock on the table itself is
/// taken first, in its own transaction and under the timeout, so a build does
/// not queue behind a schema change.
async fn execute_concurrently(
    client: &Client,
    table: &str,
    statement: &str,
    lock_timeout: Duration,
) -> std::result::Result<(), tokio_postgres::Error> {
    let lock_ms = lock_timeout.as_millis().max(1);
    let (schema, name) = table.split_once('.').unwrap_or(("registry_data", table));
    let probe = client
        .batch_execute(&format!(
            "SET statement_timeout = 0; SET lock_timeout = 0;
             BEGIN;
             SET LOCAL lock_timeout = '{lock_ms}ms';
             LOCK TABLE {}.{} IN SHARE UPDATE EXCLUSIVE MODE;
             COMMIT;",
            quote_identifier(schema),
            quote_identifier(name),
        ))
        .await;
    if let Err(error) = probe {
        client.batch_execute("ROLLBACK").await?;
        return Err(error);
    }
    client.batch_execute(statement).await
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
