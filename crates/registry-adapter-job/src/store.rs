// SPDX-License-Identifier: Apache-2.0

//! The item table and the job state row: the PostgreSQL store of
//! the governed-ingestion job host. One row per item carries identity
//! and progress and no payload; one row per job carries the opaque
//! source position, the lease, and the schedule counters. Every write is
//! stamped from the runtime clock or the database clock, never a
//! default, and every failure names its cause without repeating a
//! connection string or a value.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::time::{Duration, SystemTime};

use deadpool_postgres::{
    GenericClient, Manager, ManagerConfig, Object, Pool, RecyclingMethod, Runtime,
};
use registry_platform_config::SecretResolver;
use serde_json::Value;
use tokio_postgres::tls::{MakeTlsConnect, TlsConnect};
use tokio_postgres::Error as PgError;
use tokio_postgres::Socket;

/// Every schema version, in the order it is applied. Each later
/// migration takes the next number.
pub(crate) const MIGRATIONS: [(i64, &str); 6] = [
    (100, include_str!("store/migrations/0100_job_items.sql")),
    (101, include_str!("store/migrations/0101_rescan_active.sql")),
    (102, include_str!("store/migrations/0102_held_items.sql")),
    (
        103,
        include_str!("store/migrations/0103_coordinator_delivery_identity.sql"),
    ),
    (
        104,
        include_str!("store/migrations/0104_revision_possibly_admitted.sql"),
    ),
    (
        105,
        include_str!("store/migrations/0105_last_pass_posture.sql"),
    ),
];

/// The newest schema version this release applies.
pub const SUPPORTED_SCHEMA_VERSION: i64 = MIGRATIONS[MIGRATIONS.len() - 1].0;

/// Shared advisory-lock key for schema migration. Its ASCII bytes spell
/// "ajobstat", distinct from every other migration lock in the product.
pub(crate) const MIGRATION_LOCK_KEY: i64 = 0x616a_6f62_7374_6174;

const REQUIRED_TABLE_GRANTS: &str = "
    WITH required(name, privileges) AS (VALUES
        ('adapter_job_schema_migrations', ARRAY['SELECT']),
        ('adapter_job_items', ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('adapter_job_state', ARRAY['SELECT', 'INSERT', 'UPDATE'])
    )";

/// Why a store write, read, or migration failed. Neither the pool nor
/// the driver repeats the connection string in its message, so naming
/// the cause costs no credential; no message repeats an item value.
#[derive(Debug)]
pub enum StoreError {
    /// The database holds a job schema newer than this release applies.
    SchemaNewer {
        /// The newest version the database applied.
        found: i64,
        /// The newest version this release supports.
        supported: i64,
    },
    /// The database holds no job schema, or one older than this release
    /// applies; only a migrating command brings it current.
    SchemaBehind {
        /// The newest version the database applied, when it applied any.
        found: Option<i64>,
        /// The newest version this release supports.
        supported: i64,
    },
    /// The newest migration is present, but earlier required entries are missing.
    SchemaIncomplete,
    /// The migration lock was not held when it was released.
    MigrationLock,
    /// A pass holds the job's lease, so an operator write that would
    /// move its traversal refuses until the pass ends or its lease
    /// expires.
    LeaseHeld,
    /// The pass's lease was no longer held when a write reached the
    /// store: another pass owns the job, and this pass's writes stop.
    LeaseLost,
    /// A legacy pending row predates persisted receiver identity, so the
    /// process cannot prove that retrying it reaches the same authority.
    ReceiverIdentityUnknown,
    /// A pending retry selected a different public receiver identity than
    /// the one frozen before its earlier delivery attempt.
    ReceiverIdentityChanged,
    /// A legacy pending row predates the persisted canonical body digest.
    CanonicalBodyIdentityUnknown,
    /// A pending retry produced canonical envelope bytes other than those
    /// frozen before its earlier delivery attempt.
    CanonicalBodyIdentityChanged,
    /// A pending delivery attempt reached the durable positive bigint bound.
    DeliveryAttemptExhausted,
    /// A file/SFTP item identity changed, or legacy state already contains
    /// traversal/item progress that cannot be attributed to the current read semantics.
    ItemIdentityMigrationRequired,
    /// The position to save is longer, serialized compactly, than the
    /// engine's `next` cursor bound.
    PositionBound {
        /// The compact serialized length of the position.
        bytes: usize,
        /// The engine's bound.
        maximum: usize,
    },
    /// A recorded pass has a posture outside the supported set.
    InvalidRecordedPosture,
    /// The recorded pass used a different deployment posture.
    PostureMismatch {
        /// The posture recorded by the last pass.
        recorded: registry_platform_config::Posture,
    },
    /// The split-role database layout or privileges need operator correction.
    SplitRole(&'static str),
    /// A pool or connection could not be built or reached.
    Pool(String),
    /// The driver's own account of what went wrong.
    Query(PgError),
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::SchemaNewer { found, supported } => write!(
                formatter,
                "the adapter job database holds schema version {found}, newer than the version {supported} this release applies; this release cannot serve it"
            ),
            StoreError::SchemaBehind {
                found: None,
                supported,
            } => write!(
                formatter,
                "the adapter job database holds no job schema; this release applies version {supported}"
            ),
            StoreError::SchemaBehind {
                found: Some(found),
                supported,
            } => write!(
                formatter,
                "the adapter job database holds schema version {found}, behind the version {supported} this release applies"
            ),
            StoreError::SchemaIncomplete => write!(
                formatter,
                "the adapter job database is missing required migration entries"
            ),
            StoreError::LeaseHeld => write!(
                formatter,
                "a pass holds the job's lease; retry after it ends or its lease expires"
            ),
            StoreError::MigrationLock => write!(
                formatter,
                "the adapter job migration lock was not held when it was released"
            ),
            StoreError::LeaseLost => write!(
                formatter,
                "the pass lease was no longer held; another pass owns the job"
            ),
            StoreError::ReceiverIdentityUnknown => write!(
                formatter,
                "the pending delivery predates stored receiver identity; retry requires explicit recovery"
            ),
            StoreError::ReceiverIdentityChanged => write!(
                formatter,
                "the selected receiver identity changed while a delivery remains pending"
            ),
            StoreError::CanonicalBodyIdentityUnknown => write!(
                formatter,
                "the pending delivery predates its stored canonical body identity; retry requires explicit recovery"
            ),
            StoreError::CanonicalBodyIdentityChanged => write!(
                formatter,
                "the canonical event body changed while a delivery remains pending"
            ),
            StoreError::DeliveryAttemptExhausted => write!(
                formatter,
                "the pending delivery attempt reached the supported bigint bound"
            ),
            StoreError::ItemIdentityMigrationRequired => write!(
                formatter,
                "the file or SFTP item identity changed or predates its durable binding; an explicit migration is required"
            ),
            StoreError::PositionBound { bytes, maximum } => write!(
                formatter,
                "the position to save is {bytes} bytes serialized, over the {maximum}-byte cursor bound"
            ),
            StoreError::InvalidRecordedPosture => write!(
                formatter,
                "the job store has an invalid recorded posture"
            ),
            StoreError::PostureMismatch { recorded } => write!(
                formatter,
                "{POSTURE_MISMATCH}: the job store records {}. {POSTURE_RECOVERY}",
                recorded.as_str()
            ),
            StoreError::SplitRole(reason) => write!(formatter, "store: {reason}"),
            StoreError::Pool(reason) => write!(
                formatter,
                "the adapter job database pool failed: {reason}"
            ),
            StoreError::Query(error) => {
                write!(formatter, "the adapter job store query failed: {error}")
            }
        }
    }
}

impl StoreError {
    /// A closed, value-free token naming what refused: the store condition,
    /// or for a refused query the PostgreSQL SQLSTATE (`sqlstate-42501`), so
    /// an operator can tell a missing grant from a dropped connection without
    /// the driver's prose.
    #[must_use]
    pub fn cause(&self) -> String {
        let token = match self {
            StoreError::SchemaNewer { .. } => "schema-newer",
            StoreError::SchemaBehind { .. } => "schema-behind",
            StoreError::SchemaIncomplete => "schema-incomplete",
            StoreError::MigrationLock => "migration-lock",
            StoreError::LeaseHeld => "lease-held",
            StoreError::LeaseLost => "lease-lost",
            StoreError::ReceiverIdentityUnknown => "receiver-identity-unknown",
            StoreError::ReceiverIdentityChanged => "receiver-identity-changed",
            StoreError::CanonicalBodyIdentityUnknown => "body-identity-unknown",
            StoreError::CanonicalBodyIdentityChanged => "body-identity-changed",
            StoreError::DeliveryAttemptExhausted => "delivery-attempt-exhausted",
            StoreError::ItemIdentityMigrationRequired => "item-identity-migration-required",
            StoreError::PositionBound { .. } => "position-bound",
            StoreError::InvalidRecordedPosture => "invalid-recorded-posture",
            StoreError::PostureMismatch { .. } => "posture-mismatch",
            StoreError::SplitRole(_) => "split-role",
            StoreError::Pool(_) => "pool",
            StoreError::Query(error) => return query_cause(error),
        };
        token.to_owned()
    }
}

/// The closed cause token of a driver error: its SQLSTATE when the server
/// answered, `connection-closed` when the connection dropped, `query`
/// otherwise.
#[must_use]
pub fn query_cause(error: &PgError) -> String {
    if let Some(code) = error.code() {
        format!("sqlstate-{}", code.code())
    } else if error.is_closed() {
        "connection-closed".to_owned()
    } else {
        "query".to_owned()
    }
}

/// The closed cause token of a pool checkout failure.
#[must_use]
pub fn pool_cause(error: &deadpool_postgres::PoolError) -> String {
    match error {
        deadpool_postgres::PoolError::Backend(error) => query_cause(error),
        deadpool_postgres::PoolError::Timeout(_) => "pool-timeout".to_owned(),
        _ => "pool".to_owned(),
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StoreError::SchemaNewer { .. }
            | StoreError::SchemaBehind { .. }
            | StoreError::SchemaIncomplete
            | StoreError::MigrationLock
            | StoreError::LeaseHeld
            | StoreError::LeaseLost
            | StoreError::ReceiverIdentityUnknown
            | StoreError::ReceiverIdentityChanged
            | StoreError::CanonicalBodyIdentityUnknown
            | StoreError::CanonicalBodyIdentityChanged
            | StoreError::DeliveryAttemptExhausted
            | StoreError::ItemIdentityMigrationRequired
            | StoreError::PositionBound { .. }
            | StoreError::InvalidRecordedPosture
            | StoreError::PostureMismatch { .. }
            | StoreError::SplitRole(_)
            | StoreError::Pool(_) => None,
            StoreError::Query(error) => Some(error),
        }
    }
}

impl From<PgError> for StoreError {
    fn from(error: PgError) -> Self {
        StoreError::Query(error)
    }
}

/// Apply every pending job-store migration in one transaction under the
/// shared transaction-scoped advisory lock, refusing a database this release
/// cannot serve. Running it again, or twice at once, applies nothing twice,
/// and PostgreSQL releases the lock automatically on commit, rollback, or
/// connection drop so a pooled runtime connection can never return to its
/// pool still holding the migration lock. The migration table is this crate's
/// own, so the job host's schema versions move beside, never against, the
/// facade journal's.
///
/// # Errors
///
/// A newer schema or a failed migration refuses and rolls back the
/// transaction without leaking the advisory lock.
pub async fn migrate(client: &mut Object) -> Result<(), StoreError> {
    let transaction = client.transaction().await?;
    transaction
        .query_one(
            "SELECT pg_catalog.pg_advisory_xact_lock($1)",
            &[&MIGRATION_LOCK_KEY],
        )
        .await?;
    apply_migrations(&transaction).await?;
    transaction.commit().await?;
    Ok(())
}

/// Apply the schema and its runtime grants in one transaction. Use the same
/// lock as single-role migrations so neither path sees a partial store.
///
/// # Errors
///
/// A database, role, ownership, or privilege mismatch refuses the transaction,
/// as does any failure to apply a migration or verify the resulting grants.
pub async fn initialize_split(
    migration: &mut Object,
    runtime: &mut Object,
) -> Result<(), StoreError> {
    let transaction = migration.transaction().await?;
    transaction
        .query_one(
            "SELECT pg_catalog.pg_advisory_xact_lock($1)",
            &[&MIGRATION_LOCK_KEY],
        )
        .await?;

    // A second, per-initialization lock proves that the two sessions
    // reach the same database, even if another server has the same name
    // and is initializing a job store at the same time.
    let witness: i64 = transaction
        .query_one(
            "SELECT pg_catalog.hashtextextended(pg_catalog.gen_random_uuid()::text, 0)",
            &[],
        )
        .await?
        .get(0);
    transaction
        .query_one("SELECT pg_catalog.pg_advisory_xact_lock($1)", &[&witness])
        .await?;
    let serving = runtime.transaction().await?;
    let identity = serving
        .query_one(
            "SELECT current_user::text, current_database()::text, current_schema()::text,
                    pg_catalog.pg_try_advisory_xact_lock_shared($1), current_user = session_user",
            &[&witness],
        )
        .await?;
    serving.rollback().await?;
    let role: &str = identity.get(0);
    let database: &str = identity.get(1);
    let schema: Option<&str> = identity.get(2);
    if identity.get::<_, bool>(3) || !identity.get::<_, bool>(4) || schema != Some("public") {
        return Err(StoreError::SplitRole(
            "connect both roles to the same job database with public as their current schema",
        ));
    }

    // The provisioning administrator may have ADMIN OPTION on the runtime
    // role. Like the facade, allow that member only if it has no members.
    let separation = transaction
        .query_one(
            "SELECT current_user <> r.rolname AND current_user = session_user
                AND current_database() = $2 AND current_schema() = 'public' AND r.rolcanlogin
                AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
                AND NOT pg_catalog.has_schema_privilege(r.oid, 'public', 'CREATE')
                AND pg_catalog.has_schema_privilege(r.oid, 'public', 'USAGE')
                AND NOT pg_catalog.has_schema_privilege(r.oid, 'public', 'USAGE WITH GRANT OPTION')
                AND NOT pg_catalog.has_database_privilege(r.oid, current_database(), 'CREATE,TEMP')
                AND NOT pg_catalog.has_database_privilege(r.oid, current_database(), 'CONNECT WITH GRANT OPTION')
                AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member = r.oid)
                AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
                    WHERE m.roleid = r.oid AND NOT EXISTS (
                        SELECT 1 FROM pg_catalog.pg_auth_members admin
                        WHERE admin.roleid = r.oid AND admin.member = m.member AND admin.admin_option
                          AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members child
                                          WHERE child.roleid = m.member))),
                pg_catalog.quote_ident(r.rolname)
             FROM pg_catalog.pg_roles r WHERE r.rolname = $1",
            &[&role, &database],
        )
        .await?;
    if separation.get::<_, Option<bool>>(0) != Some(true) {
        return Err(StoreError::SplitRole("use distinct migration and least-privileged runtime login roles from adapterctl job provision and remove unexpected runtime privileges or role memberships"));
    }

    apply_migrations(&transaction).await?;
    let quoted_role: &str = separation.get(1);
    // Check ownership before issuing GRANT. A non-owner GRANT may only
    // produce a warning, so also check each effective privilege afterward.
    let job_tables = format!(
        "{REQUIRED_TABLE_GRANTS}, job_tables AS (
            SELECT c.oid, c.relowner, required.privileges
            FROM required
            JOIN pg_catalog.pg_class c ON c.relname = required.name
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relkind = 'r'
        )"
    );
    let ownership = format!(
        "{job_tables} SELECT count(*) = 3 AND bool_and(pg_catalog.pg_get_userbyid(relowner) = current_user) FROM job_tables"
    );
    if !transaction
        .query_one(&ownership, &[])
        .await?
        .get::<_, bool>(0)
    {
        return Err(StoreError::SplitRole(
            "make the migration role the owner of all three public job store tables",
        ));
    }
    transaction.batch_execute(&format!(
        "GRANT SELECT ON public.adapter_job_schema_migrations TO {quoted_role};
         GRANT SELECT, INSERT, UPDATE ON public.adapter_job_items, public.adapter_job_state TO {quoted_role}"
    )).await?;
    let exact = "
        SELECT bool_and(
            pg_catalog.has_table_privilege($1::text, t.oid, a.privilege_type) = (a.privilege_type = ANY(t.privileges))
            AND NOT pg_catalog.has_table_privilege($1::text, t.oid, a.privilege_type || ' WITH GRANT OPTION')
            AND CASE WHEN a.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') THEN
                pg_catalog.has_any_column_privilege($1::text, t.oid, a.privilege_type) = (a.privilege_type = ANY(t.privileges))
                AND NOT pg_catalog.has_any_column_privilege($1::text, t.oid, a.privilege_type || ' WITH GRANT OPTION')
            ELSE true END
        )
        FROM job_tables t
        CROSS JOIN LATERAL pg_catalog.aclexplode(pg_catalog.acldefault('r', t.relowner)) a";
    let exact = transaction
        .query_one(&format!("{job_tables}{exact}"), &[&role])
        .await?;
    if exact.get::<_, Option<bool>>(0) != Some(true) {
        return Err(StoreError::SplitRole("correct the runtime role's job store table grants, including privileges from other roles and PUBLIC"));
    }
    transaction.commit().await?;
    Ok(())
}

/// Refuse a database whose job schema is not the one this release
/// applies, without writing anything: the read-only check of the
/// commands that must not migrate, such as a dry run.
///
/// # Errors
///
/// A missing, incomplete, older, or newer schema refuses, as does a failed read.
pub async fn schema_current(client: &impl GenericClient) -> Result<(), StoreError> {
    let expected = MIGRATIONS.map(|(version, _)| version);
    let inventory = client
        .query_one(
            "SELECT max(version), count(DISTINCT version) FILTER (WHERE version = ANY($1))
             FROM adapter_job_schema_migrations",
            &[&&expected[..]],
        )
        .await;
    let (found, installed) = match inventory {
        Ok(row) => (row.get::<_, Option<i64>>(0), row.get::<_, i64>(1)),
        Err(error) if error.code() == Some(&tokio_postgres::error::SqlState::UNDEFINED_TABLE) => {
            (None, 0)
        }
        Err(error) => return Err(error.into()),
    };
    // Like activation, accept unrelated older entries and refuse any newer version.
    match found {
        Some(found) if found > SUPPORTED_SCHEMA_VERSION => Err(StoreError::SchemaNewer {
            found,
            supported: SUPPORTED_SCHEMA_VERSION,
        }),
        Some(SUPPORTED_SCHEMA_VERSION) if installed == expected.len() as i64 => Ok(()),
        Some(SUPPORTED_SCHEMA_VERSION) => Err(StoreError::SchemaIncomplete),
        found => Err(StoreError::SchemaBehind {
            found,
            supported: SUPPORTED_SCHEMA_VERSION,
        }),
    }
}

/// Check the existing job-store grants in the runtime session's search path.
#[cfg(feature = "job-hook")]
pub(crate) async fn runtime_privileges_held(
    client: &impl GenericClient,
) -> Result<bool, StoreError> {
    let sql = format!(
        "{REQUIRED_TABLE_GRANTS}
         SELECT bool_and(coalesce(
             pg_catalog.has_schema_privilege(relation.relnamespace, 'USAGE')
             AND pg_catalog.has_table_privilege(relation.oid, privilege), false))
         FROM required
         CROSS JOIN LATERAL unnest(required.privileges) AS wanted(privilege)
         LEFT JOIN pg_catalog.pg_class relation
             ON relation.oid = pg_catalog.to_regclass(required.name) AND relation.relkind = 'r'"
    );
    Ok(client.query_one(&sql, &[]).await?.get(0))
}

async fn apply_migrations(client: &impl GenericClient) -> Result<(), StoreError> {
    // Set after the migration lock, so it bounds only the waits for table
    // locks and starts that migrate at once still wait for each other.
    client
        .batch_execute(registry_platform_postgres::migration_lock_timeout_sql())
        .await?;
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS adapter_job_schema_migrations (\
             version bigint PRIMARY KEY CHECK (version > 0),\
             applied_at timestamptz NOT NULL)",
        )
        .await?;
    let applied = client
        .query("SELECT version FROM adapter_job_schema_migrations", &[])
        .await?
        .into_iter()
        .map(|row| row.get::<_, i64>(0))
        .collect::<Vec<_>>();
    if let Some(found) = applied.iter().copied().max() {
        if found > SUPPORTED_SCHEMA_VERSION {
            return Err(StoreError::SchemaNewer {
                found,
                supported: SUPPORTED_SCHEMA_VERSION,
            });
        }
    }
    for (version, migration) in MIGRATIONS {
        if applied.contains(&version) {
            continue;
        }
        // One simple-query batch carries the migration and its version
        // row: PostgreSQL runs a multi-statement simple query as one
        // implicit transaction, so a failure anywhere in it, the version
        // insert included, leaves neither, and the next run applies the
        // whole migration again. The version is this crate's own integer
        // constant, never input.
        client
            .batch_execute(&format!(
                "{migration}\n;INSERT INTO adapter_job_schema_migrations(version,applied_at) \
                 VALUES({version},now())"
            ))
            .await?;
    }
    Ok(())
}

/// The job store block of the operator runtime config (`store:`), read
/// by the one job runtime reader the compile path shares.
pub use registry_adapter_engine::job_sources::JobStoreConfig;

/// The margin the pass lease carries beside the profile's page
/// deadline, renewed at every fenced write, so an operator sees a
/// stalled pass in status before the lease frees.
pub const LEASE_MARGIN_SECONDS: u64 = 60;

/// Build the connection pool the way the facade's serving runtime does:
/// the URL resolved from the operator runtime config's secret reference,
/// verified TLS by default and the same explicit plaintext transports as the
/// facade. The same pool carries the store's migrations and its passes.
///
/// # Errors
///
/// An unresolvable reference, an invalid URL, or an unbuildable pool
/// refuses, naming the block and never the URL.
pub fn build_pool(config: &JobStoreConfig, resolver: &SecretResolver) -> Result<Pool, StoreError> {
    build_pool_in_posture(config, resolver, None)
}

pub fn build_pool_in_posture(
    config: &JobStoreConfig,
    resolver: &SecretResolver,
    development: Option<&registry_platform_config::DevelopmentWitness>,
) -> Result<Pool, StoreError> {
    build_pool_for(
        config,
        resolver,
        development,
        registry_platform_config::DatabaseMember::RuntimeUrl,
        config.runtime_url_ref.as_str(),
    )
}

pub fn build_migration_pool(
    config: &JobStoreConfig,
    resolver: &SecretResolver,
    development: Option<&registry_platform_config::DevelopmentWitness>,
) -> Result<Pool, StoreError> {
    match &config.migration_url_ref {
        Some(reference) => build_pool_for(
            config,
            resolver,
            development,
            registry_platform_config::DatabaseMember::MigrationUrl,
            reference.as_str(),
        ),
        None => build_pool_in_posture(config, resolver, development),
    }
}

fn build_pool_for(
    config: &JobStoreConfig,
    resolver: &SecretResolver,
    development: Option<&registry_platform_config::DevelopmentWitness>,
    member: registry_platform_config::DatabaseMember,
    reference: &str,
) -> Result<Pool, StoreError> {
    let invalid = |what: &str| StoreError::Pool(format!("store: {what}"));
    let protected = resolver
        .resolve(reference)
        .map_err(|error| store_secret_error(member.key(), reference, &error))?;
    let url = std::str::from_utf8(protected.expose_secret()).map_err(|_| {
        StoreError::Pool(format!(
            "store.{member}: put a PostgreSQL URL in the secret"
        ))
    })?;
    let (postgres, verified_tls) = driver_config(
        config,
        url,
        development,
        member,
        &registry_platform_config::resolve_database_host,
    )?;
    let pool = if verified_tls {
        build_verified_pool(postgres, tls_connector(config, resolver)?, 4)
    } else {
        build_verified_pool(postgres, tokio_postgres::NoTls, 4)
    };
    pool.map_err(|error| invalid(&error))
}

fn store_secret_error(
    member: &str,
    reference: &str,
    error: &registry_platform_config::SecretError,
) -> StoreError {
    StoreError::Pool(registry_platform_config::describe_secret_failure(
        &format!("store.{member}"),
        reference,
        error,
    ))
}

fn job_store_transport_error(
    error: registry_platform_config::DatabaseTransportError,
) -> StoreError {
    let (message, action) =
        registry_adapter_engine::job_sources::job_store_transport_diagnostic(&error);
    // The bracketed host is an address literal, never a name or a credential.
    let message = match error {
        registry_platform_config::DatabaseTransportError::BracketedHost(address) => {
            format!("{message}: [{address}]")
        }
        _ => message.to_owned(),
    };
    let field = error
        .url_member()
        .map_or_else(|| "store".to_owned(), |member| format!("store.{member}"));
    StoreError::Pool(format!(
        "{field}: {}: {message}; next: {action}",
        error.code()
    ))
}

/// The driver configuration the pool is built from, and whether it requires
/// verified TLS. Under a plaintext transport every TCP host is replaced by
/// the numeric addresses its check accepted, so the driver never resolves a
/// name again.
fn driver_config(
    config: &JobStoreConfig,
    url: &str,
    development: Option<&registry_platform_config::DevelopmentWitness>,
    member: registry_platform_config::DatabaseMember,
    resolve: &registry_platform_config::HostResolver,
) -> Result<(tokio_postgres::Config, bool), StoreError> {
    let invalid = |what: &str| StoreError::Pool(format!("store: {what}"));
    let database = config.database_config();
    let postgres = registry_platform_postgres::parse_runtime_url(url, &database, development)
        .map_err(|error| job_store_transport_error(error.at_url(member)))?;
    if postgres.get_user().is_none() || postgres.get_dbname().is_none() {
        return Err(invalid("the connection url names no user or database"));
    }
    let (transport, mut postgres) =
        registry_platform_postgres::postgres_connection(&database, postgres, development, resolve)
            .map_err(job_store_transport_error)?;
    let verified_tls = transport == registry_platform_config::DatabaseTransport::VerifiedTls;
    postgres.ssl_mode(if verified_tls {
        tokio_postgres::config::SslMode::Require
    } else {
        tokio_postgres::config::SslMode::Disable
    });
    registry_platform_postgres::set_socket_defaults(&mut postgres);
    Ok((postgres, verified_tls))
}

/// Build one finite verified PostgreSQL pool. The store and every source pool
/// share the same connection-health check, socket keepalive defaults, and
/// acquisition deadlines; callers still choose their own connection config and
/// TLS posture.
pub(crate) fn build_verified_pool<T>(
    mut postgres: tokio_postgres::Config,
    tls: T,
    maximum_connections: usize,
) -> Result<Pool, String>
where
    T: MakeTlsConnect<Socket> + Clone + Sync + Send + 'static,
    T::Stream: Sync + Send,
    T::TlsConnect: Sync + Send,
    <T::TlsConnect as TlsConnect<Socket>>::Future: Send,
{
    registry_platform_postgres::set_socket_defaults(&mut postgres);
    let manager = Manager::from_config(
        postgres,
        tls,
        ManagerConfig {
            recycling_method: RecyclingMethod::Verified,
        },
    );
    Pool::builder(manager)
        .max_size(maximum_connections)
        .wait_timeout(Some(Duration::from_secs(5)))
        .create_timeout(Some(Duration::from_secs(5)))
        .recycle_timeout(Some(Duration::from_secs(5)))
        .runtime(Runtime::Tokio1)
        .build()
        .map_err(|error| format!("the pool could not be built: {error}"))
}

/// The TLS connector for the job host's database connections: the
/// configured root certificate when the store block names one, the
/// platform's own roots otherwise.
fn tls_connector(
    config: &JobStoreConfig,
    resolver: &SecretResolver,
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, StoreError> {
    let invalid = |what: &str| StoreError::Pool(format!("store: {what}"));
    let Some(reference) = &config.ca_bundle_ref else {
        return native_postgres_tls()
            .map_err(|_| invalid("no platform root certificate could be loaded"));
    };
    let protected = resolver
        .resolve_public_document(reference.as_str())
        .map_err(|error| store_secret_error("caBundleRef", reference.as_str(), &error))?;
    postgres_tls_from_pem(protected.expose_secret()).map_err(|_| {
        StoreError::Pool("store.caBundleRef: put a usable PEM CA bundle in the secret".to_owned())
    })
}

/// TLS using the platform's native roots, including the existing value-free
/// warning for a root the platform skipped.
pub(crate) fn native_postgres_tls() -> Result<tokio_postgres_rustls::MakeRustlsConnect, ()> {
    let (connector, warnings) =
        tokio_postgres_rustls::MakeRustlsConnect::with_native_certs().map_err(|_| ())?;
    for warning in warnings {
        tracing::warn!("a platform root certificate was skipped: {warning}");
    }
    Ok(connector)
}

/// TLS over a caller-supplied bounded PEM bundle. Crypto-provider selection
/// remains the store's existing ring selection and is reused by source pools.
pub(crate) fn postgres_tls_from_pem(
    pem: &[u8],
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, ()> {
    postgres_tls_from_root_store(postgres_root_store_from_pem(pem)?)
}

/// TLS over the platform roots plus a caller-supplied bounded PEM bundle.
/// Source connections use this additive trust posture; the job store keeps
/// its existing configured-root replacement behavior above.
#[cfg(feature = "job-postgres")]
pub(crate) fn postgres_tls_from_native_and_pem(
    pem: &[u8],
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, ()> {
    let mut roots = native_postgres_root_store()?;
    add_pem_roots(&mut roots, pem)?;
    postgres_tls_from_root_store(roots)
}

fn postgres_root_store_from_pem(pem: &[u8]) -> Result<rustls::RootCertStore, ()> {
    registry_platform_postgres::pem_root_store(pem).map_err(|_| ())
}

/// Add a bundle's roots, each already checked usable, and count them.
#[cfg(feature = "job-postgres")]
fn add_pem_roots(roots: &mut rustls::RootCertStore, pem: &[u8]) -> Result<usize, ()> {
    let certificates = registry_platform_postgres::pem_roots(pem).map_err(|_| ())?;
    let count = certificates.len();
    roots.add_parsable_certificates(certificates);
    Ok(count)
}

#[cfg(feature = "job-postgres")]
fn native_postgres_root_store() -> Result<rustls::RootCertStore, ()> {
    let native = rustls_native_certs::load_native_certs();
    for _ in native.errors {
        tracing::warn!("a platform root certificate was skipped");
    }
    if native.certs.is_empty() {
        return Err(());
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(native.certs);
    Ok(roots)
}

fn postgres_tls_from_root_store(
    roots: rustls::RootCertStore,
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, ()> {
    #[cfg(feature = "job-rabbitmq")]
    crate::tls_provider::initialize().map_err(|_| ())?;
    #[cfg(not(feature = "job-rabbitmq"))]
    registry_platform_crypto::tls::install_default_provider().map_err(|_| ())?;
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_postgres_rustls::MakeRustlsConnect::new(client))
}

#[cfg(all(test, feature = "job-postgres"))]
mod postgres_tls_tests {
    use super::*;

    const PRIVATE_ROOT: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIBnzCCAUWgAwIBAgIUGSkZVSD93tTafMYk9zXkW+9N+VcwCgYIKoZIzj0EAwIw\n\
JTEjMCEGA1UEAwwaUmVnaXN0cnkgQWRhcHRlciBUZXN0IFJvb3QwHhcNMjYxMDMw\n\
MDQ1NDIwWhcNMzYxMDI3MDQ1NDIwWjAlMSMwIQYDVQQDDBpSZWdpc3RyeSBBZGFw\n\
dGVyIFRlc3QgUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIDV7zIjqChx\n\
97aw2DaQUGi02tuThFuNl5IKP4RFr+5lxRclqsvlNfhU0Y4JnNLDuxdToqXgVKz6\n\
DnA2hpkMqZyjUzBRMB0GA1UdDgQWBBSPV2C1/cYwPYf/YYcSqJMvbWT8OjAfBgNV\n\
HSMEGDAWgBSPV2C1/cYwPYf/YYcSqJMvbWT8OjAPBgNVHRMBAf8EBTADAQH/MAoG\n\
CCqGSM49BAMCA0gAMEUCIQDE6ceiEQLBfR3wcAbPoXkClwMWZCs+QRHpi9asKR6w\n\
GwIgG/WsmuvsVVNeDynYVj92+B5SNtyVRK2+p3eo97VtmF0=\n\
-----END CERTIFICATE-----\n";

    #[test]
    fn source_private_roots_are_additive_while_store_private_roots_replace() {
        let native = native_postgres_root_store().expect("the test host has platform roots");
        let replacement =
            postgres_root_store_from_pem(PRIVATE_ROOT).expect("the private root parses");
        let mut additive = native_postgres_root_store().expect("the platform roots reload");
        let added = add_pem_roots(&mut additive, PRIVATE_ROOT).expect("the private root appends");
        assert_eq!(added, 1);
        assert_eq!(
            replacement.len(),
            1,
            "the store's custom roots still replace"
        );
        assert!(
            additive.len() > native.len(),
            "the source keeps platform roots and adds its private root"
        );
    }
}

/// The last hand-off's outcome, the closed status set of the item table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemStatus {
    /// Handed off, the answer not yet recorded.
    Pending,
    /// The destination accepted the item.
    Acknowledged,
    /// The destination refused the item with its own code.
    Refused,
    /// Delivery cannot safely continue without an operator's decision.
    Held,
}

impl ItemStatus {
    /// The wire spelling of the status, the operator output's.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ItemStatus::Pending => "pending",
            ItemStatus::Acknowledged => "acknowledged",
            ItemStatus::Refused => "refused",
            ItemStatus::Held => "held",
        }
    }

    fn from_str(status: &str) -> Option<Self> {
        match status {
            "pending" => Some(ItemStatus::Pending),
            "acknowledged" => Some(ItemStatus::Acknowledged),
            "refused" => Some(ItemStatus::Refused),
            "held" => Some(ItemStatus::Held),
            _ => None,
        }
    }
}

/// One stored item row, the fields the pass and the operator surface
/// read. There is no payload member: the table holds none.
#[derive(Clone, Debug)]
pub struct ItemRecord {
    /// The source item's key.
    pub key: String,
    /// The plain digest of the last hand-off's bytes.
    pub last_digest: String,
    /// The change count, from 1.
    pub sequence: i64,
    /// The last hand-off's outcome.
    pub status: ItemStatus,
    /// The destination's item-scoped refusal code, for a refused row.
    pub code: Option<String>,
    /// The destination's reference for this digest's hand-off.
    pub run_id: Option<String>,
    /// The destination's reference for a previous, different-digest
    /// hand-off of this key.
    pub prior_run_id: Option<String>,
    /// Whether an earlier digest's receipt may have been lost.
    pub admitted_before: bool,
    /// When the row first appeared.
    pub first_seen: SystemTime,
    /// When the row was last written.
    pub last_seen: SystemTime,
}

/// What the pass stages before a delivery: the decision, made against
/// the stored row, that this hand-off is new, changed, or a re-delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Decision {
    /// No row existed: sequence 1.
    DeliverNew,
    /// The digest changed: the sequence advances, the prior hand-off's
    /// reference moves beside the row.
    DeliverChanged,
    /// The same digest hands off again: a still-pending row, or a
    /// refused row a rescan retries. The sequence does not move.
    DeliverRedelivery,
    /// The item is unchanged and settled or refused outside a rescan.
    Skip,
}

/// The stored state a decision reads.
#[derive(Clone, Debug)]
pub(crate) struct PriorRow {
    /// The stored digest.
    pub last_digest: String,
    /// The stored change count.
    pub sequence: i64,
    /// The stored status.
    pub status: ItemStatus,
    /// The stored reference.
    pub run_id: Option<String>,
    /// The saved reference of the last accepted hand-off, carried while
    /// a changed delivery is pending or refused.
    pub prior_run_id: Option<String>,
    /// Whether an earlier digest's receipt may have been lost.
    pub admitted_before: bool,
    /// Whether a revised event of the current sequence may have been
    /// admitted under the stored receiver and body identities.
    pub revision_possibly_admitted: bool,
    /// The persisted event identity time for this item key.
    pub first_seen: SystemTime,
    /// The frozen signed-event time for the current sequence.
    pub event_time: SystemTime,
    /// The latest delivery attempt persisted for the current sequence.
    pub delivery_attempt: i64,
    /// Only present between staging a reviewed plan and binding a receiver.
    unbound_plan: Option<Vec<u8>>,
}

impl PriorRow {
    /// Keep the stored identities on every pending row, even before its
    /// first delivery, and on a refusal that did not settle a revised
    /// event that may have been admitted.
    fn redelivery_fenced(&self) -> bool {
        match self.status {
            ItemStatus::Pending => true,
            ItemStatus::Refused => self.revision_possibly_admitted,
            ItemStatus::Acknowledged | ItemStatus::Held => false,
        }
    }

    /// A pending row keeps its plan even if the process stopped before
    /// binding a receiver. Only that same plan can settle a mapping refusal
    /// without an outstanding receipt. A bound delivery stays uncertain.
    fn receipt_uncertain(&self, plan: Option<&[u8; 32]>) -> bool {
        let never_sent = self.status == ItemStatus::Pending
            && plan.is_some_and(|p| self.unbound_plan.as_deref() == Some(p.as_slice()));
        self.redelivery_fenced() && !never_sent
    }
}

/// The pass's decision for one item against its stored row: a new item
/// or a changed digest delivers; the same digest on a pending row
/// re-delivers identical bytes; the same digest on an acknowledged row
/// skips, and on a refused row skips unless this pass is a rescan, the
/// only pass that retries refused items.
pub(crate) fn decide(prior: Option<&PriorRow>, digest: &str, retry_refused: bool) -> Decision {
    match prior {
        None => Decision::DeliverNew,
        Some(prior) if prior.last_digest == digest => match prior.status {
            ItemStatus::Pending => Decision::DeliverRedelivery,
            ItemStatus::Acknowledged => Decision::Skip,
            ItemStatus::Refused if retry_refused => Decision::DeliverRedelivery,
            ItemStatus::Refused => Decision::Skip,
            ItemStatus::Held => Decision::Skip,
        },
        Some(_) => Decision::DeliverChanged,
    }
}

/// The store's answer to staging one item: what the pass delivers and
/// how the report classifies it.
#[derive(Clone, Debug)]
pub struct StagedItem {
    /// The item's key.
    pub key: String,
    /// The change count after staging: 1 for a new item, the prior count
    /// plus one for a changed digest, the prior count for a re-delivery.
    pub sequence: i64,
    /// The plain digest this hand-off carries.
    pub digest: String,
    /// The prior hand-off's reference, moved beside the row on a change.
    pub prior_run_id: Option<String>,
    /// Whether a prior digest's receipt may have been lost.
    pub admitted_before: bool,
    /// When the key first entered the item table, used for status age.
    pub first_seen: SystemTime,
    /// The frozen event time for this sequence. A retry receives the exact
    /// same value, while a changed digest receives a new sequence time.
    pub event_time: SystemTime,
    /// The positive delivery attempt for this sequence. A same-sequence
    /// re-delivery advances it only after receiver identity agrees.
    pub delivery_attempt: i64,
    /// Whether this is a retry of a hand-off whose receipt may have been
    /// lost. This includes pending rows without proof they were never sent
    /// and refused rows whose revised events may have been admitted.
    /// Such a retry binds only the stored receiver and body
    /// identities, and its refusal keeps the item possibly admitted. Only
    /// this state is governed by BReg's receipt horizon.
    pub receipt_uncertain: bool,
    /// How the staged delivery classifies in the report.
    pub classification: StagedClassification,
}

/// How one staged delivery classifies in the pass report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StagedClassification {
    /// The item had no row.
    New,
    /// The digest changed.
    Changed,
    /// The same digest re-delivered.
    Redelivered,
}

const RENEW_LEASE_SQL: &str = "UPDATE adapter_job_state \
    SET lease_expires = now() + make_interval(secs => $3) \
    WHERE job_id = $1 AND lease_epoch = $2 \
    AND lease_expires IS NOT NULL AND lease_expires > now()";

const PREFETCH_ITEMS_SQL: &str = "SELECT item_key, last_digest, sequence, status, run_id, \
    prior_run_id, admitted_before, first_seen, event_time, delivery_attempt, \
    revision_possibly_admitted, \
    CASE WHEN receiver_identity_known AND receiver_identity IS NULL THEN canonical_body_identity END \
    FROM adapter_job_items WHERE job_id = $1 AND item_key = ANY($2::text[])";

/// Read the stored rows for one page's item keys in a single query.
///
/// Missing keys are absent from the returned map; duplicate keys in
/// `item_keys` collapse to one entry.
pub(crate) async fn prefetch_items(
    client: &impl GenericClient,
    job_id: &str,
    item_keys: &[&str],
) -> Result<HashMap<String, PriorRow>, StoreError> {
    if item_keys.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = client
        .query(PREFETCH_ITEMS_SQL, &[&job_id, &item_keys])
        .await?;
    let mut items = HashMap::with_capacity(rows.len());
    for row in rows {
        let key: String = row.get(0);
        items.insert(
            key,
            PriorRow {
                last_digest: row.get(1),
                sequence: row.get(2),
                status: ItemStatus::from_str(row.get(3))
                    .expect("the status check admits four values"),
                run_id: row.get(4),
                prior_run_id: row.get(5),
                admitted_before: row.get(6),
                first_seen: row.get(7),
                event_time: row.get(8),
                delivery_attempt: row.get(9),
                revision_possibly_admitted: row.get(10),
                unbound_plan: row.get(11),
            },
        );
    }
    Ok(items)
}

/// Stage one item for delivery: make the decision and, when it
/// delivers, write the row `pending` in one transaction before the
/// caller touches the destination. A crash after this call and before
/// the destination's answer leaves a pending row whose next pass
/// re-delivers identical bytes; that is the pass's at-least-once
/// hand-off, and the destination's dedup duty follows from the retry
/// identity of the seam.
///
/// # Errors
///
/// A failed read, write, or commit refuses; the caller treats the item
/// as undelivered.
#[allow(clippy::too_many_arguments)]
pub async fn stage_item(
    client: &mut Object,
    job_id: &str,
    key: &str,
    digest: &str,
    retry_refused: bool,
    now: SystemTime,
    token: i64,
    ttl: Duration,
) -> Result<Option<StagedItem>, StoreError> {
    stage_with_plan(
        client,
        job_id,
        key,
        digest,
        retry_refused,
        now,
        token,
        ttl,
        None,
    )
    .await
}

/// While the receiver is still NULL the body slot holds the reviewed
/// plan marker, or NULL for a legacy job. The first successful bind replaces
/// it with the complete operation identity in the same write as the receiver.
/// A crash between the two transactions must not reopen plan selection.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn stage_with_plan(
    client: &mut Object,
    job_id: &str,
    key: &str,
    digest: &str,
    retry_refused: bool,
    now: SystemTime,
    token: i64,
    ttl: Duration,
    plan: Option<&[u8; 32]>,
) -> Result<Option<StagedItem>, StoreError> {
    let marker = plan.map(<[u8; 32]>::as_slice);
    let now = storage_time(now);
    let tx = client.transaction().await?;
    renew_lease(&tx, job_id, token, ttl).await?;
    let prior = read_prior(&tx, job_id, key, true).await?;
    let decision = decide(prior.as_ref(), digest, retry_refused);
    let staged = match decision {
        Decision::Skip => None,
        Decision::DeliverNew => {
            tx.execute(
                "INSERT INTO adapter_job_items \
                 (job_id, item_key, last_digest, sequence, status, first_seen, last_seen, \
                  event_time, delivery_attempt, receiver_identity_known, canonical_body_identity_known, \
                  canonical_body_identity) \
                 VALUES ($1, $2, $3, 1, 'pending', $4, $4, $4, 1, true, true, $5)",
                &[&job_id, &key, &digest, &now, &marker],
            )
            .await?;
            Some(StagedItem {
                key: key.to_string(),
                sequence: 1,
                digest: digest.to_string(),
                prior_run_id: None,
                admitted_before: false,
                first_seen: now,
                event_time: now,
                delivery_attempt: 1,
                receipt_uncertain: false,
                classification: StagedClassification::New,
            })
        }
        Decision::DeliverChanged => {
            let prior = prior
                .as_ref()
                .expect("a changed digest implies a prior row");
            let admitted_before = prior.admitted_before
                || matches!(prior.status, ItemStatus::Pending | ItemStatus::Acknowledged);
            let row = tx
                .execute(
                    "UPDATE adapter_job_items SET \
                     last_digest = $3, sequence = sequence + 1, status = 'pending', \
                     code = NULL, run_id = NULL, prior_run_id = COALESCE(run_id, prior_run_id), \
                     admitted_before = $4, last_seen = $5, event_time = $5, \
                     delivery_attempt = 1, receiver_identity = NULL, receiver_identity_known = true, \
                     canonical_body_identity = $6, canonical_body_identity_known = true, \
                     revision_possibly_admitted = false \
                     WHERE job_id = $1 AND item_key = $2",
                    &[&job_id, &key, &digest, &admitted_before, &now, &marker],
                )
                .await?;
            if row != 1 {
                return Err(StoreError::Pool(
                    "the item row the stage transaction read was not the one it wrote".to_string(),
                ));
            }
            Some(StagedItem {
                key: key.to_string(),
                sequence: prior.sequence + 1,
                digest: digest.to_string(),
                prior_run_id: prior.run_id.clone().or_else(|| prior.prior_run_id.clone()),
                admitted_before,
                first_seen: prior.first_seen,
                event_time: now,
                delivery_attempt: 1,
                receipt_uncertain: false,
                classification: StagedClassification::Changed,
            })
        }
        Decision::DeliverRedelivery => {
            let prior = prior.as_ref().expect("a re-delivery implies a prior row");
            let delivery_attempt = prior
                .delivery_attempt
                .checked_add(1)
                .ok_or(StoreError::DeliveryAttemptExhausted)?;
            // A rescan of a refused row clears the frozen receiver and body
            // identities when the refusal answered the latest attempt and
            // `admitted_before` carries any earlier attempt that may have
            // been admitted. A fenced row keeps them: a pending row's latest
            // attempt may still be outstanding under them, and a revised
            // event that may have been admitted fixes them for its sequence.
            let fenced = prior.redelivery_fenced();
            let clear = !fenced;
            tx.execute(
                "UPDATE adapter_job_items SET status = 'pending', code = NULL, last_seen = $3, \
                 receiver_identity = CASE WHEN $4 THEN NULL ELSE receiver_identity END, \
                 receiver_identity_known = receiver_identity_known OR $4, \
                 canonical_body_identity = CASE WHEN $4 THEN $5 ELSE canonical_body_identity END, \
                 canonical_body_identity_known = canonical_body_identity_known OR $4 \
                 WHERE job_id = $1 AND item_key = $2",
                &[&job_id, &key, &now, &clear, &marker],
            )
            .await?;
            Some(StagedItem {
                key: key.to_string(),
                sequence: prior.sequence,
                digest: digest.to_string(),
                prior_run_id: prior.run_id.clone().or_else(|| prior.prior_run_id.clone()),
                admitted_before: prior.admitted_before,
                first_seen: prior.first_seen,
                event_time: prior.event_time,
                delivery_attempt,
                receipt_uncertain: prior.receipt_uncertain(plan),
                classification: StagedClassification::Redelivered,
            })
        }
    };
    tx.commit().await?;
    Ok(staged)
}

/// Compute the dry-run preview decision from an already-read prior row.
/// Matches [`stage_item`]'s decision and staged metadata exactly.
pub(crate) fn peek_from_prior(
    prior: Option<&PriorRow>,
    key: &str,
    digest: &str,
    retry_refused: bool,
    now: SystemTime,
    plan: Option<&[u8; 32]>,
) -> Result<Option<StagedItem>, StoreError> {
    let now = storage_time(now);
    let decision = decide(prior, digest, retry_refused);
    Ok(match (decision, prior) {
        // A new item has no row to read; the preview still names the
        // hand-off a real pass would stage, at sequence 1.
        (Decision::DeliverNew, _) => Some(StagedItem {
            key: key.to_string(),
            sequence: 1,
            digest: digest.to_string(),
            prior_run_id: None,
            admitted_before: false,
            first_seen: now,
            event_time: now,
            delivery_attempt: 1,
            receipt_uncertain: false,
            classification: StagedClassification::New,
        }),
        (Decision::Skip, _) => None,
        (Decision::DeliverChanged, Some(prior)) => Some(StagedItem {
            key: key.to_string(),
            sequence: prior.sequence + 1,
            digest: digest.to_string(),
            prior_run_id: prior.run_id.clone().or_else(|| prior.prior_run_id.clone()),
            admitted_before: prior.admitted_before
                || matches!(prior.status, ItemStatus::Pending | ItemStatus::Acknowledged),
            first_seen: prior.first_seen,
            event_time: now,
            delivery_attempt: 1,
            receipt_uncertain: false,
            classification: StagedClassification::Changed,
        }),
        (Decision::DeliverRedelivery, Some(prior)) => Some(StagedItem {
            key: key.to_string(),
            sequence: prior.sequence,
            digest: digest.to_string(),
            prior_run_id: prior.run_id.clone().or_else(|| prior.prior_run_id.clone()),
            admitted_before: prior.admitted_before,
            first_seen: prior.first_seen,
            event_time: prior.event_time,
            delivery_attempt: prior
                .delivery_attempt
                .checked_add(1)
                .ok_or(StoreError::DeliveryAttemptExhausted)?,
            receipt_uncertain: prior.receipt_uncertain(plan),
            classification: StagedClassification::Redelivered,
        }),
        // A changed digest or re-delivery implies a prior row; the
        // primary key forbids the miss.
        (Decision::DeliverChanged, None) | (Decision::DeliverRedelivery, None) => None,
    })
}

/// Read one item's decision without writing anything, the dry-run's
/// read-only stage. The answer matches [`stage_item`]'s exactly, so a
/// preview reports what a real pass would stage.
///
/// # Errors
///
/// A failed read refuses.
pub async fn peek_item(
    client: &impl GenericClient,
    job_id: &str,
    key: &str,
    digest: &str,
    retry_refused: bool,
    now: SystemTime,
) -> Result<Option<StagedItem>, StoreError> {
    let prior = read_prior(client, job_id, key, false).await?;
    peek_from_prior(prior.as_ref(), key, digest, retry_refused, now, None)
}

async fn read_prior(
    client: &impl GenericClient,
    job_id: &str,
    key: &str,
    for_update: bool,
) -> Result<Option<PriorRow>, StoreError> {
    let query = if for_update {
        "SELECT last_digest, sequence, status, run_id, prior_run_id, admitted_before, first_seen, \
         event_time, delivery_attempt, revision_possibly_admitted, \
         CASE WHEN receiver_identity_known AND receiver_identity IS NULL THEN canonical_body_identity END \
         FROM adapter_job_items WHERE job_id = $1 AND item_key = $2 FOR UPDATE"
    } else {
        "SELECT last_digest, sequence, status, run_id, prior_run_id, admitted_before, first_seen, \
         event_time, delivery_attempt, revision_possibly_admitted, \
         CASE WHEN receiver_identity_known AND receiver_identity IS NULL THEN canonical_body_identity END \
         FROM adapter_job_items WHERE job_id = $1 AND item_key = $2"
    };
    let row = client.query_opt(query, &[&job_id, &key]).await?;
    Ok(row.map(|row| PriorRow {
        last_digest: row.get(0),
        sequence: row.get(1),
        status: ItemStatus::from_str(row.get(2)).expect("the status check admits four values"),
        run_id: row.get(3),
        prior_run_id: row.get(4),
        admitted_before: row.get(5),
        revision_possibly_admitted: row.get(9),
        unbound_plan: row.get(10),
        first_seen: row.get(6),
        event_time: row.get(7),
        delivery_attempt: row.get(8),
    }))
}

/// An unfenced fixture may resume its own interrupted attempt, but it cannot
/// settle a pending plan or a bound delivery by omitting the identity check.
/// Only the exceptional retry without an identity needs this extra read.
pub(crate) async fn check_unfenced_retry(
    client: &impl GenericClient,
    job_id: &str,
    key: &str,
) -> Result<(), StoreError> {
    let row = client
        .query_opt(
            "SELECT receiver_identity_known AND canonical_body_identity_known, \
                    receiver_identity IS NOT NULL, canonical_body_identity IS NOT NULL \
             FROM adapter_job_items WHERE job_id = $1 AND item_key = $2",
            &[&job_id, &key],
        )
        .await?
        .ok_or_else(missing_item)?;
    if !row.get::<_, bool>(0) {
        return Err(StoreError::ReceiverIdentityUnknown);
    }
    if row.get::<_, bool>(1) {
        return Err(StoreError::ReceiverIdentityChanged);
    }
    if row.get::<_, bool>(2) {
        return Err(StoreError::CanonicalBodyIdentityChanged);
    }
    Ok(())
}

/// Freeze or verify the selected public receiver identity before a signed
/// delivery leaves the process. The write and lease renewal commit together.
/// A retry whose receipt may have been lost proceeds only under exact
/// identity equality: a pending retry, and a rescan of a refused row whose
/// revised event may have been admitted, whose stored identities staging
/// keeps. Staging any other rescan of a refused row clears its stored
/// identities, so the receiver selected when it is next sent binds, even
/// after a crash between staging and this call. With `allow_rebind`, which
/// the pass sets only for such a rescan, the currently selected identities
/// replace the stored ones without comparison. That refusal answered the
/// latest attempt, but a row that carries `admitted_before` may have had an
/// earlier first registration admitted; this function does not guard that
/// case. The destination does: for such a row the Coordinator destination
/// selects its revised trigger, and without one, or on the direct BReg
/// destination, it names no delivery identity, so nothing binds and the
/// item is held.
///
/// # Errors
///
/// A legacy pending row with no identity, a changed identity, a lost lease,
/// a missing row, or a failed write refuses before the destination is called.
#[allow(clippy::too_many_arguments)]
pub async fn bind_delivery_identity(
    client: &mut Object,
    job_id: &str,
    key: &str,
    receiver_identity: &[u8; 32],
    canonical_body_identity: &[u8; 32],
    delivery_attempt: i64,
    allow_rebind: bool,
    token: i64,
    ttl: Duration,
) -> Result<(), StoreError> {
    bind_with_plan(
        client,
        job_id,
        key,
        receiver_identity,
        canonical_body_identity,
        delivery_attempt,
        allow_rebind,
        token,
        ttl,
        None,
    )
    .await
}

/// Compare the marker before first binding and the complete operation on
/// subsequent attempts. A handwritten job cannot claim a reviewed marker.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn bind_with_plan(
    client: &mut Object,
    job_id: &str,
    key: &str,
    receiver_identity: &[u8; 32],
    canonical_body_identity: &[u8; 32],
    delivery_attempt: i64,
    allow_rebind: bool,
    token: i64,
    ttl: Duration,
    plan: Option<&[u8; 32]>,
) -> Result<(), StoreError> {
    let tx = client.transaction().await?;
    renew_lease(&tx, job_id, token, ttl).await?;
    let row = tx
        .query_opt(
            "SELECT receiver_identity_known, receiver_identity, \
                    canonical_body_identity_known, canonical_body_identity \
             FROM adapter_job_items \
             WHERE job_id = $1 AND item_key = $2 FOR UPDATE",
            &[&job_id, &key],
        )
        .await?
        .ok_or_else(missing_item)?;
    let known: bool = row.get(0);
    let stored: Option<Vec<u8>> = row.get(1);
    let body_known: bool = row.get(2);
    let stored_body: Option<Vec<u8>> = row.get(3);
    let agrees = stored.as_deref() == Some(receiver_identity.as_slice());
    if !allow_rebind && !known {
        return Err(StoreError::ReceiverIdentityUnknown);
    }
    if !allow_rebind && stored.is_some() && !agrees {
        return Err(StoreError::ReceiverIdentityChanged);
    }
    if !allow_rebind && !body_known {
        return Err(StoreError::CanonicalBodyIdentityUnknown);
    }
    if stored.is_none() {
        if stored_body.as_deref() != plan.map(<[u8; 32]>::as_slice) {
            return Err(StoreError::CanonicalBodyIdentityChanged);
        }
    } else if !allow_rebind && stored_body.as_deref() != Some(canonical_body_identity.as_slice()) {
        return Err(StoreError::CanonicalBodyIdentityChanged);
    }
    tx.execute(
        "UPDATE adapter_job_items SET receiver_identity_known = true, receiver_identity = $3, \
         canonical_body_identity_known = true, canonical_body_identity = $4, \
         delivery_attempt = $5 WHERE job_id = $1 AND item_key = $2",
        &[
            &job_id,
            &key,
            &receiver_identity.as_slice(),
            &canonical_body_identity.as_slice(),
            &delivery_attempt,
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Record an acknowledged hand-off: the row settles, the destination's
/// reference is stored, and the key counts as admitted from here on. The
/// lease renewal and the row write commit together.
///
/// # Errors
///
/// A lost lease, a missing row, or a failed write refuses; the caller
/// treats the item as undelivered and a later pass re-delivers.
#[allow(clippy::too_many_arguments)]
pub async fn record_acknowledged(
    client: &mut Object,
    job_id: &str,
    key: &str,
    run_id: Option<&str>,
    now: SystemTime,
    token: i64,
    ttl: Duration,
) -> Result<(), StoreError> {
    let tx = client.transaction().await?;
    renew_lease(&tx, job_id, token, ttl).await?;
    let row = tx
        .execute(
            "UPDATE adapter_job_items SET status = 'acknowledged', run_id = $3, code = NULL, \
             admitted_before = true, last_seen = $4 WHERE job_id = $1 AND item_key = $2",
            &[&job_id, &key, &run_id, &now],
        )
        .await?;
    if row != 1 {
        return Err(missing_item());
    }
    tx.commit().await?;
    Ok(())
}

/// The refusal of an answer whose staged row is not there to record it.
fn missing_item() -> StoreError {
    StoreError::Pool("the item row the answer belongs to was not found".to_string())
}

/// Record an item-scoped refusal: the code is stored, the row stays
/// identified, and the pass continues. The lease renewal and the row
/// write commit together.
///
/// `possibly_admitted` is true when the refusal answered the retry of a
/// hand-off whose first answer was lost. The refusal proves nothing about
/// that first attempt, so the row is marked possibly admitted and a later
/// digest or rescan is a revision, never a second registration. When that
/// attempt was itself a revision (the row already carried
/// `admitted_before`), the row also records that the revised event may
/// have been admitted, which keeps the sequence's receiver and body
/// identities frozen across a rescan. A refusal never clears either mark.
///
/// # Errors
///
/// A lost lease, a missing row, or a failed write refuses; the caller
/// treats the item as undelivered and a later pass re-delivers.
#[allow(clippy::too_many_arguments)]
pub async fn record_refused(
    client: &mut Object,
    job_id: &str,
    key: &str,
    code: &str,
    possibly_admitted: bool,
    now: SystemTime,
    token: i64,
    ttl: Duration,
) -> Result<(), StoreError> {
    let tx = client.transaction().await?;
    renew_lease(&tx, job_id, token, ttl).await?;
    let row = tx
        .execute(
            "UPDATE adapter_job_items SET status = 'refused', code = $3, run_id = NULL, \
             admitted_before = admitted_before OR $5, \
             revision_possibly_admitted = revision_possibly_admitted OR ($5 AND admitted_before), \
             last_seen = $4 \
             WHERE job_id = $1 AND item_key = $2",
            &[&job_id, &key, &code, &now, &possibly_admitted],
        )
        .await?;
    if row != 1 {
        return Err(missing_item());
    }
    tx.commit().await?;
    Ok(())
}

/// Hold one item for an operator: the code and optional destination
/// reference are retained, and the row counts as possibly admitted so a
/// later digest is a revision. A held row has no automatic release or
/// mark-accepted transition; only a later source digest can move it back
/// through staging.
///
/// # Errors
///
/// A lost lease, a missing row, or a failed write refuses; the caller
/// stops rather than claiming the item was held durably.
#[allow(clippy::too_many_arguments)]
pub async fn record_held(
    client: &mut Object,
    job_id: &str,
    key: &str,
    code: &str,
    run_id: Option<&str>,
    now: SystemTime,
    token: i64,
    ttl: Duration,
) -> Result<(), StoreError> {
    let tx = client.transaction().await?;
    renew_lease(&tx, job_id, token, ttl).await?;
    let row = tx
        .execute(
            "UPDATE adapter_job_items SET status = 'held', code = $3, \
             run_id = COALESCE($4, run_id), admitted_before = true, last_seen = $5 \
             WHERE job_id = $1 AND item_key = $2",
            &[&job_id, &key, &code, &run_id, &now],
        )
        .await?;
    if row != 1 {
        return Err(missing_item());
    }
    tx.commit().await?;
    Ok(())
}

/// Create the job's state row when the job's first pass needs it;
/// existing rows are untouched.
///
/// # Errors
///
/// A failed write refuses.
pub async fn ensure_state(client: &impl GenericClient, job_id: &str) -> Result<(), StoreError> {
    client
        .execute(
            "INSERT INTO adapter_job_state (job_id) VALUES ($1) ON CONFLICT (job_id) DO NOTHING",
            &[&job_id],
        )
        .await?;
    Ok(())
}

/// Bind the governed file/SFTP item identity function before any source read.
/// A legacy state may adopt it only while both its cursor and item set are
/// empty. Equality is recoverable; mismatch or non-empty legacy state requires
/// an explicit operator migration and never rewrites existing identity.
///
/// # Errors
///
/// A mismatch, non-empty legacy state, lost lease, missing state row, or failed
/// query refuses without changing the saved position or item rows.
pub async fn bind_item_identity(
    client: &mut Object,
    job_id: &str,
    digest: Option<&[u8; 32]>,
    token: i64,
    ttl: Duration,
) -> Result<(), StoreError> {
    let tx = client.transaction().await?;
    renew_lease(&tx, job_id, token, ttl).await?;
    let state = tx
        .query_opt(
            "SELECT item_identity_digest, position FROM adapter_job_state \
             WHERE job_id = $1 FOR UPDATE",
            &[&job_id],
        )
        .await?
        .ok_or_else(|| {
            StoreError::Pool("the job state row disappeared while its lease was held".to_string())
        })?;
    let stored: Option<Vec<u8>> = state.get(0);
    let position: Option<Value> = state.get(1);
    let holds_state =
        unbound_state_present(&tx, job_id, stored.as_deref(), digest, &position).await?;
    match identity_verdict(stored.as_deref(), digest, holds_state) {
        IdentityVerdict::Bound => {
            tx.commit().await?;
            return Ok(());
        }
        IdentityVerdict::Refused => return Err(StoreError::ItemIdentityMigrationRequired),
        IdentityVerdict::Adopt => {}
    }
    let digest = digest.expect("the none/none identity state returned above");
    tx.execute(
        "UPDATE adapter_job_state SET item_identity_digest = $2 WHERE job_id = $1",
        &[&job_id, &digest.as_slice()],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// What the item-identity fence decides for one stored binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IdentityVerdict {
    /// The stored binding already equals the job's, or neither exists.
    Bound,
    /// An unbound legacy state with no cursor and no items adopts it.
    Adopt,
    /// A different binding, or unbound state that already holds a cursor or
    /// items, needs the operator's explicit rebind.
    Refused,
}

/// Whether an unbound state already holds a cursor or items. Only that case
/// reads the item table, so a bound job pays no per-pass count.
async fn unbound_state_present(
    client: &impl GenericClient,
    job_id: &str,
    stored: Option<&[u8]>,
    digest: Option<&[u8; 32]>,
    position: &Option<Value>,
) -> Result<bool, StoreError> {
    if stored.is_some() || digest.is_none() {
        return Ok(false);
    }
    if position.is_some() {
        return Ok(true);
    }
    let exists: bool = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM adapter_job_items WHERE job_id = $1)",
            &[&job_id],
        )
        .await?
        .get(0);
    Ok(exists)
}

fn identity_verdict(
    stored: Option<&[u8]>,
    digest: Option<&[u8; 32]>,
    holds_state: bool,
) -> IdentityVerdict {
    match (stored, digest) {
        (Some(stored), Some(digest)) if stored == digest.as_slice() => IdentityVerdict::Bound,
        (Some(_), _) => IdentityVerdict::Refused,
        (None, None) => IdentityVerdict::Bound,
        (None, Some(_)) if holds_state => IdentityVerdict::Refused,
        (None, Some(_)) => IdentityVerdict::Adopt,
    }
}

/// Apply the item-identity fence without writing, for the dry run: the same
/// verdict a real pass would reach, so a preview never looks clean over a
/// state the next real pass refuses. A job with no state row yet has no
/// binding to disagree with.
///
/// # Errors
///
/// [`StoreError::ItemIdentityMigrationRequired`] when a real pass would stop
/// at the fence; a failed query refuses.
pub async fn check_item_identity(
    client: &impl GenericClient,
    job_id: &str,
    digest: Option<&[u8; 32]>,
) -> Result<(), StoreError> {
    let Some(state) = client
        .query_opt(
            "SELECT item_identity_digest, position FROM adapter_job_state WHERE job_id = $1",
            &[&job_id],
        )
        .await?
    else {
        return Ok(());
    };
    let stored: Option<Vec<u8>> = state.get(0);
    let position: Option<Value> = state.get(1);
    let holds_state =
        unbound_state_present(client, job_id, stored.as_deref(), digest, &position).await?;
    match identity_verdict(stored.as_deref(), digest, holds_state) {
        IdentityVerdict::Refused => Err(StoreError::ItemIdentityMigrationRequired),
        IdentityVerdict::Bound | IdentityVerdict::Adopt => Ok(()),
    }
}

/// The outcome of an explicit item-identity rebind.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityRebind {
    /// False when the stored binding already equalled the job's.
    pub changed: bool,
    /// The item rows the job holds; a rebind never rewrites or removes them.
    pub items_kept: i64,
}

/// Move the stored item-identity binding to the job as it is authored now.
/// This is the operator's explicit acceptance after an intended `keyPointer`
/// or CSV change: the existing item rows keep the keys they were stored under
/// and are not rewritten. The job's lease must be free, so no pass is running
/// under the old identity.
///
/// # Errors
///
/// [`StoreError::PostureMismatch`] when the recorded posture differs,
/// [`StoreError::LeaseHeld`] while a pass holds the lease, or a query error.
pub async fn rebind_item_identity(
    client: &mut Object,
    job_id: &str,
    digest: Option<&[u8; 32]>,
    posture: registry_platform_config::Posture,
) -> Result<IdentityRebind, StoreError> {
    let tx = client.transaction().await?;
    let state = tx
        .query_opt(
            "SELECT item_identity_digest, (lease_expires IS NOT NULL AND lease_expires > now()), \
             last_pass_posture FROM adapter_job_state WHERE job_id = $1 FOR UPDATE",
            &[&job_id],
        )
        .await?;
    let items_kept: i64 = tx
        .query_one(
            "SELECT count(*) FROM adapter_job_items WHERE job_id = $1",
            &[&job_id],
        )
        .await?
        .get(0);
    let Some(state) = state else {
        // A job that never ran has nothing to rebind; the first pass binds it.
        tx.commit().await?;
        return Ok(IdentityRebind {
            changed: false,
            items_kept,
        });
    };
    check_recorded_posture(parse_recorded_posture(state.get(2))?, posture)?;
    let leased: bool = state.get(1);
    if leased {
        return Err(StoreError::LeaseHeld);
    }
    let stored: Option<Vec<u8>> = state.get(0);
    let wanted = digest.map(<[u8; 32]>::as_slice);
    if stored.as_deref() == wanted {
        tx.commit().await?;
        return Ok(IdentityRebind {
            changed: false,
            items_kept,
        });
    }
    tx.execute(
        "UPDATE adapter_job_state SET item_identity_digest = $2 WHERE job_id = $1",
        &[&job_id, &wanted],
    )
    .await?;
    tx.commit().await?;
    Ok(IdentityRebind {
        changed: true,
        items_kept,
    })
}

/// The job state row, everything the pass, the schedule, and the
/// operator surface read.
#[derive(Clone, Debug, Default)]
pub struct JobStateRow {
    /// The opaque page cursor; absent at a finite end or before the
    /// first settled pass.
    pub position: Option<Value>,
    /// The projection digest the last pass ran under.
    pub projection_digest: Option<String>,
    /// When the lease expires; a held lease refuses a new pass.
    pub lease_expires: Option<SystemTime>,
    /// When the last pass ran.
    pub last_pass_at: Option<SystemTime>,
    /// The declaration recorded when a pass acquires its lease.
    pub last_pass_posture: Option<registry_platform_config::Posture>,
    /// Why the last pass stopped, value-free.
    pub last_pass_stop: Option<String>,
    /// When the last rescan pass ran.
    pub last_rescan_at: Option<SystemTime>,
    /// Whether a rescan traversal is between its first page and its
    /// end.
    pub rescan_active: bool,
    /// Consecutive completed passes that read no items.
    pub idle_streak: i64,
    /// Consecutive passes that stopped before the page settled.
    pub error_streak: i64,
}

/// Read the job's state row, absent before the job's first write.
///
/// # Errors
///
/// A failed read refuses.
pub async fn read_state(
    client: &impl GenericClient,
    job_id: &str,
) -> Result<Option<JobStateRow>, StoreError> {
    let row = client
        .query_opt(
            "SELECT position, projection_digest, lease_expires, last_pass_at, last_pass_stop, \
             last_rescan_at, rescan_active, idle_streak, error_streak, last_pass_posture \
             FROM adapter_job_state WHERE job_id = $1",
            &[&job_id],
        )
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let last_pass_posture = parse_recorded_posture(row.get(9))?;
    Ok(Some(JobStateRow {
        position: row.get(0),
        projection_digest: row.get(1),
        lease_expires: row.get(2),
        last_pass_at: row.get(3),
        last_pass_stop: row.get(4),
        last_rescan_at: row.get(5),
        rescan_active: row.get(6),
        idle_streak: row.get(7),
        error_streak: row.get(8),
        last_pass_posture,
    }))
}

pub const POSTURE_MISMATCH: &str = "adapter.job.posture-mismatch";
pub const POSTURE_RECOVERY: &str =
    "Use the recorded posture, or use a fresh store when changing the deployment posture. Run adapter-job status to see both postures.";

fn parse_recorded_posture(
    raw: Option<&str>,
) -> Result<Option<registry_platform_config::Posture>, StoreError> {
    raw.map(|value| {
        registry_platform_config::Posture::parse(value).ok_or(StoreError::InvalidRecordedPosture)
    })
    .transpose()
}

fn check_recorded_posture(
    recorded: Option<registry_platform_config::Posture>,
    declared: registry_platform_config::Posture,
) -> Result<(), StoreError> {
    if let Some(recorded) = recorded.filter(|recorded| *recorded != declared) {
        return Err(StoreError::PostureMismatch { recorded });
    }
    Ok(())
}

impl JobStateRow {
    pub fn check_posture(
        &self,
        posture: registry_platform_config::Posture,
    ) -> Result<(), StoreError> {
        check_recorded_posture(self.last_pass_posture, posture)
    }
}

/// Check the recorded posture without writing. The lease and rescan writes
/// also enforce it in their own update predicates.
pub async fn check_posture(
    client: &impl GenericClient,
    job_id: &str,
    posture: registry_platform_config::Posture,
) -> Result<(), StoreError> {
    read_state(client, job_id)
        .await?
        .unwrap_or_default()
        .check_posture(posture)
}

/// The state one pass leases: the fencing token the lease wrote, and
/// the row's position and rescan marker read atomically with the grant,
/// so the pass can never act on a position a competing pass replaced.
pub struct LeasedState {
    /// The lease epoch this grant took; every fenced write must still
    /// name it. A renewal extends the expiry without moving the epoch,
    /// and the next grant's epoch invalidates this one.
    pub token: i64,
    /// The opaque page cursor the lease came with.
    pub position: Option<Value>,
    /// Whether a rescan traversal is between its first page and its
    /// end.
    pub rescan_active: bool,
}

/// Take the job's pass lease under the database clock: one pass at a
/// time per job. The lease refuses while another pass's lease is live
/// and grants when it is free, expired, or absent. The grant returns
/// the row's own state, read in the same statement that wrote the
/// lease, so the pass reads no position but its own.
///
/// # Errors
///
/// [`StoreError::PostureMismatch`] when the recorded posture differs,
/// or a failed write. A held lease returns `None`.
pub async fn take_lease(
    client: &impl GenericClient,
    job_id: &str,
    ttl: Duration,
    posture: registry_platform_config::Posture,
) -> Result<Option<LeasedState>, StoreError> {
    // make_interval's secs member is double precision.
    let ttl = ttl.as_secs().min(i64::MAX as u64) as f64;
    let granted = client
        .query_opt(
            "UPDATE adapter_job_state SET lease_epoch = lease_epoch + 1, \
             lease_expires = now() + make_interval(secs => $2), last_pass_posture = $3 \
             WHERE job_id = $1 AND (lease_expires IS NULL OR lease_expires <= now()) \
             AND (last_pass_posture IS NULL OR last_pass_posture = $3) \
             RETURNING lease_epoch, position, rescan_active",
            &[&job_id, &ttl, &posture.as_str()],
        )
        .await?;
    if granted.is_none() {
        check_posture(client, job_id, posture).await?;
    }
    Ok(granted.map(|row| LeasedState {
        token: row.get(0),
        position: row.get(1),
        rescan_active: row.get(2),
    }))
}

/// Re-assert and renew the pass's lease: the write every fenced store
/// call begins with, so a delivery that outlived the lease, or a lease
/// another pass replaced, refuses before any state moves.
///
/// # Errors
///
/// [`StoreError::LeaseLost`] when the token no longer names the held
/// lease; a failed write refuses.
pub async fn renew_lease(
    client: &impl GenericClient,
    job_id: &str,
    token: i64,
    ttl: Duration,
) -> Result<(), StoreError> {
    let ttl = ttl.as_secs().min(i64::MAX as u64) as f64;
    let renewed = client
        .execute(RENEW_LEASE_SQL, &[&job_id, &token, &ttl])
        .await?;
    if renewed != 1 {
        return Err(StoreError::LeaseLost);
    }
    Ok(())
}

/// Bring the state row's projection digest to the job's current one, so
/// a projection edit is visible in status. The items re-flag through
/// their own digests: a new projection digests differently.
///
/// # Errors
///
/// A failed write refuses.
pub async fn sync_projection_digest(
    client: &impl GenericClient,
    job_id: &str,
    digest: &str,
) -> Result<(), StoreError> {
    client
        .execute(
            "UPDATE adapter_job_state SET projection_digest = $2 WHERE job_id = $1",
            &[&job_id, &digest],
        )
        .await?;
    Ok(())
}

/// Where a settled pass leaves the rescan traversal it ran in. The pass
/// decides, because only it knows the source's scan: a finite scan ends
/// where its cursor clears, and an ongoing scan, which holds its place
/// at the tail with a cursor on every page, ends at its first empty page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RescanProgress {
    /// The pass ran in no rescan traversal.
    None,
    /// The traversal has pages left; the marker holds.
    Continues,
    /// The traversal reached its end; the marker clears and the
    /// source's declared delay starts.
    Ended,
}

/// The process declaration and time recorded when a pass settles.
pub struct PassFinished {
    pub at: SystemTime,
    pub posture: registry_platform_config::Posture,
}

/// Settle a completed pass: save the page's next cursor, or clear the
/// position at a finite end, stamp the pass, count the pass into the
/// schedule streaks, and release the lease. A rescan pass that ends its
/// traversal stamps its completion, which starts the source's declared
/// delay.
///
/// # Errors
///
/// A position over the engine's cursor bound refuses under
/// [`StoreError::PositionBound`]; a lost lease or a failed write
/// refuses.
pub async fn complete_pass(
    client: &impl GenericClient,
    job_id: &str,
    token: i64,
    position: Option<&Value>,
    idle: bool,
    rescan: RescanProgress,
    finished: PassFinished,
) -> Result<(), StoreError> {
    // A rescan traversal stays in progress while pages remain: the
    // marker clears and the delay clock starts only at its end.
    // The two outcomes are computed here, not in the statement: a
    // parameter that only answers IS NULL carries no type of its own.
    // The engine bounds a cursor by its compact serialization; the jsonb
    // text form PostgreSQL renders is longer, so the bound is checked
    // here rather than in the table.
    if let Some(position) = position {
        let bytes = serde_json::to_vec(position)
            .map_err(|error| StoreError::Pool(format!("the position does not serialize: {error}")))?
            .len();
        if bytes > registry_adapter_core::MAXIMUM_NEXT_BYTES {
            return Err(StoreError::PositionBound {
                bytes,
                maximum: registry_adapter_core::MAXIMUM_NEXT_BYTES,
            });
        }
    }
    let rescan_finished = rescan == RescanProgress::Ended;
    let rescan_continues = rescan == RescanProgress::Continues;
    let settled = client
        .execute(
            "UPDATE adapter_job_state SET \
             position = $2, last_pass_at = $3, last_pass_stop = NULL, lease_expires = NULL, \
             last_rescan_at = CASE WHEN $4 THEN $3 ELSE last_rescan_at END, \
             rescan_active = $5, \
             idle_streak = CASE WHEN $6 THEN idle_streak + 1 ELSE 0 END, \
             error_streak = 0, last_pass_posture = $8 \
             WHERE job_id = $1 AND lease_epoch = $7",
            &[
                &job_id,
                &position,
                &finished.at,
                &rescan_finished,
                &rescan_continues,
                &idle,
                &token,
                &finished.posture.as_str(),
            ],
        )
        .await?;
    if settled != 1 {
        return Err(StoreError::LeaseLost);
    }
    Ok(())
}

/// Record why a pass stopped and release the lease. The position is
/// untouched: a stopped pass leaves the source exactly where the last
/// settled pass left it.
///
/// # Errors
///
/// A failed write refuses.
pub async fn stop_pass(
    client: &impl GenericClient,
    job_id: &str,
    token: i64,
    stop_code: &str,
    finished: PassFinished,
) -> Result<(), StoreError> {
    let stopped = client
        .execute(
            "UPDATE adapter_job_state SET \
             last_pass_at = $3, last_pass_stop = $4, lease_expires = NULL, \
             error_streak = error_streak + 1, idle_streak = 0, last_pass_posture = $5 \
             WHERE job_id = $1 AND lease_epoch = $2",
            &[
                &job_id,
                &token,
                &finished.at,
                &stop_code,
                &finished.posture.as_str(),
            ],
        )
        .await?;
    if stopped != 1 {
        return Err(StoreError::LeaseLost);
    }
    Ok(())
}

/// Mark a rescan due now, so the next pass starts a new traversal from
/// the first page regardless of the declared delay. An active traversal
/// is abandoned only through this explicit operator action, and never
/// under a pass that holds the lease: that pass saves its own position.
///
/// # Errors
///
/// [`StoreError::PostureMismatch`] when the recorded posture differs,
/// [`StoreError::LeaseHeld`] while a pass holds the lease or when no state row
/// exists, or a failed write.
pub async fn mark_rescan_due(
    client: &impl GenericClient,
    job_id: &str,
    posture: registry_platform_config::Posture,
) -> Result<(), StoreError> {
    let marked = client
        .execute(
            "UPDATE adapter_job_state SET last_rescan_at = NULL, rescan_active = false \
             WHERE job_id = $1 AND (lease_expires IS NULL OR lease_expires <= now()) \
             AND (last_pass_posture IS NULL OR last_pass_posture = $2)",
            &[&job_id, &posture.as_str()],
        )
        .await?;
    if marked != 1 {
        check_posture(client, job_id, posture).await?;
        return Err(StoreError::LeaseHeld);
    }
    Ok(())
}

/// The status read: how many items sit in each status, and how the
/// refusals distribute over the destinations' codes.
#[derive(Clone, Debug, Default)]
pub struct StatusCounts {
    /// Rows whose hand-off answer is not yet recorded.
    pub pending: u64,
    /// Rows the destination accepted.
    pub acknowledged: u64,
    /// Rows the destination refused.
    pub refused: u64,
    /// Rows waiting for an operator without another automatic attempt.
    pub held: u64,
    /// Refused rows by the destination's own code.
    pub refusals_by_code: BTreeMap<String, u64>,
    /// Held rows by their value-free reason code.
    pub holds_by_code: BTreeMap<String, u64>,
    /// The keys of the oldest pending rows, at most [`PENDING_KEYS_SHOWN`]:
    /// the rows a stopped pass keeps retrying first.
    pub pending_keys: Vec<String>,
}

/// How many pending keys status names.
pub const PENDING_KEYS_SHOWN: i64 = 5;

/// Count the job's items by status alone: the four totals, with the
/// per-code and pending-key members left empty.
///
/// # Errors
///
/// A failed read refuses.
pub async fn item_status_counts(
    client: &impl GenericClient,
    job_id: &str,
) -> Result<StatusCounts, StoreError> {
    let mut counts = StatusCounts::default();
    for row in client
        .query(
            "SELECT status, count(*) FROM adapter_job_items WHERE job_id = $1 GROUP BY status",
            &[&job_id],
        )
        .await?
    {
        let count: i64 = row.get(1);
        match ItemStatus::from_str(row.get(0)) {
            Some(ItemStatus::Pending) => counts.pending = count.max(0) as u64,
            Some(ItemStatus::Acknowledged) => counts.acknowledged = count.max(0) as u64,
            Some(ItemStatus::Refused) => counts.refused = count.max(0) as u64,
            Some(ItemStatus::Held) => counts.held = count.max(0) as u64,
            None => {}
        }
    }
    Ok(counts)
}

/// Count the job's items by status and refusal code.
///
/// # Errors
///
/// A failed read refuses.
pub async fn item_counts(
    client: &impl GenericClient,
    job_id: &str,
) -> Result<StatusCounts, StoreError> {
    let mut counts = item_status_counts(client, job_id).await?;
    for row in client
        .query(
            "SELECT code, count(*) FROM adapter_job_items \
             WHERE job_id = $1 AND status = 'held' AND code IS NOT NULL GROUP BY code",
            &[&job_id],
        )
        .await?
    {
        let code: String = row.get(0);
        let count: i64 = row.get(1);
        counts.holds_by_code.insert(code, count.max(0) as u64);
    }
    for row in client
        .query(
            "SELECT code, count(*) FROM adapter_job_items \
             WHERE job_id = $1 AND status = 'refused' AND code IS NOT NULL GROUP BY code",
            &[&job_id],
        )
        .await?
    {
        let code: String = row.get(0);
        let count: i64 = row.get(1);
        counts.refusals_by_code.insert(code, count.max(0) as u64);
    }
    counts.pending_keys = client
        .query(
            "SELECT item_key FROM adapter_job_items \
             WHERE job_id = $1 AND status = 'pending' ORDER BY sequence, item_key LIMIT $2",
            &[&job_id, &PENDING_KEYS_SHOWN],
        )
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect();
    Ok(counts)
}

/// Pending direct-BReg receipts close to, or already past, the job's
/// declared receipt horizon. The warning window is the last day of the
/// horizon and carries counts only, never item identity.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReceiptHorizonCounts {
    pub nearing: u64,
    pub expired: u64,
}

/// Count pending rows in the last day before the receipt horizon and rows
/// already past it. BReg's receipt belongs to the current sequence's command
/// key, so the horizon counts from the sequence's event time, not the key's
/// first sighting.
pub async fn receipt_horizon_counts(
    client: &impl GenericClient,
    job_id: &str,
    now: SystemTime,
    retention_days: u16,
) -> Result<ReceiptHorizonCounts, StoreError> {
    let horizon = Duration::from_secs(u64::from(retention_days) * 86_400);
    let warning_age = horizon.saturating_sub(Duration::from_secs(86_400));
    let warning_before = now
        .checked_sub(warning_age)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let expired_before = now.checked_sub(horizon).unwrap_or(SystemTime::UNIX_EPOCH);
    let row = client
        .query_one(
            "SELECT \
             count(*) FILTER (WHERE event_time <= $3 AND event_time > $2), \
             count(*) FILTER (WHERE event_time <= $2) \
             FROM adapter_job_items WHERE job_id = $1 AND status = 'pending'",
            &[&job_id, &expired_before, &warning_before],
        )
        .await?;
    let nearing: i64 = row.get(0);
    let expired: i64 = row.get(1);
    Ok(ReceiptHorizonCounts {
        nearing: nearing.max(0) as u64,
        expired: expired.max(0) as u64,
    })
}

/// Read one item's row for the operator's inspect surface.
///
/// # Errors
///
/// A failed read refuses.
pub async fn inspect_item(
    client: &impl GenericClient,
    job_id: &str,
    key: &str,
) -> Result<Option<ItemRecord>, StoreError> {
    let row = client
        .query_opt(
            "SELECT item_key, last_digest, sequence, status, code, run_id, prior_run_id, \
             admitted_before, first_seen, last_seen \
             FROM adapter_job_items WHERE job_id = $1 AND item_key = $2",
            &[&job_id, &key],
        )
        .await?;
    Ok(row.map(|row| ItemRecord {
        key: row.get(0),
        last_digest: row.get(1),
        sequence: row.get(2),
        status: ItemStatus::from_str(row.get(3)).expect("the status check admits four values"),
        code: row.get(4),
        run_id: row.get(5),
        prior_run_id: row.get(6),
        admitted_before: row.get(7),
        first_seen: row.get(8),
        last_seen: row.get(9),
    }))
}

/// PostgreSQL `timestamptz` keeps microseconds, so a staged time is cut to
/// that precision before it is written or handed off. A re-delivery read
/// back from the row then carries the same event time the first hand-off
/// did, on hosts whose clock has finer resolution.
fn storage_time(time: SystemTime) -> SystemTime {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => time - Duration::from_nanos(u64::from(since.subsec_nanos() % 1_000)),
        Err(_) => time,
    }
}

#[cfg(test)]
mod identity_tests {
    use super::{identity_verdict, IdentityVerdict};

    const OLD: [u8; 32] = [1; 32];
    const NEW: [u8; 32] = [2; 32];

    #[test]
    fn the_fence_binds_equal_or_absent_identity_and_refuses_change() {
        let stored = OLD.as_slice();
        assert_eq!(
            identity_verdict(Some(stored), Some(&OLD), false),
            IdentityVerdict::Bound
        );
        assert_eq!(
            identity_verdict(Some(stored), Some(&NEW), false),
            IdentityVerdict::Refused,
            "a changed identity needs the explicit rebind"
        );
        assert_eq!(
            identity_verdict(Some(stored), None, false),
            IdentityVerdict::Refused
        );
        assert_eq!(identity_verdict(None, None, true), IdentityVerdict::Bound);
        assert_eq!(
            identity_verdict(None, Some(&NEW), false),
            IdentityVerdict::Adopt,
            "an empty legacy state adopts the identity"
        );
        assert_eq!(
            identity_verdict(None, Some(&NEW), true),
            IdentityVerdict::Refused,
            "a legacy state with items needs the explicit rebind"
        );
    }
}

#[cfg(test)]
mod storage_time_tests {
    use super::storage_time;
    use std::time::{Duration, SystemTime};

    #[test]
    fn a_staged_time_keeps_only_the_microseconds_postgresql_stores() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_696_979);
        assert_eq!(
            storage_time(base + Duration::from_nanos(56_268_933)),
            base + Duration::from_micros(56_268)
        );
        let exact = base + Duration::from_micros(56_268);
        assert_eq!(storage_time(exact), exact);
    }
}

#[cfg(test)]
mod driver_config_tests {
    use super::*;

    #[test]
    fn verify_full_reaches_the_verified_tls_pool() {
        let config: JobStoreConfig = serde_json::from_value(serde_json::json!({
            "runtimeUrlRef": "secret:env/JOB_STORE_URL",
        }))
        .unwrap();
        let (postgres, tls) = driver_config(
            &config,
            "postgresql://app@db.example/registry?sslmode=verify-full",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &|_| panic!("TLS retains the name for certificate verification"),
        )
        .unwrap();
        assert!(tls);
        assert_eq!(
            postgres.get_ssl_mode(),
            tokio_postgres::config::SslMode::Require
        );
        assert_eq!(postgres.get_keepalives_idle(), Duration::from_secs(15));
        assert_eq!(
            postgres.get_keepalives_interval(),
            Some(Duration::from_secs(5))
        );
        assert_eq!(postgres.get_keepalives_retries(), Some(3));
        assert_eq!(
            postgres.get_tcp_user_timeout(),
            Some(&Duration::from_secs(30))
        );
    }

    #[test]
    fn a_loopback_name_reaches_the_pool_as_numeric_loopback_addresses() {
        // A fixed answer, so the test needs no particular `localhost` mapping
        // on the machine that runs it.
        let fixed = |name: &str| -> std::io::Result<Vec<std::net::IpAddr>> {
            assert_eq!(name, "localhost");
            Ok(vec![
                std::net::IpAddr::from([127, 0, 0, 9]),
                std::net::Ipv6Addr::LOCALHOST.into(),
            ])
        };
        let config: JobStoreConfig = serde_json::from_value(serde_json::json!({
            "runtimeUrlRef": "secret:env/JOB_STORE_URL",
            "transport": "loopback-plaintext",
        }))
        .unwrap();
        let (postgres, verified_tls) = driver_config(
            &config,
            "postgresql://app@localhost:5433/adapter_job",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &fixed,
        )
        .unwrap();
        assert!(!verified_tls);
        assert!(postgres.get_hosts().is_empty());
        assert_eq!(
            postgres.get_hostaddrs(),
            &[
                std::net::IpAddr::from([127, 0, 0, 9]),
                std::net::Ipv6Addr::LOCALHOST.into(),
            ]
        );
        assert!(postgres.get_ports().iter().all(|port| *port == 5433));
    }
}

#[cfg(test)]
mod prefetch_decision_tests {
    use super::*;

    fn prior_with(status: ItemStatus, digest: &str) -> PriorRow {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_696_979);
        PriorRow {
            last_digest: digest.to_owned(),
            sequence: 2,
            status,
            run_id: Some("run-2".to_owned()),
            prior_run_id: Some("run-1".to_owned()),
            admitted_before: true,
            revision_possibly_admitted: false,
            first_seen: base,
            event_time: base,
            delivery_attempt: 1,
            unbound_plan: None,
        }
    }

    #[test]
    fn prefetched_skip_and_deliver_decisions_match_status_and_rescan_rules() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_697_000);
        let same = "sha256:aaaa";
        let changed = "sha256:bbbb";

        // Missing row always stages as new, never skips.
        assert_eq!(decide(None, same, false), Decision::DeliverNew);
        assert_eq!(decide(None, same, true), Decision::DeliverNew);
        assert_eq!(
            peek_from_prior(None, "k1", same, false, now, None)
                .unwrap()
                .unwrap()
                .classification,
            StagedClassification::New
        );

        // Unchanged acknowledged or held rows skip in both normal passes and rescans.
        for status in [ItemStatus::Acknowledged, ItemStatus::Held] {
            let row = prior_with(status, same);
            assert_eq!(decide(Some(&row), same, false), Decision::Skip);
            assert_eq!(decide(Some(&row), same, true), Decision::Skip);
            assert!(peek_from_prior(Some(&row), "k1", same, false, now, None)
                .unwrap()
                .is_none());
            assert!(peek_from_prior(Some(&row), "k1", same, true, now, None)
                .unwrap()
                .is_none());
            // A changed digest always delivers.
            assert_eq!(decide(Some(&row), changed, false), Decision::DeliverChanged);
            assert_eq!(
                peek_from_prior(Some(&row), "k1", changed, false, now, None)
                    .unwrap()
                    .unwrap()
                    .classification,
                StagedClassification::Changed
            );
        }

        // Unchanged refused skips on normal pass, redelivers on rescan.
        let refused = prior_with(ItemStatus::Refused, same);
        assert_eq!(decide(Some(&refused), same, false), Decision::Skip);
        assert!(
            peek_from_prior(Some(&refused), "k1", same, false, now, None)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            decide(Some(&refused), same, true),
            Decision::DeliverRedelivery
        );
        assert_eq!(
            peek_from_prior(Some(&refused), "k1", same, true, now, None)
                .unwrap()
                .unwrap()
                .classification,
            StagedClassification::Redelivered
        );

        // Unchanged pending never skips (neither normal pass nor rescan).
        let pending = prior_with(ItemStatus::Pending, same);
        assert_eq!(
            decide(Some(&pending), same, false),
            Decision::DeliverRedelivery
        );
        assert_eq!(
            decide(Some(&pending), same, true),
            Decision::DeliverRedelivery
        );
        let preview = peek_from_prior(Some(&pending), "k1", same, false, now, None)
            .unwrap()
            .unwrap();
        assert_eq!(preview.classification, StagedClassification::Redelivered);
        assert!(preview.receipt_uncertain);
    }

    #[test]
    fn a_dry_run_recognises_only_its_own_unbound_plan() {
        let mut pending = prior_with(ItemStatus::Pending, "same");
        pending.unbound_plan = Some(vec![1; 32]);
        for (marker, uncertain) in [(Some([1; 32]), false), (Some([2; 32]), true), (None, true)] {
            let preview = peek_from_prior(
                Some(&pending),
                "k1",
                "same",
                false,
                pending.first_seen,
                marker.as_ref(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(preview.receipt_uncertain, uncertain);
            assert!(pending.redelivery_fenced());
        }
    }
}
