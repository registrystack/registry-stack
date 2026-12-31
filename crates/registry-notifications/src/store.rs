// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL store: connections, the versioned schema, and readiness.
//!
//! The runtime reaches PostgreSQL through two credentials. `notificationsctl
//! apply` uses the migration URL for the atomic schema and activation change;
//! the runtime URL serves requests and never changes the schema. Migrations
//! are serialized on one transaction advisory lock, so two operators started
//! together apply each version once and both succeed.
//!
//! The shared activation ledger records each package and database identity.
//! `notificationsctl apply` owns migrations and activation in one transaction;
//! the runtime only reads the resulting schema and activation state.

use registry_platform_config::{
    DatabasePoolConfig, DatabaseTransport, DatabaseTransportError, DevelopmentWitness,
};
use std::time::Duration;

use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use registry_platform_config::SecretResolver;
use registry_platform_metrics::{
    sample_error_class, ScrapeDeadline, CLASS_NO_TIME_LEFT, CLASS_POOL,
};
use thiserror::Error;
use tokio_postgres::Config as PgConfig;

use crate::config::{describe_secret_failure, DatabaseConfig};

/// The error class of a driver error: never its text, which can carry query
/// text or row data.
fn database_error_class(error: &tokio_postgres::Error) -> String {
    sample_error_class(
        error.code().map(tokio_postgres::error::SqlState::code),
        error.is_closed(),
    )
}

const NOTIFICATIONS_MIGRATION: &str = include_str!("../migrations/0100_messaging.sql");
const DISPATCH_LEASE_EXPIRY_MIGRATION: &str =
    include_str!("../migrations/0101_dispatch_lease_expiry.sql");
const ACTIVATION_POSTURE_MIGRATION: &str =
    include_str!("../migrations/0102_activation_posture.sql");
const UNERASED_PAYLOAD_INDEX_MIGRATION: &str =
    include_str!("../migrations/0103_unerased_payload_index.sql");
const IDEMPOTENCY_KEY_LENGTH_MIGRATION: &str =
    include_str!("../migrations/0104_idempotency_key_length.sql");
const MESSAGE_PREVENTION_MIGRATION: &str =
    include_str!("../migrations/0105_message_prevention.sql");
const RECIPIENT_LIMIT_MIGRATION: &str = include_str!("../migrations/0106_recipient_limit.sql");

/// Every schema version, in the order it is applied. Readiness requires the
/// applied set to be exactly this list. The 1.0 baseline is version
/// [`BASELINE_SCHEMA_VERSION`], above every version a pre-1.0 release
/// applied; each later migration takes the next number.
pub(crate) const MIGRATIONS: [(i64, &str); 7] = [
    (100, NOTIFICATIONS_MIGRATION),
    (101, DISPATCH_LEASE_EXPIRY_MIGRATION),
    (102, ACTIVATION_POSTURE_MIGRATION),
    (103, UNERASED_PAYLOAD_INDEX_MIGRATION),
    (104, IDEMPOTENCY_KEY_LENGTH_MIGRATION),
    (105, MESSAGE_PREVENTION_MIGRATION),
    (106, RECIPIENT_LIMIT_MIGRATION),
];
/// The 1.0 baseline schema version. A ledger holding any version below it
/// was left by a pre-1.0 release, which this release refuses by name.
const BASELINE_SCHEMA_VERSION: i64 = 100;
const _: () = assert!(
    versions_start_at_baseline_and_increase(&MIGRATIONS),
    "Notifications migrations must start at BASELINE_SCHEMA_VERSION and strictly increase"
);

const fn versions_start_at_baseline_and_increase(migrations: &[(i64, &str)]) -> bool {
    if migrations.is_empty() || migrations[0].0 != BASELINE_SCHEMA_VERSION {
        return false;
    }
    let mut index = 1;
    while index < migrations.len() {
        if migrations[index].0 <= migrations[index - 1].0 {
            return false;
        }
        index += 1;
    }
    true
}

/// The named refusal for a ledger a pre-1.0 release left: any version below
/// the 1.0 baseline. It is taken before any pending or newer check.
pub(crate) fn pre_1_0_schema_refusal(applied: &[i64]) -> Option<StoreError> {
    applied
        .iter()
        .any(|version| *version < BASELINE_SCHEMA_VERSION)
        .then(|| StoreError::Pre1_0Schema {
            versions: applied.to_vec(),
        })
}

/// Shared advisory-lock key for schema migration and package activation. Its
/// ASCII bytes spell "messagin".
pub(crate) const MIGRATION_LOCK_KEY: i64 = 0x6d65_7373_6167_696e;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error(transparent)]
    DatabaseTransport(#[from] DatabaseTransportError),
    #[error("PostgreSQL 17 or newer is required; upgrade the database server before activating or serving a package")]
    UnsupportedPostgres,
    #[error("the Notifications database configuration is invalid")]
    Configuration,
    #[error("the Notifications database secret could not be resolved: {0}")]
    SecretConfiguration(String),
    #[error("the Notifications database schema is not the version this runtime expects")]
    SchemaVersion,
    #[error("the Notifications runtime role cannot read the activation ledger; run `notificationsctl apply --runtime-config FILE` with the migration credential to restore runtime grants, then rerun `notificationsctl plan --runtime-config FILE`")]
    LedgerUnreadable,
    #[error(
        "the Notifications database uses a pre-1.0 schema (versions {}); this release supports fresh installs only. Create a fresh database and apply the package",
        schema_versions(versions)
    )]
    Pre1_0Schema { versions: Vec<i64> },
    #[cfg(feature = "postgres-test")]
    #[error("the Notifications migration lock was not held when it was released")]
    MigrationLock,
    // Both carry the driver's own account of what went wrong. Neither the
    // pool nor the driver repeats the connection string in its message, so
    // naming the cause costs no credential.
    #[error("the Notifications query failed: {0}")]
    Query(#[from] tokio_postgres::Error),
    #[error("the Notifications database connection could not be established: {0}")]
    Pool(#[from] deadpool_postgres::PoolError),
}

/// The dispatch jobs waiting in each state work waits in.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DispatchDepth {
    pub pending: i64,
    pub leased: i64,
    pub unknown: i64,
}

/// The most connections a migration, operator-tool, or retention pool
/// opens. Each runs one transaction at a time; the margin covers a
/// readiness check beside it.
const SMALL_POOL_MAX_SIZE: usize = 4;

/// What a pool serves, which decides its size and session settings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PoolRole {
    /// The runtime's bounded request pool: requests, the dispatch worker,
    /// readiness, and metrics. Its sessions carry the runtime statement
    /// and idle-in-transaction timeouts.
    Requests { maximum_connections: usize },
    /// A migration, activation, operator-tool, or retention pool. Its
    /// sessions carry no statement timeout: each transaction sets what it
    /// needs with `SET LOCAL`.
    Small,
}

impl PoolRole {
    fn max_size(self) -> usize {
        match self {
            Self::Requests {
                maximum_connections,
            } => maximum_connections,
            Self::Small => SMALL_POOL_MAX_SIZE,
        }
    }
}

#[derive(Clone)]
pub struct PostgresStore {
    pool: Pool,
}

impl std::fmt::Debug for PostgresStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PostgresStore")
            .finish_non_exhaustive()
    }
}

impl PostgresStore {
    /// The runtime's bounded request pool, reached with the runtime
    /// credential: at most `pool.maximumConnections` connections (ten when
    /// `pool` is absent), each with the runtime statement and
    /// idle-in-transaction timeouts. The serving runtime's retention sweep
    /// also uses this pool and sets its own per-transaction timeout; operator
    /// tool reads and activation checks use
    /// [`PostgresStore::connect_runtime_maintenance`].
    pub fn connect_runtime(
        config: &DatabaseConfig,
        secrets: &SecretResolver,
        witness: Option<&DevelopmentWitness>,
        pool: Option<&DatabasePoolConfig>,
    ) -> Result<Self, StoreError> {
        Self::connect_reference(
            config,
            secrets,
            witness,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &config.runtime_url_ref,
            PoolRole::Requests {
                maximum_connections: DatabasePoolConfig::effective_maximum_connections(pool),
            },
        )
    }

    /// A small pool reached with the runtime credential, without the
    /// request pool's session timeouts: for operator-tool reads, actions, and
    /// activation checks.
    pub fn connect_runtime_maintenance(
        config: &DatabaseConfig,
        secrets: &SecretResolver,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<Self, StoreError> {
        Self::connect_reference(
            config,
            secrets,
            witness,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &config.runtime_url_ref,
            PoolRole::Small,
        )
    }

    /// A small pool reached with the migration credential, without the
    /// request pool's session timeouts.
    pub fn connect_migration(
        config: &DatabaseConfig,
        secrets: &SecretResolver,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<Self, StoreError> {
        Self::connect_reference(
            config,
            secrets,
            witness,
            registry_platform_config::DatabaseMember::MigrationUrl,
            &config.migration_url_ref,
            PoolRole::Small,
        )
    }

    fn connect_reference(
        config: &DatabaseConfig,
        secrets: &SecretResolver,
        witness: Option<&DevelopmentWitness>,
        member: registry_platform_config::DatabaseMember,
        reference: &str,
        role: PoolRole,
    ) -> Result<Self, StoreError> {
        let protected = secrets.resolve(reference).map_err(|error| {
            StoreError::SecretConfiguration(describe_secret_failure(
                &format!("database.{member}"),
                reference,
                &error,
            ))
        })?;
        let url = std::str::from_utf8(protected.expose_secret())
            .map_err(|_| StoreError::Configuration)?;
        let (postgres, verified_tls) = driver_config(
            config,
            url,
            witness,
            member,
            &registry_platform_config::resolve_database_host,
            role,
        )?;
        let manager_config = ManagerConfig {
            recycling_method: RecyclingMethod::Verified,
        };
        let manager = if verified_tls {
            let connector = tls_connector(config, secrets)?;
            Manager::from_config(postgres, connector, manager_config)
        } else {
            Manager::from_config(postgres, tokio_postgres::NoTls, manager_config)
        };
        let pool = Pool::builder(manager)
            .max_size(role.max_size())
            .wait_timeout(Some(Duration::from_secs(5)))
            .create_timeout(Some(Duration::from_secs(5)))
            .recycle_timeout(Some(Duration::from_secs(5)))
            .runtime(Runtime::Tokio1)
            .build()
            .map_err(|_| StoreError::Configuration)?;
        Ok(Self { pool })
    }

    pub(crate) async fn client(&self) -> Result<deadpool_postgres::Client, StoreError> {
        self.pool.get().await.map_err(StoreError::Pool)
    }

    /// The schema this store's sessions resolve unqualified names in: the
    /// first schema of the connection's `search_path` that exists.
    pub async fn current_schema(&self) -> Result<String, StoreError> {
        let client = self.client().await?;
        let row = client.query_one("SELECT current_schema()", &[]).await?;
        row.try_get::<_, Option<String>>(0)?
            .ok_or(StoreError::Configuration)
    }

    pub async fn current_user(&self) -> Result<String, StoreError> {
        let client = self.client().await?;
        Ok(client
            .query_one("SELECT current_user::text", &[])
            .await?
            .get(0))
    }

    /// Apply every schema version not yet applied, under the migration lock.
    /// Running it again, or twice at once, applies nothing twice.
    #[cfg(feature = "postgres-test")]
    pub async fn migrate(&self) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        client
            .query_one("SELECT pg_advisory_lock($1)", &[&MIGRATION_LOCK_KEY])
            .await?;
        let applied = apply_migrations(&mut client).await;
        let released = client
            .query_one("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK_KEY])
            .await;
        applied?;
        if released?.get::<_, bool>(0) {
            Ok(())
        } else {
            Err(StoreError::MigrationLock)
        }
    }

    /// Whether the store answers and carries exactly the schema versions
    /// this runtime expects.
    pub async fn ready(&self) -> Result<(), StoreError> {
        let client = self.client().await?;
        if registry_platform_activation::unreadable_ledger(&**client, &crate::activation::layout())
            .await
            .map_err(crate::activation::platform_error)?
            .is_some()
        {
            return Err(StoreError::LedgerUnreadable);
        }
        let applied = client
            .query(
                "SELECT version FROM messaging_schema_migrations ORDER BY version",
                &[],
            )
            .await?;
        let current = applied.len() == MIGRATIONS.len()
            && applied
                .iter()
                .zip(MIGRATIONS.iter())
                .all(|(row, (expected, _))| {
                    row.try_get::<_, i64>(0)
                        .is_ok_and(|version| version == *expected)
                });
        let applied_versions = applied
            .iter()
            .filter_map(|row| row.try_get::<_, i64>(0).ok())
            .collect::<Vec<_>>();
        if let Some(refusal) = pre_1_0_schema_refusal(&applied_versions) {
            return Err(refusal);
        }
        current.then_some(()).ok_or(StoreError::SchemaVersion)
    }

    /// How many dispatch jobs wait in each state work waits in. Each count
    /// reads its state's partial index. The read runs in a read-only
    /// transaction whose server-side statement timeout is the time left
    /// before `deadline`, so a slow store cannot hold a scrape open and the
    /// server cancels the query. A failed read returns its error class
    /// alone: never query text, values or rows.
    pub async fn dispatch_depth(&self, deadline: ScrapeDeadline) -> Result<DispatchDepth, String> {
        let mut client = self.client().await.map_err(|_| CLASS_POOL.to_owned())?;
        let transaction = client
            .build_transaction()
            .read_only(true)
            .start()
            .await
            .map_err(|error| database_error_class(&error))?;
        let milliseconds = deadline
            .statement_timeout_milliseconds()
            .ok_or_else(|| CLASS_NO_TIME_LEFT.to_owned())?;
        transaction
            .batch_execute(&format!("SET LOCAL statement_timeout = {milliseconds}"))
            .await
            .map_err(|error| database_error_class(&error))?;
        let row = transaction
            .query_one(
                "SELECT \
                   (SELECT count(*) FROM messaging_dispatch_jobs WHERE state = 'pending'), \
                   (SELECT count(*) FROM messaging_dispatch_jobs WHERE state = 'leased'), \
                   (SELECT count(*) FROM messaging_dispatch_jobs WHERE state = 'unknown')",
                &[],
            )
            .await
            .map_err(|error| database_error_class(&error))?;
        let depth = DispatchDepth {
            pending: row
                .try_get(0)
                .map_err(|error| database_error_class(&error))?,
            leased: row
                .try_get(1)
                .map_err(|error| database_error_class(&error))?,
            unknown: row
                .try_get(2)
                .map_err(|error| database_error_class(&error))?,
        };
        transaction
            .commit()
            .await
            .map_err(|error| database_error_class(&error))?;
        Ok(depth)
    }

    pub async fn active_package_digest(&self) -> Result<Option<String>, StoreError> {
        let client = self.client().await?;
        Ok(client
            .query_opt(
                "SELECT package_digest FROM messaging_activations ORDER BY apply_order DESC LIMIT 1",
                &[],
            )
            .await?
            .map(|row| row.get(0)))
    }
}

#[cfg(feature = "postgres-test")]
async fn apply_migrations(client: &mut deadpool_postgres::Client) -> Result<(), StoreError> {
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS messaging_schema_migrations (\
             version bigint PRIMARY KEY CHECK (version > 0),\
             applied_at timestamptz NOT NULL);",
        )
        .await?;
    let applied = client
        .query(
            "SELECT version FROM messaging_schema_migrations ORDER BY version",
            &[],
        )
        .await?
        .into_iter()
        .map(|row| row.get::<_, i64>(0))
        .collect::<Vec<_>>();
    if let Some(refusal) = pre_1_0_schema_refusal(&applied) {
        return Err(refusal);
    }
    if applied
        .iter()
        .enumerate()
        .any(|(index, version)| MIGRATIONS.get(index).map(|(known, _)| known) != Some(version))
    {
        return Err(StoreError::SchemaVersion);
    }
    for (version, migration) in MIGRATIONS {
        let transaction = client.transaction().await?;
        let applied: bool = transaction
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM messaging_schema_migrations WHERE version=$1)",
                &[&version],
            )
            .await?
            .get(0);
        if !applied {
            transaction
                .batch_execute(registry_platform_postgres::migration_lock_timeout_sql())
                .await?;
            transaction.batch_execute(migration).await?;
            transaction
                .execute(
                    "INSERT INTO messaging_schema_migrations(version,applied_at) \
                     VALUES($1,now()) ON CONFLICT(version) DO NOTHING",
                    &[&version],
                )
                .await?;
        }
        transaction.commit().await?;
    }
    Ok(())
}

pub(crate) async fn migrate_in(
    transaction: &tokio_postgres::Transaction<'_>,
) -> Result<Vec<i64>, StoreError> {
    transaction
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS messaging_schema_migrations (\
             version bigint PRIMARY KEY CHECK (version > 0),\
             applied_at timestamptz NOT NULL);",
        )
        .await?;
    let applied = transaction
        .query(
            "SELECT version FROM messaging_schema_migrations ORDER BY version",
            &[],
        )
        .await?
        .into_iter()
        .map(|row| row.get::<_, i64>(0))
        .collect::<Vec<_>>();
    if let Some(refusal) = pre_1_0_schema_refusal(&applied) {
        return Err(refusal);
    }
    if applied
        .iter()
        .enumerate()
        .any(|(index, version)| MIGRATIONS.get(index).map(|(known, _)| known) != Some(version))
    {
        return Err(StoreError::SchemaVersion);
    }
    let mut added = Vec::new();
    for (version, migration) in MIGRATIONS {
        if applied.contains(&version) {
            continue;
        }
        if added.is_empty() {
            // The caller holds the migration lock, so the timeout bounds
            // only the waits for table locks a running runtime holds.
            transaction
                .batch_execute(registry_platform_postgres::migration_lock_timeout_sql())
                .await?;
        }
        transaction.batch_execute(migration).await?;
        transaction
            .execute(
                "INSERT INTO messaging_schema_migrations(version,applied_at) VALUES($1,now())",
                &[&version],
            )
            .await?;
        added.push(version);
    }
    Ok(added)
}

fn schema_versions(values: &[i64]) -> String {
    values
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn tls_connector(
    config: &DatabaseConfig,
    secrets: &SecretResolver,
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, StoreError> {
    registry_platform_crypto::tls::install_default_provider()
        .map_err(|_| StoreError::Configuration)?;
    if let Some(reference) = &config.ca_bundle_ref {
        let certificate = secrets
            .resolve_public_document(reference)
            .map_err(|error| {
                StoreError::SecretConfiguration(describe_secret_failure(
                    "database.caBundleRef",
                    reference,
                    &error,
                ))
            })?;
        let roots = registry_platform_postgres::pem_root_store(certificate.expose_secret())
            .map_err(|_| StoreError::Configuration)?;
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(tokio_postgres_rustls::MakeRustlsConnect::new(client))
    } else {
        tokio_postgres_rustls::MakeRustlsConnect::with_native_certs()
            .map(|value| value.0)
            .map_err(|_| StoreError::Configuration)
    }
}

/// The driver configuration the pool is built from, and whether it requires
/// verified TLS. Under a plaintext transport every TCP host is replaced by
/// the numeric addresses its check accepted, so the driver never resolves a
/// name again.
fn driver_config(
    config: &DatabaseConfig,
    url: &str,
    witness: Option<&DevelopmentWitness>,
    member: registry_platform_config::DatabaseMember,
    resolve: &registry_platform_config::HostResolver,
    role: PoolRole,
) -> Result<(PgConfig, bool), StoreError> {
    let postgres = registry_platform_postgres::parse_runtime_url(url, config, witness)
        .map_err(|error| error.at_url(member))?;
    if postgres.get_user().is_none() || postgres.get_dbname().is_none() {
        return Err(StoreError::Configuration);
    }
    let (transport, mut postgres) =
        registry_platform_postgres::postgres_connection(config, postgres, witness, resolve)?;
    let verified_tls = transport == DatabaseTransport::VerifiedTls;
    postgres.ssl_mode(if verified_tls {
        tokio_postgres::config::SslMode::Require
    } else {
        tokio_postgres::config::SslMode::Disable
    });
    match role {
        PoolRole::Requests { .. } => {
            registry_platform_postgres::set_runtime_session_defaults(&mut postgres);
        }
        PoolRole::Small => registry_platform_postgres::set_socket_defaults(&mut postgres),
    }
    Ok((postgres, verified_tls))
}

#[cfg(test)]
mod driver_config_tests {
    use registry_platform_config::Gated;

    use super::*;

    #[test]
    fn verify_full_reaches_the_verified_tls_pool() {
        let config = DatabaseConfig {
            runtime_url_ref: "secret:env/DB_RUNTIME".to_owned(),
            migration_url_ref: "secret:env/DB_MIGRATION".to_owned(),
            ca_bundle_ref: None,
            transport: None,
        };
        let (postgres, tls) = driver_config(
            &config,
            "postgresql://app@db.example/notifications?sslmode=verify-full",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &|_| panic!("TLS retains the name for certificate verification"),
            PoolRole::Small,
        )
        .unwrap();
        assert!(tls);
        assert_eq!(
            postgres.get_ssl_mode(),
            tokio_postgres::config::SslMode::Require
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
        let config = DatabaseConfig {
            runtime_url_ref: "secret:env/DB_RUNTIME".to_owned(),
            migration_url_ref: "secret:env/DB_MIGRATION".to_owned(),
            ca_bundle_ref: None,
            transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
        };
        let (postgres, verified_tls) = driver_config(
            &config,
            "postgresql://app@localhost:5433/notifications",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &fixed,
            PoolRole::Small,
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

    #[test]
    fn socket_defaults_are_applied_and_explicit_keepalive_settings_are_preserved() {
        let config = DatabaseConfig {
            runtime_url_ref: "secret:env/DB_RUNTIME".to_owned(),
            migration_url_ref: "secret:env/DB_MIGRATION".to_owned(),
            ca_bundle_ref: None,
            transport: None,
        };
        let (defaulted, _) = driver_config(
            &config,
            "postgresql://app@db.example/notifications?sslmode=verify-full",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &|_| panic!("TLS retains the name"),
            PoolRole::Small,
        )
        .unwrap();
        assert_eq!(defaulted.get_keepalives_idle(), Duration::from_secs(15));
        assert_eq!(
            defaulted.get_keepalives_interval(),
            Some(Duration::from_secs(5))
        );
        assert_eq!(defaulted.get_keepalives_retries(), Some(3));
        assert_eq!(
            defaulted.get_tcp_user_timeout(),
            Some(&Duration::from_secs(30))
        );

        let (explicit, _) = driver_config(
            &config,
            "postgresql://app@db.example/notifications?sslmode=verify-full&keepalives_idle=45&keepalives_interval=10&keepalives_retries=4",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &|_| panic!("TLS retains the name"),
            PoolRole::Small,
        )
        .unwrap();
        assert_eq!(explicit.get_keepalives_idle(), Duration::from_secs(45));
        assert_eq!(
            explicit.get_keepalives_interval(),
            Some(Duration::from_secs(10))
        );
        assert_eq!(explicit.get_keepalives_retries(), Some(4));
        assert_eq!(
            explicit.get_tcp_user_timeout(),
            Some(&Duration::from_secs(30))
        );
    }

    fn verified_config() -> DatabaseConfig {
        DatabaseConfig {
            runtime_url_ref: "secret:env/DB_RUNTIME".to_owned(),
            migration_url_ref: "secret:env/DB_MIGRATION".to_owned(),
            ca_bundle_ref: None,
            transport: None,
        }
    }

    /// The request pool's sessions carry the runtime statement and
    /// idle-in-transaction timeouts before any option the URL names, so later
    /// URL options take precedence and are preserved verbatim.
    #[test]
    fn the_request_pool_carries_the_runtime_session_options_and_keeps_the_urls_own() {
        let (requests, _) = driver_config(
            &verified_config(),
            "postgresql://app@db.example/notifications?sslmode=verify-full&options=-csearch_path%3Dtenant%20-cstatement_timeout%3D7s",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &|_| panic!("TLS retains the name"),
            PoolRole::Requests {
                maximum_connections: 10,
            },
        )
        .unwrap();
        let options = requests.get_options().expect("session options");
        let url_options = "-csearch_path=tenant -cstatement_timeout=7s";
        let statement_pos = options
            .find("-c statement_timeout=")
            .unwrap_or_else(|| panic!("default statement_timeout missing: {options}"));
        let idle_pos = options
            .find("-c idle_in_transaction_session_timeout=")
            .unwrap_or_else(|| {
                panic!("default idle_in_transaction_session_timeout missing: {options}")
            });
        let url_pos = options
            .find(url_options)
            .unwrap_or_else(|| panic!("URL options missing: {options}"));
        assert!(statement_pos < url_pos, "{options}");
        assert!(idle_pos < url_pos, "{options}");
        assert!(options.ends_with(url_options), "{options}");
        assert!(!options.contains("TimeZone"), "{options}");
        assert!(!options.contains("tcp_keepalives"), "{options}");
    }

    /// A migration, activation, or operator-tool pool carries no session
    /// timeout: activation builds indexes that can outlast a request bound.
    #[test]
    fn a_small_pool_carries_no_session_timeout() {
        let (small, _) = driver_config(
            &verified_config(),
            "postgresql://app@db.example/notifications?sslmode=verify-full",
            None,
            registry_platform_config::DatabaseMember::MigrationUrl,
            &|_| panic!("TLS retains the name"),
            PoolRole::Small,
        )
        .unwrap();
        assert_eq!(small.get_options(), None);
    }

    #[test]
    fn the_request_pool_is_sized_by_the_pool_block_and_other_pools_stay_small() {
        let requests = |pool: Option<&DatabasePoolConfig>| PoolRole::Requests {
            maximum_connections: DatabasePoolConfig::effective_maximum_connections(pool),
        };
        assert_eq!(requests(None).max_size(), 10);
        assert_eq!(
            requests(Some(&DatabasePoolConfig {
                maximum_connections: 24
            }))
            .max_size(),
            24
        );
        assert_eq!(PoolRole::Small.max_size(), SMALL_POOL_MAX_SIZE);
        assert!(SMALL_POOL_MAX_SIZE < requests(None).max_size());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_dispatch::postgres::JobTable;

    fn normalized(sql: &str) -> String {
        sql.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// The released baseline's job table is the dispatch core shape except
    /// for the one leased-arm clause version 101 adds, and version 101's
    /// shape is exactly the core's. `postgres_migrate` compares the migrated
    /// catalog with a fresh core table.
    #[test]
    fn the_migrated_job_table_is_exactly_the_dispatch_core_shape() {
        let table =
            JobTable::new("public", crate::dispatch::JOB_TABLE, "message_id", "part").unwrap();
        let declared = normalized(&table.create_statements().join("\n").replace("public.", ""));
        let start = NOTIFICATIONS_MIGRATION
            .find("CREATE TABLE IF NOT EXISTS messaging_dispatch_jobs")
            .expect("the job table");
        let end = NOTIFICATIONS_MIGRATION
            .find("ALTER TABLE messaging_dispatch_jobs")
            .expect("the job table's own constraints");
        let expiry = "AND lease_expires_at IS NOT NULL ";
        assert_eq!(declared.matches(expiry).count(), 1);
        assert_eq!(
            normalized(&NOTIFICATIONS_MIGRATION[start..end]),
            declared.replace(expiry, "")
        );
        assert!(
            normalized(DISPATCH_LEASE_EXPIRY_MIGRATION).ends_with(&normalized(&format!(
                "ALTER TABLE messaging_dispatch_jobs \
             DROP CONSTRAINT messaging_dispatch_jobs_shape, \
             ADD CONSTRAINT messaging_dispatch_jobs_shape CHECK ( {} );",
                JobTable::shape_predicate()
            )))
        );
    }

    #[test]
    fn the_baseline_is_version_100_and_later_versions_increase() {
        assert_eq!(MIGRATIONS[0].0, 100);
        assert_eq!(MIGRATIONS[1].0, 101);
        assert_eq!(MIGRATIONS[2].0, 102);
        assert_eq!(MIGRATIONS[3].0, 103);
        assert_eq!(MIGRATIONS[4].0, 104);
        assert_eq!(MIGRATIONS[5].0, 105);
        assert!(versions_start_at_baseline_and_increase(&MIGRATIONS));
        assert!(versions_start_at_baseline_and_increase(&[
            (100, ""),
            (101, "")
        ]));
        assert!(!versions_start_at_baseline_and_increase(&[(1, "")]));
        assert!(!versions_start_at_baseline_and_increase(&[
            (100, ""),
            (100, "")
        ]));
    }

    #[test]
    fn every_ledger_below_the_baseline_is_a_named_pre_1_0_refusal() {
        let beta_range: Vec<i64> = (1..=13).collect();
        for applied in [
            &[1][..],
            &[1, 2][..],
            &beta_range[..],
            &[19][..],
            &[1, 100][..],
        ] {
            let refusal = pre_1_0_schema_refusal(applied).expect("a pre-1.0 ledger refuses");
            assert!(matches!(
                &refusal,
                StoreError::Pre1_0Schema { versions } if versions == applied
            ));
            let message = refusal.to_string();
            assert!(message.contains("pre-1.0 schema"), "{message}");
            assert!(message.contains("fresh database"), "{message}");
        }
        for applied in [&[][..], &[100][..], &[100, 101][..]] {
            assert!(pre_1_0_schema_refusal(applied).is_none());
        }
    }
}
