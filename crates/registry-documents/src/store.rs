// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL store: connections, the versioned schema, and readiness.
//!
//! The runtime serves over the runtime URL and never changes the schema;
//! `documentsctl apply` applies it over the migration URL inside the
//! activation transaction, and [`PostgresStore::ready`] refuses a database
//! whose applied versions are not exactly the ones this release carries.

use std::time::Duration;

use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use registry_platform_config::SecretResolver;
use thiserror::Error;
use tokio_postgres::Config as PgConfig;

use registry_platform_config::{
    DatabasePoolConfig, DatabaseTransport, DatabaseTransportError, DevelopmentWitness, Posture,
};

use crate::config::{describe_secret_failure, DatabaseConfig};

const DOCUMENTS_MIGRATION: &str = include_str!("../migrations/0100_documents.sql");
const ACTIVATION_POSTURE_MIGRATION: &str =
    include_str!("../migrations/0101_activation_posture.sql");
const DOCUMENT_PARTY_MIGRATION: &str = include_str!("../migrations/0102_document_party.sql");
const PERFORMANCE_INDEXES_MIGRATION: &str =
    include_str!("../migrations/0103_performance_indexes.sql");
const VERIFICATION_JOB_PART_MIGRATION: &str =
    include_str!("../migrations/0104_verification_job_part.sql");
const GRANT_SIGN_IN_ISSUER_MIGRATION: &str =
    include_str!("../migrations/0105_grant_sign_in_issuer.sql");
const CUSTODY_SIGN_IN_ISSUER_MIGRATION: &str =
    include_str!("../migrations/0106_custody_sign_in_issuer.sql");
const CLOSED_KEYS_MIGRATION: &str = include_str!("../migrations/0107_closed_keys.sql");

/// Every schema version, in the order it is applied. Readiness requires the
/// applied set to be exactly this list. The 1.0 baseline is version
/// [`BASELINE_SCHEMA_VERSION`]; each later migration takes the next number.
pub(crate) const MIGRATIONS: [(i64, &str); 8] = [
    (100, DOCUMENTS_MIGRATION),
    (101, ACTIVATION_POSTURE_MIGRATION),
    (102, DOCUMENT_PARTY_MIGRATION),
    (103, PERFORMANCE_INDEXES_MIGRATION),
    (104, VERIFICATION_JOB_PART_MIGRATION),
    (105, GRANT_SIGN_IN_ISSUER_MIGRATION),
    (106, CUSTODY_SIGN_IN_ISSUER_MIGRATION),
    (107, CLOSED_KEYS_MIGRATION),
];

const ACTIVE_PACKAGE_QUERY: &str = "SELECT database_id = $1 AND package_digest = $2 AND posture = $3
                        AND tableoid = to_regclass(format('%I.documents_activations', current_schema()))
                   FROM documents_activations ORDER BY apply_order DESC LIMIT 1";
/// The 1.0 baseline schema version, shared with the other products.
const BASELINE_SCHEMA_VERSION: i64 = 100;
const _: () = assert!(
    versions_start_at_baseline_and_increase(&MIGRATIONS),
    "Document Store migrations must start at BASELINE_SCHEMA_VERSION and strictly increase"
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

/// Advisory-lock domain for activation and runtime effects. Its ASCII bytes
/// spell "document"; each schema gets its own key within that domain.
pub(crate) const MIGRATION_LOCK_KEY: i64 = 0x646f_6375_6d65_6e74;

/// Maximum connections of the migration pool. `documentsctl apply` holds one
/// connection for its activation transaction and needs no more.
const MIGRATION_POOL_MAX_SIZE: usize = 2;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("the Document Store cannot confirm its served package is active; apply the intended package and restart the runtime")]
    InactivePackage,
    #[error("the Document Store activation ledger is outside the current schema; set both database credentials' search_path to the schema the package was applied in")]
    ActivationSchemaMismatch,
    #[error("the Document Store database configuration is invalid")]
    Configuration,
    #[error("{code}: {0} {action}", code = .0.code(), action = .0.suggested_action())]
    Transport(#[from] DatabaseTransportError),
    #[error("the Document Store database secret could not be resolved: {0}")]
    SecretConfiguration(String),
    #[error("the Document Store database schema is not the version this runtime expects; apply the schema with the migration connection")]
    SchemaVersion,
    /// The connection's role has usage on no schema its `search_path`
    /// names, so `current_schema()` is null. After apply that is a
    /// misconfiguration, never a reason to guess a schema.
    #[error("the Document Store database credential resolves no schema: its role has usage on no schema its search_path names; grant it usage on the schema the package was applied in")]
    SchemaUnresolved,
    #[error("the Document Store database server is older than PostgreSQL 17, which the activation ledger requires")]
    UnsupportedPostgres,
    // Both carry the driver's own account of what went wrong. Neither the
    // pool nor the driver repeats the connection string in its message, so
    // naming the cause costs no credential.
    #[error("the Document Store query failed: {0}")]
    Query(#[from] tokio_postgres::Error),
    #[error("the Document Store database connection could not be established: {0}")]
    Pool(#[from] deadpool_postgres::PoolError),
}

#[derive(Clone)]
pub struct PostgresStore {
    pool: Pool,
    pub(crate) posture: Posture,
    active_package: Option<(String, String)>,
}

impl std::fmt::Debug for PostgresStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PostgresStore")
            .finish_non_exhaustive()
    }
}

impl PostgresStore {
    /// The runtime pool, sized by `pool` (`database.pool.maximumConnections`,
    /// ten connections when absent).
    pub fn connect_runtime(
        config: &DatabaseConfig,
        pool: Option<&DatabasePoolConfig>,
        secrets: &SecretResolver,
    ) -> Result<Self, StoreError> {
        Self::connect_runtime_with_posture(config, pool, secrets, Posture::Production, None)
    }

    pub(crate) fn connect_runtime_with_posture(
        config: &DatabaseConfig,
        pool: Option<&DatabasePoolConfig>,
        secrets: &SecretResolver,
        posture: Posture,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<Self, StoreError> {
        Self::connect_reference(
            config,
            secrets,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &config.runtime_url_ref,
            posture,
            witness,
            DatabasePoolConfig::effective_maximum_connections(pool),
        )
    }

    #[cfg(feature = "postgres-test")]
    pub(crate) fn connect_runtime_with_max_size(
        config: &DatabaseConfig,
        secrets: &SecretResolver,
        posture: Posture,
        witness: Option<&DevelopmentWitness>,
        max_size: usize,
    ) -> Result<Self, StoreError> {
        Self::connect_reference(
            config,
            secrets,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &config.runtime_url_ref,
            posture,
            witness,
            max_size,
        )
    }

    pub fn connect_migration(
        config: &DatabaseConfig,
        secrets: &SecretResolver,
    ) -> Result<Self, StoreError> {
        Self::connect_migration_with_posture(config, secrets, Posture::Production, None)
    }

    pub(crate) fn connect_migration_with_posture(
        config: &DatabaseConfig,
        secrets: &SecretResolver,
        posture: Posture,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<Self, StoreError> {
        Self::connect_reference(
            config,
            secrets,
            registry_platform_config::DatabaseMember::MigrationUrl,
            &config.migration_url_ref,
            posture,
            witness,
            MIGRATION_POOL_MAX_SIZE,
        )
    }

    fn connect_reference(
        config: &DatabaseConfig,
        secrets: &SecretResolver,
        member: registry_platform_config::DatabaseMember,
        reference: &str,
        posture: Posture,
        witness: Option<&DevelopmentWitness>,
        max_size: usize,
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
            .max_size(max_size)
            .wait_timeout(Some(Duration::from_secs(5)))
            .create_timeout(Some(Duration::from_secs(5)))
            .recycle_timeout(Some(Duration::from_secs(5)))
            .runtime(Runtime::Tokio1)
            .build()
            .map_err(|_| StoreError::Configuration)?;
        Ok(Self {
            pool,
            posture,
            active_package: None,
        })
    }

    /// Bind every runtime clone to the package startup verified. Unbound
    /// connections can inspect or activate a database, but cannot admit
    /// protected requests or perform runtime mutations.
    pub(crate) fn for_package(mut self, database_id: &str, package_digest: &str) -> Self {
        self.active_package = Some((database_id.to_owned(), package_digest.to_owned()));
        self
    }

    /// Whether this store is bound to the exact `(database_id, package_digest)` pair.
    pub(crate) fn matches_active_package(&self, database_id: &str, package_digest: &str) -> bool {
        self.active_package
            .as_ref()
            .is_some_and(|(db, digest)| db == database_id && digest == package_digest)
    }

    /// The single ledger read that admits a protected read. Once admitted,
    /// an existing bounded transfer can finish even if apply commits later.
    pub(crate) async fn admit(&self) -> Result<(), StoreError> {
        let client = self.client().await?;
        self.check_active(&**client).await
    }

    async fn check_active(
        &self,
        client: &impl tokio_postgres::GenericClient,
    ) -> Result<(), StoreError> {
        let (database_id, package_digest) = self
            .active_package
            .as_ref()
            .ok_or(StoreError::InactivePackage)?;
        let posture = self.posture.as_str();
        let active = client
            .query_opt(
                ACTIVE_PACKAGE_QUERY,
                &[database_id, package_digest, &posture],
            )
            .await?;
        if active.is_some_and(|row| row.get::<_, Option<bool>>(0) == Some(true)) {
            Ok(())
        } else {
            Err(StoreError::InactivePackage)
        }
    }

    /// Serialize a runtime mutation or bounded external effect with apply.
    /// Apply holds the exclusive counterpart until commit. A runtime never
    /// waits behind apply: it refuses, then the next attempt reads the new
    /// ledger. The ledger read is a separate statement after taking the lock
    /// so it observes an activation that committed before acquisition.
    pub(crate) async fn fence(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
    ) -> Result<(), StoreError> {
        // Do this before the first query: a deployment may default to
        // repeatable read, whose earlier snapshot could hide an activation.
        transaction
            .batch_execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .await?;
        let acquired: Option<bool> = transaction
            .query_one(
                "SELECT pg_try_advisory_xact_lock_shared(hashtextextended(current_schema(), $1))",
                &[&MIGRATION_LOCK_KEY],
            )
            .await?
            .get(0);
        if acquired != Some(true) {
            return Err(StoreError::InactivePackage);
        }
        self.check_active(transaction).await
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
            .ok_or(StoreError::SchemaUnresolved)
    }

    /// The role this store's sessions run as.
    pub async fn current_user(&self) -> Result<String, StoreError> {
        let client = self.client().await?;
        Ok(client
            .query_one("SELECT current_user::text", &[])
            .await?
            .try_get(0)?)
    }

    /// Whether the store answers and carries exactly the schema versions
    /// this runtime expects. A database with no schema ledger is refused as
    /// a schema version mismatch, not as a query failure.
    pub async fn ready(&self) -> Result<(), StoreError> {
        let client = self.client().await?;
        schema_ready(&client).await
    }

    /// Whether the database answers a query over the runtime connection.
    pub async fn ping(&self) -> Result<(), StoreError> {
        let client = self.pool.get().await?;
        client.query_one("SELECT 1", &[]).await?;
        Ok(())
    }
}

/// The first schema and the schema that resolves the existing ledger must
/// agree, so runtime and migration credentials lock the same database-local
/// activation key. A fresh schema has no ledger yet.
pub(crate) async fn check_activation_schema(
    client: &impl tokio_postgres::GenericClient,
) -> Result<(), StoreError> {
    let row = client
        .query_one(
            "SELECT current_schema(), namespace.nspname
           FROM (SELECT to_regclass('documents_activations') AS ledger) AS resolved
           LEFT JOIN pg_class AS relation ON relation.oid = resolved.ledger
           LEFT JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace",
            &[],
        )
        .await?;
    let schema: Option<String> = row.try_get(0)?;
    let ledger_schema: Option<String> = row.try_get(1)?;
    if ledger_schema.is_some() && ledger_schema != schema {
        return Err(StoreError::ActivationSchemaMismatch);
    }
    Ok(())
}

/// Apply every schema version not yet applied inside `transaction`, which
/// holds the migration lock, and return the versions it applied.
pub(crate) async fn migrate_in(
    transaction: &tokio_postgres::Transaction<'_>,
) -> Result<Vec<i64>, StoreError> {
    transaction
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS documents_schema_migrations (\
             version bigint PRIMARY KEY CHECK (version > 0),\
             applied_at timestamptz NOT NULL);",
        )
        .await?;
    let applied = transaction
        .query(
            "SELECT version FROM documents_schema_migrations ORDER BY version",
            &[],
        )
        .await?
        .into_iter()
        .map(|row| row.try_get::<_, i64>(0))
        .collect::<Result<Vec<_>, _>>()?;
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
        transaction.batch_execute(migration).await?;
        if version == MIGRATIONS[0].0 {
            // The platform hook delivery outbox, attempts, and state ride
            // the baseline schema, so every activated database can capture
            // a document event inside the transaction that makes it.
            let schema: Option<String> = transaction
                .query_one("SELECT current_schema()", &[])
                .await?
                .try_get(0)?;
            let schema = schema.ok_or(StoreError::SchemaUnresolved)?;
            registry_platform_hooks::delivery_schema::install(transaction, &schema).await?;
        }
        transaction
            .execute(
                "INSERT INTO documents_schema_migrations(version,applied_at) VALUES($1,now())",
                &[&version],
            )
            .await?;
        added.push(version);
    }
    Ok(added)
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

/// Whether `client`'s database carries exactly the schema versions this
/// runtime expects. A database with no schema ledger is refused as a schema
/// version mismatch, not as a query failure.
pub(crate) async fn schema_ready(client: &tokio_postgres::Client) -> Result<(), StoreError> {
    let ledger: bool = client
        .query_one(
            "SELECT to_regclass('documents_schema_migrations') IS NOT NULL",
            &[],
        )
        .await?
        .get(0);
    if !ledger {
        return Err(StoreError::SchemaVersion);
    }
    let applied = client
        .query(
            "SELECT version FROM documents_schema_migrations ORDER BY version",
            &[],
        )
        .await?
        .into_iter()
        .map(|row| row.try_get::<_, i64>(0))
        .collect::<Result<Vec<_>, _>>()?;
    let expected = MIGRATIONS.iter().map(|(version, _)| *version);
    if applied.iter().copied().eq(expected) {
        Ok(())
    } else {
        Err(StoreError::SchemaVersion)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_dispatch::postgres::JobTable;

    fn normalized(sql: &str) -> String {
        sql.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn the_job_table_migration_is_exactly_the_dispatch_core_shape() {
        let table = JobTable::new(
            "public",
            crate::verification::JOB_TABLE,
            "version_id",
            "part",
        )
        .unwrap();
        let declared = normalized(&table.create_statements().join("\n").replace("public.", ""));
        let start = DOCUMENTS_MIGRATION
            .find("CREATE TABLE IF NOT EXISTS documents_verification_jobs")
            .expect("the job table");
        let end = DOCUMENTS_MIGRATION
            .find("ALTER TABLE documents_verification_jobs")
            .expect("the job table's own constraints");
        assert_eq!(normalized(&DOCUMENTS_MIGRATION[start..end]), declared);
    }

    #[test]
    fn the_erasure_job_table_migration_is_exactly_the_dispatch_core_shape() {
        let table =
            JobTable::new("public", crate::erasure::JOB_TABLE, "version_id", "part").unwrap();
        let declared = normalized(&table.create_statements().join("\n").replace("public.", ""));
        let start = DOCUMENTS_MIGRATION
            .find("CREATE TABLE IF NOT EXISTS documents_erasure_jobs")
            .expect("the erasure job table");
        let end = DOCUMENTS_MIGRATION
            .find("ALTER TABLE documents_erasure_jobs")
            .expect("the erasure job table's own constraints");
        assert_eq!(normalized(&DOCUMENTS_MIGRATION[start..end]), declared);
    }

    #[test]
    fn the_verification_part_backfill_derives_the_part_as_the_runtime_does() {
        assert_eq!(
            crate::verification::JOB_DOMAIN,
            b"documents-content-verification-v1"
        );
        let derived = crate::verification::job_part_sql(
            "version_id",
            "verification_binding_digest",
            "'documents-content-verification-v1'",
        );
        assert!(
            normalized(VERIFICATION_JOB_PART_MIGRATION).contains(&format!(
                "SET current_verification_part = {}",
                normalized(&derived)
            )),
            "0104 backfills with the runtime's part expression"
        );
    }

    #[test]
    fn the_baseline_is_version_100_and_later_versions_increase() {
        assert_eq!(MIGRATIONS[0].0, 100);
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
}

/// The driver configuration the pool is built from, and whether it requires
/// verified TLS. Under a plaintext transport every TCP host is replaced by
/// the numeric addresses its check accepted, so the driver never resolves a
/// name again.
///
/// Every Document Store pool gets socket bounds only, never the runtime
/// session timeouts (`statement_timeout`, `idle_in_transaction_session_timeout`).
/// The migration pool runs `documentsctl apply`, whose index builds and
/// backfills outlast any request bound. The runtime pool is shared by the
/// request handlers and the verification, erasure, and hook workers, and
/// both an S3 upload (`stage_object`) and a worker attempt hold a fenced
/// transaction open across object storage or verifier I/O sized by the
/// document ceiling: a short idle-in-transaction bound would cut them off.
/// Lock waits stay transaction-local (`SET LOCAL lock_timeout`).
fn driver_config(
    config: &DatabaseConfig,
    url: &str,
    witness: Option<&DevelopmentWitness>,
    member: registry_platform_config::DatabaseMember,
    resolve: &registry_platform_config::HostResolver,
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
    registry_platform_postgres::set_socket_defaults(&mut postgres);
    Ok((postgres, verified_tls))
}

#[cfg(test)]
mod driver_config_tests {
    use registry_platform_config::Gated;

    use super::*;

    #[test]
    fn verify_full_reaches_the_verified_tls_pool() {
        let config = registry_platform_config::DatabaseConfig {
            runtime_url_ref: "secret:env/DB_RUNTIME".to_owned(),
            migration_url_ref: "secret:env/DB_MIGRATION".to_owned(),
            ca_bundle_ref: None,
            transport: None,
        };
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
            "postgresql://app@localhost:5433/documents",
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
        // No pool carries runtime session timeouts: workers and S3 uploads
        // hold a fenced transaction across object storage I/O.
        assert_eq!(postgres.get_options(), None);
    }

    #[test]
    fn the_runtime_pool_follows_database_pool_and_the_migration_pool_stays_small() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("the test secret directory");
        for name in ["runtime-url", "migration-url"] {
            let path = directory.path().join(name);
            std::fs::write(&path, "postgresql://app@127.0.0.1:5433/documents")
                .expect("write the test database URL");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("restrict the test database URL");
        }
        let secrets = SecretResolver::new(
            [registry_platform_config::SecretProvider::File],
            directory.path(),
        )
        .expect("the test secret resolver");
        let config = DatabaseConfig {
            runtime_url_ref: "secret:file/runtime-url".to_owned(),
            migration_url_ref: "secret:file/migration-url".to_owned(),
            ca_bundle_ref: None,
            transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
        };
        let max_size = |store: PostgresStore| store.pool.status().max_size;

        let default = PostgresStore::connect_runtime(&config, None, &secrets).unwrap();
        assert_eq!(max_size(default), 10);
        let sized = DatabasePoolConfig {
            maximum_connections: 3,
        };
        let configured = PostgresStore::connect_runtime(&config, Some(&sized), &secrets).unwrap();
        assert_eq!(max_size(configured), 3);
        let migration = PostgresStore::connect_migration(&config, &secrets).unwrap();
        assert_eq!(max_size(migration), MIGRATION_POOL_MAX_SIZE);
    }
}
