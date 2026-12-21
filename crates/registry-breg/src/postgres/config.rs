// SPDX-License-Identifier: Apache-2.0

use std::{
    error::Error as _,
    fmt,
    sync::{Arc, OnceLock},
    time::Duration,
};

use deadpool_postgres::{
    ClientWrapper, ConfigConnectImpl, Connect, Hook, HookError, Manager, ManagerConfig, Pool,
    RecyclingMethod, Runtime,
};
use tokio_postgres::NoTls;
use tokio_postgres::{config::SslMode, CancelToken, Config};
use tokio_postgres_rustls::MakeRustlsConnect;

use super::cancellation::AttachmentStagingGuard;
use super::{PostgresKernelError, Result};

const MAX_POOL_SIZE: usize = 128;
pub(crate) const MAX_POOL_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CUSTOM_CA_DER_BYTES: usize = 1024 * 1024;
/// The `application_name` a session reports when its process named none.
const DEFAULT_APPLICATION_NAME: &str = "breg";

/// The `application_name` every session this process opens reports in
/// `pg_stat_activity`, fixed by the first configuration built or by
/// [`set_application_name`], whichever comes first.
static APPLICATION_NAME: OnceLock<&'static str> = OnceLock::new();

/// Name every PostgreSQL session this process opens, so an operator reading
/// `pg_stat_activity` tells the Registry server from its operator tooling.
///
/// Call it once, before the first connection configuration is built. A
/// process that never calls it reports `breg`. A second, different name is
/// refused rather than ignored, because configurations built before it would
/// already carry the first.
pub fn set_application_name(name: &'static str) -> Result<()> {
    if *APPLICATION_NAME.get_or_init(|| name) == name {
        Ok(())
    } else {
        Err(PostgresKernelError::Configuration(
            "the PostgreSQL application name is already fixed for this process",
        ))
    }
}

/// Name the session unless the operator's connection URL already did, so a
/// deployment that tells replicas apart by `application_name` keeps its name.
fn name_session(postgres: &mut Config) {
    if postgres.get_application_name().is_none() {
        postgres.application_name(*APPLICATION_NAME.get_or_init(|| DEFAULT_APPLICATION_NAME));
    }
}

/// Append one PostgreSQL startup option after any options already configured
/// on the connection, so it overrides earlier values for the same setting.
fn append_option(postgres: &mut Config, option: &str) {
    let options = match postgres.get_options() {
        Some(existing) if !existing.trim().is_empty() => format!("{existing} {option}"),
        _ => option.to_owned(),
    };
    postgres.options(&options);
}

/// Apply BReg's session defaults: process name and bounded TCP
/// keepalive/timeout defaults.
fn configure_session(postgres: &mut Config) {
    name_session(postgres);
    registry_platform_postgres::set_socket_defaults(postgres);
}

/// Explicit PostgreSQL TLS policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsPolicy {
    /// Require TLS and validate the server certificate with native roots.
    RequireNativeRoots,
    /// Require TLS and validate the server certificate with one explicit CA.
    RequireCustomCa,
    /// Plaintext under the deployment's configured host policy.
    Plaintext,
    /// Permit plaintext only in an isolated test environment.
    #[cfg(feature = "postgres-test")]
    TestOnlyPlaintext,
}

/// Bounded runtime pool settings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PoolBounds {
    pub max_size: usize,
    pub wait_timeout: Duration,
    pub create_timeout: Duration,
    pub recycle_timeout: Duration,
}

impl PoolBounds {
    pub fn new(
        max_size: usize,
        wait_timeout: Duration,
        create_timeout: Duration,
        recycle_timeout: Duration,
    ) -> Result<Self> {
        if max_size == 0 || max_size > MAX_POOL_SIZE {
            return Err(PostgresKernelError::Configuration(
                "pool size must be between 1 and 128",
            ));
        }
        if [wait_timeout, create_timeout, recycle_timeout]
            .into_iter()
            .any(|timeout| timeout.is_zero() || timeout > MAX_POOL_TIMEOUT)
        {
            return Err(PostgresKernelError::Configuration(
                "pool timeouts must be between 1 millisecond and 60 seconds",
            ));
        }
        Ok(Self {
            max_size,
            wait_timeout,
            create_timeout,
            recycle_timeout,
        })
    }
}

/// Parsed connection configuration that never formats its secret material.
#[derive(Clone)]
pub struct ConnectionConfig {
    postgres: Config,
    transport: Transport,
    pool_bounds: PoolBounds,
}

#[derive(Clone)]
enum Transport {
    Tls {
        policy: TlsPolicy,
        connector: MakeRustlsConnect,
    },
    Plaintext(TlsPolicy),
}

pub(crate) enum ConnectionTls {
    Rustls(MakeRustlsConnect),
    Plaintext,
}

impl fmt::Debug for ConnectionConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionConfig")
            .field("tls_policy", &self.tls_policy())
            .field("pool_bounds", &self.pool_bounds)
            .finish_non_exhaustive()
    }
}

impl ConnectionConfig {
    pub fn require_tls(url: &str, pool_bounds: PoolBounds) -> Result<Self> {
        Self::require_tls_config(parse_connection(url, true)?, pool_bounds)
    }

    pub fn require_tls_config(mut postgres: Config, pool_bounds: PoolBounds) -> Result<Self> {
        postgres.ssl_mode(SslMode::Require);
        configure_session(&mut postgres);
        if postgres.get_user().is_none() || postgres.get_dbname().is_none() {
            return Err(PostgresKernelError::Configuration(
                "database configuration requires an explicit user and database",
            ));
        }
        let connector = native_roots_connector()?;
        Ok(Self {
            postgres,
            transport: Transport::Tls {
                policy: TlsPolicy::RequireNativeRoots,
                connector,
            },
            pool_bounds,
        })
    }

    /// Requires TLS using one explicit DER-encoded CA certificate.
    ///
    /// Hostname and certificate validation remain enabled. The CA bytes are
    /// bounded, parsed immediately, and never included in `Debug` output.
    pub fn require_tls_with_custom_ca(
        url: &str,
        ca_der: &[u8],
        pool_bounds: PoolBounds,
    ) -> Result<Self> {
        let mut postgres = parse_connection(url, true)?;
        postgres.ssl_mode(SslMode::Require);
        configure_session(&mut postgres);
        if postgres.get_user().is_none() || postgres.get_dbname().is_none() {
            return Err(PostgresKernelError::Configuration(
                "database configuration requires an explicit user and database",
            ));
        }
        let connector = custom_ca_connector(ca_der)?;
        Ok(Self {
            postgres,
            transport: Transport::Tls {
                policy: TlsPolicy::RequireCustomCa,
                connector,
            },
            pool_bounds,
        })
    }

    /// Requires TLS from an already parsed configuration, trusting every
    /// certificate of a PEM bundle.
    ///
    /// Hostname and certificate validation remain enabled. The bundle is
    /// bounded, parsed immediately, and never included in `Debug` output.
    pub fn require_tls_config_with_roots_pem(
        mut postgres: Config,
        roots_pem: &[u8],
        pool_bounds: PoolBounds,
    ) -> Result<Self> {
        postgres.ssl_mode(SslMode::Require);
        configure_session(&mut postgres);
        if postgres.get_user().is_none() || postgres.get_dbname().is_none() {
            return Err(PostgresKernelError::Configuration(
                "database configuration requires an explicit user and database",
            ));
        }
        let connector = connector_from_roots(roots_from_pem(roots_pem)?)?;
        Ok(Self {
            postgres,
            transport: Transport::Tls {
                policy: TlsPolicy::RequireCustomCa,
                connector,
            },
            pool_bounds,
        })
    }

    /// Constructs a plaintext connection for an isolated real-PostgreSQL test.
    ///
    /// Production configuration loaders must not expose this constructor.
    #[cfg(feature = "postgres-test")]
    pub fn test_only_plaintext(url: &str, pool_bounds: PoolBounds) -> Result<Self> {
        let mut postgres = parse_connection(url, false)?;
        postgres.ssl_mode(SslMode::Disable);
        Self::from_test_config(postgres, pool_bounds)
    }

    /// Constructs a plaintext connection from an already parsed configuration
    /// for isolated real-PostgreSQL tests.
    #[cfg(feature = "postgres-test")]
    pub fn from_test_config(postgres: Config, pool_bounds: PoolBounds) -> Result<Self> {
        Self::plaintext_with_policy(postgres, pool_bounds, TlsPolicy::TestOnlyPlaintext)
    }

    pub(crate) fn plaintext_config(postgres: Config, pool_bounds: PoolBounds) -> Result<Self> {
        Self::plaintext_with_policy(postgres, pool_bounds, TlsPolicy::Plaintext)
    }

    fn plaintext_with_policy(
        mut postgres: Config,
        pool_bounds: PoolBounds,
        policy: TlsPolicy,
    ) -> Result<Self> {
        postgres.ssl_mode(SslMode::Disable);
        configure_session(&mut postgres);
        if postgres.get_user().is_none() || postgres.get_dbname().is_none() {
            return Err(PostgresKernelError::Configuration(
                "database configuration requires an explicit user and database",
            ));
        }
        Ok(Self {
            postgres,
            transport: Transport::Plaintext(policy),
            pool_bounds,
        })
    }

    /// Bound how long a session may sit idle inside an open transaction
    /// before the server ends it, rolling the transaction back.
    ///
    /// The bound travels as a connection-start option rather than a `SET`, so
    /// it is the session's default: a recycled pool session keeps it, and so
    /// does one that runs `RESET ALL` or `DISCARD ALL`. It is appended after
    /// any options the connection URL carries, so it takes precedence over an
    /// operator value for the same setting. It is never
    /// `idle_session_timeout`: a session holding a session-level advisory lock
    /// between transactions must keep it.
    pub fn with_idle_in_transaction_session_timeout(mut self, timeout: Duration) -> Result<Self> {
        let milliseconds = timeout.as_millis();
        if milliseconds == 0
            || !timeout.subsec_nanos().is_multiple_of(1_000_000)
            || milliseconds > i32::MAX as u128
        {
            return Err(PostgresKernelError::Configuration(
                "the idle-in-transaction bound must be a positive whole number of milliseconds",
            ));
        }
        let bound = format!("-c idle_in_transaction_session_timeout={milliseconds}");
        append_option(&mut self.postgres, &bound);
        Ok(self)
    }

    /// Turn off PostgreSQL JIT compilation for the session.
    ///
    /// Row-level security policies make the planner's cost estimate for a
    /// short, filtered collection page exceed the JIT thresholds, and
    /// compiling that plan costs far more than executing it. The setting
    /// travels as a connection-start option placed before any options the
    /// connection URL carries, so an operator who wants JIT can still ask for
    /// it with `-c jit=on`.
    pub fn with_jit_disabled(mut self) -> Self {
        let disabled = "-c jit=off";
        let options = match self.postgres.get_options() {
            Some(existing) if !existing.trim().is_empty() => format!("{disabled} {existing}"),
            _ => disabled.to_owned(),
        };
        self.postgres.options(&options);
        self
    }

    pub(crate) fn postgres(&self) -> Config {
        self.postgres.clone()
    }

    pub(crate) fn tls_policy(&self) -> TlsPolicy {
        match &self.transport {
            Transport::Tls { policy, .. } => *policy,
            Transport::Plaintext(policy) => *policy,
        }
    }

    pub(crate) fn tls_connector(&self) -> ConnectionTls {
        match &self.transport {
            Transport::Tls { connector, .. } => ConnectionTls::Rustls(connector.clone()),
            Transport::Plaintext(_) => ConnectionTls::Plaintext,
        }
    }

    /// Classify one refused direct connection without retaining its error or
    /// any connection value. Schema-test tooling connects without a pool, but
    /// must expose the same closed operational causes as runtime startup.
    #[cfg(all(feature = "runtime", feature = "tooling"))]
    pub(crate) fn connection_cause(
        &self,
        error: &tokio_postgres::Error,
    ) -> DatabaseConnectionCause {
        postgres_connection_cause(error, &self.transport)
    }

    pub fn build_pool(&self) -> Result<RuntimePool> {
        let manager_config = ManagerConfig {
            recycling_method: RecyclingMethod::Verified,
        };
        let manager = match self.tls_connector() {
            ConnectionTls::Rustls(connector) => {
                Manager::from_config(self.postgres.clone(), connector, manager_config)
            }
            ConnectionTls::Plaintext => {
                Manager::from_config(self.postgres.clone(), NoTls, manager_config)
            }
        };
        let pool = Pool::builder(manager)
            .max_size(self.pool_bounds.max_size)
            .wait_timeout(Some(self.pool_bounds.wait_timeout))
            .create_timeout(Some(self.pool_bounds.create_timeout))
            .recycle_timeout(Some(self.pool_bounds.recycle_timeout))
            .post_recycle(Hook::async_fn(|client, _| {
                Box::pin(async move {
                    let row = client
                        .query_one("SELECT current_user::text = session_user::text", &[])
                        .await
                        .map_err(HookError::Backend)?;
                    let reset: bool = row.try_get(0).map_err(HookError::Backend)?;
                    if reset {
                        Ok(())
                    } else {
                        Err(HookError::message(
                            "pooled connection role does not match session_user",
                        ))
                    }
                })
            }))
            .runtime(Runtime::Tokio1)
            .build()
            .map_err(|_| PostgresKernelError::PoolBuild)?;
        Ok(RuntimePool {
            pool,
            transport: self.transport.clone(),
            postgres: self.postgres.clone(),
            attachment_staging: Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }
}

fn parse_connection(url: &str, verified_tls: bool) -> Result<Config> {
    if url.trim().is_empty() {
        return Err(PostgresKernelError::Configuration(
            "database URL must not be empty",
        ));
    }
    registry_platform_postgres::parse_database_url(url, verified_tls)
        .map_err(PostgresKernelError::DatabaseTransport)
}

pub(crate) fn ensure_crypto_provider() -> Result<()> {
    registry_platform_crypto::tls::install_default_provider().map_err(|_| {
        PostgresKernelError::Configuration("a different TLS provider is already installed")
    })?;
    Ok(())
}

fn native_roots_connector() -> Result<MakeRustlsConnect> {
    ensure_crypto_provider()?;
    MakeRustlsConnect::with_native_certs()
        .map(|(connector, _certificate_errors)| connector)
        .map_err(|_| {
            PostgresKernelError::Configuration("native TLS certificate roots are unavailable")
        })
}

fn custom_ca_connector(ca_der: &[u8]) -> Result<MakeRustlsConnect> {
    if ca_der.is_empty() || ca_der.len() > MAX_CUSTOM_CA_DER_BYTES {
        return Err(PostgresKernelError::Configuration(
            "custom CA DER must be between 1 byte and 1 MiB",
        ));
    }
    ensure_crypto_provider()?;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der.to_vec()))
        .map_err(|_| PostgresKernelError::Configuration("custom CA DER is invalid"))?;
    connector_from_roots(roots)
}

/// Every certificate of a PEM bundle as a trust store.
fn roots_from_pem(roots_pem: &[u8]) -> Result<rustls::RootCertStore> {
    registry_platform_postgres::pem_root_store(roots_pem)
        .map_err(|error| PostgresKernelError::Configuration(error.message()))
}

fn connector_from_roots(roots: rustls::RootCertStore) -> Result<MakeRustlsConnect> {
    ensure_crypto_provider()?;
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(MakeRustlsConnect::new(client))
}

/// Runtime pool configured with verified recycling, bounded socket defaults, and
/// finite acquisition bounds.
#[derive(Clone)]
pub struct RuntimePool {
    pool: Pool,
    transport: Transport,
    postgres: Config,
    attachment_staging: Arc<tokio::sync::Semaphore>,
}

/// Value-free causes that operator tooling may report for a refused database
/// connection. The originating error and connection values never cross this
/// boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatabaseConnectionCause {
    Unreachable,
    Capacity,
    Tls,
    Authentication,
    DatabaseMissing,
    Timeout,
    Configuration,
    Secret,
}

impl DatabaseConnectionCause {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unreachable => "startup.database.unreachable",
            Self::Capacity => "startup.database.capacity-exhausted",
            Self::Tls => "startup.database.tls-refused",
            Self::Authentication => "startup.database.authentication-refused",
            Self::DatabaseMissing => "startup.database.missing",
            Self::Timeout => "startup.database.timeout",
            Self::Configuration => "startup.database.configuration-refused",
            Self::Secret => "startup.database.secret-refused",
        }
    }

    #[must_use]
    pub const fn diagnostic_path(self) -> &'static str {
        match self {
            Self::Unreachable | Self::Authentication | Self::DatabaseMissing => {
                "database.runtimeUrlRef"
            }
            // The URL and trust-root references refuse as one class.
            Self::Capacity | Self::Tls | Self::Timeout | Self::Configuration | Self::Secret => {
                "database"
            }
        }
    }

    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Unreachable => {
                "the database could not be reached; verify its address, network path, and availability"
            }
            Self::Capacity => {
                "the database connection capacity is exhausted; free connections or increase PostgreSQL connection capacity"
            }
            Self::Tls => {
                "the database TLS connection was refused; verify the server certificate, name, and configured trust roots"
            }
            Self::Authentication => {
                "the database rejected authentication; verify the runtime role and its referenced credential"
            }
            Self::DatabaseMissing => {
                "the configured database does not exist; create it or correct the referenced connection configuration"
            }
            Self::Timeout => {
                "the database connection timed out; verify availability and the configured pool timeouts"
            }
            Self::Configuration => {
                "the database connection configuration was refused; correct the runtime database settings"
            }
            Self::Secret => {
                "a database connection secret could not be resolved; verify database.runtimeUrlRef, database.migrationUrlRef, database.caBundleRef, and the enabled secret provider"
            }
        }
    }
}

fn connection_cause(
    error: &deadpool_postgres::PoolError,
    transport: &Transport,
) -> DatabaseConnectionCause {
    use deadpool_postgres::PoolError;

    match error {
        PoolError::Timeout(_) => DatabaseConnectionCause::Timeout,
        PoolError::Backend(error) => postgres_connection_cause(error, transport),
        PoolError::Closed | PoolError::NoRuntimeSpecified | PoolError::PostCreateHook(_) => {
            DatabaseConnectionCause::Configuration
        }
    }
}

fn postgres_connection_cause(
    error: &tokio_postgres::Error,
    transport: &Transport,
) -> DatabaseConnectionCause {
    if let Some(database) = error.as_db_error() {
        return database_error_cause(database.code());
    }
    let mut source = error.source();
    let mut io_kinds = Vec::new();
    while let Some(cause) = source {
        if cause.downcast_ref::<rustls::Error>().is_some() {
            return DatabaseConnectionCause::Tls;
        }
        if let Some(error) = cause.downcast_ref::<std::io::Error>() {
            io_kinds.push(error.kind());
        }
        source = cause.source();
    }
    if matches!(transport, Transport::Tls { .. })
        && io_kinds.contains(&std::io::ErrorKind::InvalidData)
    {
        // rustls certificate and server-name refusals are surfaced by
        // tokio-rustls as InvalidData I/O errors.
        DatabaseConnectionCause::Tls
    } else if !io_kinds.is_empty() {
        DatabaseConnectionCause::Unreachable
    } else if matches!(transport, Transport::Tls { .. }) {
        // tokio-postgres represents protocol-level TLS refusals, such as a
        // plaintext server rejecting the TLS request, with a private TLS error
        // kind and an opaque source. Once database and I/O failures are
        // excluded, the required transport is the remaining value-free class.
        DatabaseConnectionCause::Tls
    } else {
        DatabaseConnectionCause::Unreachable
    }
}

fn database_error_cause(code: &tokio_postgres::error::SqlState) -> DatabaseConnectionCause {
    use tokio_postgres::error::SqlState;

    if code == &SqlState::INVALID_PASSWORD || code == &SqlState::INVALID_AUTHORIZATION_SPECIFICATION
    {
        DatabaseConnectionCause::Authentication
    } else if code == &SqlState::INVALID_CATALOG_NAME {
        DatabaseConnectionCause::DatabaseMissing
    } else if code == &SqlState::TOO_MANY_CONNECTIONS {
        DatabaseConnectionCause::Capacity
    } else {
        // A server SQLSTATE proves that PostgreSQL was reached and completed
        // the transport handshake. Keep other server availability refusals in
        // the operational availability class rather than inferring TLS from
        // the configured transport.
        DatabaseConnectionCause::Unreachable
    }
}

impl RuntimePool {
    pub(crate) async fn get(&self) -> Result<deadpool_postgres::Client> {
        self.pool.get().await.map_err(|_| PostgresKernelError::Pool)
    }

    /// Durable S3 staging while the caller's primary transaction holds its
    /// membership and target locks. One separate session per pool prevents
    /// pool exhaustion when every ordinary connection is in use.
    pub(crate) async fn attachment_staging_connection(&self) -> Result<AttachmentStagingGuard> {
        let permit = Arc::clone(&self.attachment_staging)
            .acquire_owned()
            .await
            .map_err(|_| PostgresKernelError::Pool)?;
        let connect = async {
            match &self.transport {
                Transport::Tls { connector, .. } => {
                    ConfigConnectImpl {
                        tls: connector.clone(),
                    }
                    .connect(&self.postgres)
                    .await
                }
                Transport::Plaintext(_) => {
                    ConfigConnectImpl { tls: NoTls }
                        .connect(&self.postgres)
                        .await
                }
            }
        };
        let (client, task) = match self.pool.timeouts().create {
            Some(timeout) => tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| PostgresKernelError::Pool)??,
            None => connect.await?,
        };
        Ok(AttachmentStagingGuard::new(
            self.clone(),
            ClientWrapper::new(client, task),
            permit,
        ))
    }

    pub(crate) async fn get_for_startup(
        &self,
    ) -> std::result::Result<deadpool_postgres::Client, DatabaseConnectionCause> {
        self.pool
            .get()
            .await
            .map_err(|error| connection_cause(&error, &self.transport))
    }

    pub fn status(&self) -> deadpool_postgres::Status {
        self.pool.status()
    }

    pub async fn startup_probe(&self) -> Result<()> {
        let client = self.get().await?;
        client.simple_query("SELECT 1").await?;
        Ok(())
    }

    pub(crate) async fn cancel_query(&self, token: CancelToken) -> Result<()> {
        match &self.transport {
            Transport::Tls { connector, .. } => token.cancel_query(connector.clone()).await?,
            Transport::Plaintext(_) => token.cancel_query(NoTls).await?,
        }
        Ok(())
    }

    pub(crate) fn discard(&self, client: deadpool_postgres::Client) {
        let _ = deadpool_postgres::Object::take(client);
    }

    #[cfg(any(feature = "postgres-test", feature = "postgres-tls-test"))]
    #[doc(hidden)]
    pub async fn get_for_test(&self) -> Result<deadpool_postgres::Client> {
        self.get().await
    }

    /// Exercise the production startup acquisition and its value-free error
    /// classification from real PostgreSQL integration tests.
    #[cfg(any(feature = "postgres-test", feature = "postgres-tls-test"))]
    #[doc(hidden)]
    pub async fn startup_connection_cause_for_test(
        &self,
    ) -> std::result::Result<(), DatabaseConnectionCause> {
        self.get_for_startup().await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_bounds() -> PoolBounds {
        PoolBounds::new(
            1,
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .expect("bounds are valid")
    }

    #[test]
    fn secret_refusal_covers_every_database_secret_reference() {
        let cause = DatabaseConnectionCause::Secret;
        assert_eq!(cause.diagnostic_path(), "database");
        for reference in [
            "database.runtimeUrlRef",
            "database.migrationUrlRef",
            "database.caBundleRef",
        ] {
            assert!(cause.message().contains(reference), "{}", cause.message());
        }
    }

    #[test]
    fn pool_bounds_refuse_unbounded_or_zero_values() {
        assert!(PoolBounds::new(
            0,
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1)
        )
        .is_err());
        assert!(PoolBounds::new(
            129,
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1)
        )
        .is_err());
        assert!(PoolBounds::new(
            1,
            Duration::ZERO,
            Duration::from_secs(1),
            Duration::from_secs(1)
        )
        .is_err());
        assert!(PoolBounds::new(
            1,
            Duration::from_secs(1),
            Duration::from_secs(61),
            Duration::from_secs(1)
        )
        .is_err());
    }

    #[test]
    fn explicit_server_capacity_refusal_has_its_own_value_free_diagnostic() {
        let cause = database_error_cause(&tokio_postgres::error::SqlState::TOO_MANY_CONNECTIONS);
        assert_eq!(cause.code(), "startup.database.capacity-exhausted");
        assert_eq!(
            cause.message(),
            "the database connection capacity is exhausted; free connections or increase PostgreSQL connection capacity"
        );
    }

    #[cfg(feature = "postgres-test")]
    #[test]
    fn connection_debug_never_contains_database_secrets() {
        let config = ConnectionConfig::test_only_plaintext(
            "postgresql://secret_user:secret_password@127.0.0.1/secret_database",
            valid_bounds(),
        )
        .expect("test connection configuration parses");
        let debug = format!("{config:?}");
        for secret in ["secret_user", "secret_password", "secret_database"] {
            assert!(!debug.contains(secret));
        }
    }

    #[test]
    fn custom_roots_pem_trusts_every_certificate_and_refuses_the_rest() {
        let first = rcgen::generate_simple_self_signed(vec!["db.example".to_owned()]).unwrap();
        let second = rcgen::generate_simple_self_signed(vec!["db.example".to_owned()]).unwrap();
        let pem_of = |certificate: &rcgen::Certificate| {
            use base64::Engine as _;
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                base64::engine::general_purpose::STANDARD.encode(certificate.der().as_ref())
            )
        };
        let bundle = format!("{}{}", pem_of(&first.cert), pem_of(&second.cert));
        assert_eq!(roots_from_pem(bundle.as_bytes()).unwrap().len(), 2);

        let url = "postgresql://registry_runtime@registry.example/registry";
        let config = ConnectionConfig::require_tls_config_with_roots_pem(
            parse_connection(url, false).unwrap(),
            bundle.as_bytes(),
            valid_bounds(),
        )
        .unwrap();
        assert_eq!(config.tls_policy(), TlsPolicy::RequireCustomCa);

        assert!(roots_from_pem(b"").is_err());
        assert!(roots_from_pem(b"not a certificate").is_err());
        assert!(roots_from_pem(&vec![b'#'; MAX_CUSTOM_CA_DER_BYTES + 1]).is_err());
    }

    #[test]
    fn custom_ca_refuses_empty_invalid_or_oversized_der() {
        let url = "postgresql://registry_runtime@registry.example/registry";
        assert!(ConnectionConfig::require_tls_with_custom_ca(url, &[], valid_bounds()).is_err());
        assert!(
            ConnectionConfig::require_tls_with_custom_ca(url, &[1, 2, 3], valid_bounds()).is_err()
        );

        let oversized = vec![0; MAX_CUSTOM_CA_DER_BYTES + 1];
        assert!(
            ConnectionConfig::require_tls_with_custom_ca(url, &oversized, valid_bounds()).is_err()
        );
    }

    #[test]
    fn sessions_carry_the_process_name_unless_the_url_names_one() {
        let named = ConnectionConfig::require_tls(
            "postgresql://registry_runtime@registry.example/registry",
            valid_bounds(),
        )
        .expect("configuration parses");
        assert_eq!(named.postgres().get_application_name(), Some("breg"));
        let operator = ConnectionConfig::require_tls(
            "postgresql://registry_runtime@registry.example/registry?application_name=breg-a",
            valid_bounds(),
        )
        .expect("configuration parses");
        assert_eq!(operator.postgres().get_application_name(), Some("breg-a"));

        // This process never names itself, so its first configuration fixed
        // the default. The same name is accepted; a different one is refused
        // rather than silently leaving earlier configurations misnamed.
        assert!(set_application_name(DEFAULT_APPLICATION_NAME).is_ok());
        assert!(matches!(
            set_application_name("bregctl"),
            Err(PostgresKernelError::Configuration(_))
        ));
    }

    #[test]
    fn idle_in_transaction_bound_is_a_connection_option_after_operator_options() {
        let config = ConnectionConfig::require_tls(
            "postgresql://registry_runtime@registry.example/registry?options=-c%20work_mem%3D8MB",
            valid_bounds(),
        )
        .expect("configuration parses")
        .with_idle_in_transaction_session_timeout(Duration::from_secs(120))
        .expect("the bound is valid");
        assert_eq!(
            config.postgres().get_options(),
            Some("-c work_mem=8MB -c idle_in_transaction_session_timeout=120000")
        );
        let bare = ConnectionConfig::require_tls(
            "postgresql://registry_runtime@registry.example/registry",
            valid_bounds(),
        )
        .expect("configuration parses")
        .with_idle_in_transaction_session_timeout(Duration::from_millis(1_500))
        .expect("the bound is valid");
        assert_eq!(
            bare.postgres().get_options(),
            Some("-c idle_in_transaction_session_timeout=1500")
        );
    }

    #[test]
    fn jit_is_disabled_before_operator_options_so_an_operator_can_enable_it() {
        let config = ConnectionConfig::require_tls(
            "postgresql://registry_runtime@registry.example/registry?options=-c%20jit%3Don",
            valid_bounds(),
        )
        .expect("configuration parses")
        .with_jit_disabled()
        .with_idle_in_transaction_session_timeout(Duration::from_secs(120))
        .expect("the bound is valid");
        assert_eq!(
            config.postgres().get_options(),
            Some("-c jit=off -c jit=on -c idle_in_transaction_session_timeout=120000")
        );
        let bare = ConnectionConfig::require_tls(
            "postgresql://registry_runtime@registry.example/registry",
            valid_bounds(),
        )
        .expect("configuration parses")
        .with_jit_disabled();
        assert_eq!(bare.postgres().get_options(), Some("-c jit=off"));
    }

    #[test]
    fn sessions_apply_socket_defaults_without_pinning_startup_timezone() {
        let config = ConnectionConfig::require_tls(
            "postgresql://registry_runtime@registry.example/registry?options=-c%20TimeZone%3DAsia/Bangkok",
            valid_bounds(),
        )
        .expect("configuration parses");
        let postgres = config.postgres();
        assert_eq!(postgres.get_options(), Some("-c TimeZone=Asia/Bangkok"));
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

        let plaintext = ConnectionConfig::plaintext_config(
            parse_connection(
                "postgresql://registry_runtime@127.0.0.1/registry?keepalives_idle=45&keepalives_interval=10&keepalives_retries=5",
                false,
            )
            .expect("plaintext url parses"),
            valid_bounds(),
        )
        .expect("plaintext config builds");
        let plaintext_pg = plaintext.postgres();
        assert_eq!(plaintext_pg.get_options(), None);
        assert_eq!(plaintext_pg.get_keepalives_idle(), Duration::from_secs(45));
        assert_eq!(
            plaintext_pg.get_keepalives_interval(),
            Some(Duration::from_secs(10))
        );
        assert_eq!(plaintext_pg.get_keepalives_retries(), Some(5));
        assert_eq!(
            plaintext_pg.get_tcp_user_timeout(),
            Some(&Duration::from_secs(30))
        );
    }

    #[test]
    fn idle_in_transaction_bound_refuses_values_the_server_cannot_hold() {
        let config = ConnectionConfig::require_tls(
            "postgresql://registry_runtime@registry.example/registry",
            valid_bounds(),
        )
        .expect("configuration parses");
        for timeout in [
            Duration::ZERO,
            Duration::from_micros(500),
            Duration::from_micros(1_500),
            Duration::from_millis(i32::MAX as u64 + 1),
        ] {
            assert!(matches!(
                config
                    .clone()
                    .with_idle_in_transaction_session_timeout(timeout),
                Err(PostgresKernelError::Configuration(_))
            ));
        }
    }
}
