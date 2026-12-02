// SPDX-License-Identifier: Apache-2.0
//! The administrator connection: URL rules, verified TLS or loopback plaintext, and bounded sessions.
//!
//! Nothing in this module echoes the URL, the password or a driver message
//! into an error. Errors name the rule that failed or the SQLSTATE.

use std::{future::Future, time::Duration};

use registry_platform_config::{DatabaseTransport, HostResolver};
use rustls::pki_types::{pem::PemObject as _, CertificateDer};
use tokio_postgres::{
    config::{Host, SslMode},
    Client, Config,
};
use tokio_postgres_rustls::MakeRustlsConnect;
use url::Url;

pub(crate) const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const STATEMENT_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const OPERATION_TIMEOUT: Duration = Duration::from_secs(15);
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const DEFAULT_PORT: u16 = 5432;

/// How the administrator session is protected.
#[derive(Clone)]
enum AdminTransport {
    Tls(MakeRustlsConnect),
    LoopbackPlaintext,
}

/// A validated administrator endpoint with its transport settings. `Debug`
/// prints the host, port, user and database only.
#[derive(Clone)]
pub struct AdminConfig {
    config: Config,
    transport: AdminTransport,
    host: String,
    port: u16,
}

/// Why an administrator URL, transport or CA file was refused. Each message
/// names the rule, never the URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdminConfigError {
    #[error("the PostgreSQL admin URL is not a parseable URL")]
    NotParseable,
    #[error("the PostgreSQL admin URL must be an absolute postgres:// or postgresql:// URL")]
    NotAPostgresUrl,
    #[error("the PostgreSQL admin URL must include an explicit host, user, and password")]
    MissingEndpointOrCredentials,
    #[error("the PostgreSQL admin URL must include one explicit database name")]
    MissingDatabase,
    #[error("the PostgreSQL admin URL must not override its endpoint or credentials in the query")]
    QueryOverridesEndpoint,
    #[error(
        "the PostgreSQL admin URL sslmode must be require or verify-full for \
         verified-tls, or disable for loopback-plaintext"
    )]
    UnsupportedSslMode,
    #[error("the PostgreSQL admin URL sslmode disagrees with database.transport")]
    SslModeDisagreesWithTransport,
    #[error(
        "the PostgreSQL admin URL host is not a numeric loopback address or localhost resolving \
         only to loopback addresses"
    )]
    PlaintextHostNotLoopback,
    #[error(
        "provisioning does not support private-network-plaintext; use verified-tls, \
         loopback-plaintext, or --print-sql"
    )]
    UnsupportedTransport,
    #[error("the PostgreSQL admin URL must not set sslrootcert; pass the CA PEM file instead")]
    SslRootCertInUrl,
    #[error(
        "the PostgreSQL admin URL has a query parameter that is not supported; \
         only connect_timeout and application_name are"
    )]
    UnsupportedQueryParameter,
    #[error("the PostgreSQL admin URL has an invalid query parameter value")]
    InvalidQueryValue,
    #[error("the PostgreSQL admin URL must name one TCP host, user, password, and database")]
    NotOneTcpEndpoint,
    #[error("the PostgreSQL CA PEM is invalid or holds no certificate")]
    CaInvalid,
    #[error("cannot initialize the PostgreSQL TLS provider")]
    TlsProvider,
    #[error("cannot load native roots for PostgreSQL TLS")]
    NativeRoots,
}

impl AdminConfigError {
    /// The diagnostic code of the report.
    pub fn code(&self) -> &'static str {
        match self {
            Self::CaInvalid | Self::TlsProvider | Self::NativeRoots => {
                "platform.provision.admin-ca-invalid"
            }
            Self::UnsupportedTransport => "platform.provision.transport-unsupported",
            Self::UnsupportedSslMode => "platform.database.unsupported-sslmode",
            _ => "platform.provision.admin-url-invalid",
        }
    }
}

/// Validates an administrator URL and builds its connection settings for
/// `transport`.
///
/// Under `verified-tls`, with `ca_pem` the server certificate must chain to it;
/// without `ca_pem`, the platform's native roots are used. Under
/// `loopback-plaintext`, the host is checked with the runtime's loopback rule
/// and the configuration is pinned to the checked numeric addresses so the
/// driver never resolves a name again. `private-network-plaintext` is refused.
pub fn admin_config_with_transport(
    url: &str,
    ca_pem: Option<&[u8]>,
    transport: DatabaseTransport,
) -> Result<AdminConfig, AdminConfigError> {
    admin_config_with_resolver(
        url,
        ca_pem,
        transport,
        &registry_platform_config::resolve_database_host,
    )
}

/// [`admin_config_with_transport`] with an explicit host resolver for tests.
pub fn admin_config_with_resolver(
    url: &str,
    ca_pem: Option<&[u8]>,
    transport: DatabaseTransport,
    resolve: &HostResolver,
) -> Result<AdminConfig, AdminConfigError> {
    if transport == DatabaseTransport::PrivateNetworkPlaintext {
        return Err(AdminConfigError::UnsupportedTransport);
    }
    let parsed = Url::parse(url).map_err(|_| AdminConfigError::NotParseable)?;
    if !matches!(parsed.scheme(), "postgres" | "postgresql")
        || parsed.cannot_be_a_base()
        || parsed.fragment().is_some()
    {
        return Err(AdminConfigError::NotAPostgresUrl);
    }
    if parsed.username().is_empty()
        || parsed.password().is_none_or(str::is_empty)
        || parsed.host().is_none()
    {
        return Err(AdminConfigError::MissingEndpointOrCredentials);
    }
    let database = parsed.path().strip_prefix('/').unwrap_or_default();
    if database.is_empty() || database.contains('/') {
        return Err(AdminConfigError::MissingDatabase);
    }
    if parsed.query_pairs().any(|(key, _)| {
        matches!(
            key.as_ref(),
            "host" | "hostaddr" | "port" | "user" | "password" | "dbname"
        )
    }) {
        return Err(AdminConfigError::QueryOverridesEndpoint);
    }
    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "sslmode" => match (transport, value.as_ref()) {
                (DatabaseTransport::VerifiedTls, "require" | "verify-full") => {}
                (DatabaseTransport::VerifiedTls, _) => {
                    return Err(AdminConfigError::UnsupportedSslMode);
                }
                (DatabaseTransport::LoopbackPlaintext, "disable") => {}
                (DatabaseTransport::LoopbackPlaintext, "require" | "verify-full") => {
                    return Err(AdminConfigError::SslModeDisagreesWithTransport);
                }
                (DatabaseTransport::LoopbackPlaintext, _) => {
                    return Err(AdminConfigError::UnsupportedSslMode);
                }
                (DatabaseTransport::PrivateNetworkPlaintext, _) => {
                    return Err(AdminConfigError::UnsupportedTransport);
                }
            },
            "sslrootcert" => return Err(AdminConfigError::SslRootCertInUrl),
            "connect_timeout" | "application_name" => {}
            _ => return Err(AdminConfigError::UnsupportedQueryParameter),
        }
    }

    let mut config = registry_platform_postgres::parse_database_url(
        parsed.as_str(),
        transport == DatabaseTransport::VerifiedTls,
    )
    .map_err(|error| {
        if matches!(
            error,
            registry_platform_config::DatabaseTransportError::Url(
                registry_platform_config::DatabaseUrlError::Invalid,
                _
            )
        ) {
            AdminConfigError::InvalidQueryValue
        } else {
            AdminConfigError::UnsupportedSslMode
        }
    })?;
    config.keepalives_idle(KEEPALIVE_IDLE);
    if config.get_hosts().len() != 1
        || !matches!(config.get_hosts().first(), Some(Host::Tcp(_)))
        || !config.get_hostaddrs().is_empty()
        || config.get_user().is_none_or(str::is_empty)
        || config.get_password().is_none_or(<[u8]>::is_empty)
        || config.get_dbname().is_none_or(str::is_empty)
    {
        return Err(AdminConfigError::NotOneTcpEndpoint);
    }
    apply_session_options(&mut config);

    let host = match config.get_hosts().first() {
        Some(Host::Tcp(host)) => host.clone(),
        _ => return Err(AdminConfigError::NotOneTcpEndpoint),
    };
    let port = config.get_ports().first().copied().unwrap_or(DEFAULT_PORT);
    match transport {
        DatabaseTransport::VerifiedTls => {
            config.ssl_mode(SslMode::Require);
            Ok(AdminConfig {
                config,
                transport: AdminTransport::Tls(tls_connector(ca_pem)?),
                host,
                port,
            })
        }
        DatabaseTransport::LoopbackPlaintext => {
            let mut pinned =
                registry_platform_postgres::loopback_postgres_connection(config, resolve)
                    .map_err(|_| AdminConfigError::PlaintextHostNotLoopback)?;
            pinned.ssl_mode(SslMode::Disable);
            Ok(AdminConfig {
                config: pinned,
                transport: AdminTransport::LoopbackPlaintext,
                host,
                port,
            })
        }
        DatabaseTransport::PrivateNetworkPlaintext => Err(AdminConfigError::UnsupportedTransport),
    }
}

/// Validates an administrator URL and builds its verified-TLS settings.
///
/// With `ca_pem`, the server certificate must chain to it. Without, the
/// platform's native roots are used. The connection requires verified TLS.
pub fn admin_config(url: &str, ca_pem: Option<&[u8]>) -> Result<AdminConfig, AdminConfigError> {
    admin_config_with_transport(url, ca_pem, DatabaseTransport::VerifiedTls)
}

impl AdminConfig {
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn user(&self) -> &str {
        self.config.get_user().unwrap_or_default()
    }

    /// The database the administrator URL names.
    pub fn database(&self) -> &str {
        self.config.get_dbname().unwrap_or_default()
    }

    /// Opens a session to `database` as the administrator.
    pub(crate) async fn connect(&self, database: Option<&str>) -> Result<Session, ConnectFailure> {
        let mut config = self.config.clone();
        if let Some(database) = database {
            config.dbname(database);
        }
        Session::open(&config, &self.transport).await
    }

    /// Opens a session to `database` as another role, over the same endpoint.
    pub(crate) async fn connect_as(
        &self,
        database: &str,
        role: &str,
        password: &str,
    ) -> Result<Session, ConnectFailure> {
        let mut config = self.config.clone();
        config.dbname(database).user(role).password(password);
        Session::open(&config, &self.transport).await
    }
}

#[cfg(feature = "test-support")]
impl AdminConfig {
    /// Opens a session to `database` whose connection task runs on the current
    /// runtime for as long as the client lives. The failure is the driver's,
    /// which carries neither the URL nor the password.
    pub(crate) async fn connect_detached(
        &self,
        database: Option<&str>,
    ) -> Result<Client, tokio_postgres::Error> {
        let mut config = self.config.clone();
        if let Some(database) = database {
            config.dbname(database);
        }
        match &self.transport {
            AdminTransport::Tls(tls) => {
                let (client, connection) = config.connect(tls.clone()).await?;
                tokio::spawn(connection);
                Ok(client)
            }
            AdminTransport::LoopbackPlaintext => {
                let (client, connection) = config.connect(tokio_postgres::NoTls).await?;
                tokio::spawn(connection);
                Ok(client)
            }
        }
    }
}

impl std::fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user())
            .field("database", &self.database())
            .finish_non_exhaustive()
    }
}

/// Startup options for every administrator session: the statement deadline and
/// the CREATEROLE self-grant. The comma in the self-grant value is not a
/// separator for the server's startup option parser, which splits on spaces.
fn apply_session_options(config: &mut Config) {
    let added = format!(
        "-c statement_timeout={} -c createrole_self_grant={}",
        STATEMENT_TIMEOUT.as_millis(),
        crate::sql::CREATEROLE_SELF_GRANT
    );
    if let Some(existing) = config.get_options().filter(|value| !value.is_empty()) {
        config.options(format!("{existing} {added}"));
    } else {
        config.options(added);
    }
}

fn tls_connector(ca_pem: Option<&[u8]>) -> Result<MakeRustlsConnect, AdminConfigError> {
    let provider = rustls::crypto::ring::default_provider();
    if provider.install_default().is_err()
        && rustls::crypto::CryptoProvider::get_default().is_none()
    {
        return Err(AdminConfigError::TlsProvider);
    }

    if let Some(pem) = ca_pem {
        let mut roots = rustls::RootCertStore::empty();
        let mut count = 0usize;
        for certificate in CertificateDer::pem_slice_iter(pem) {
            let certificate = certificate.map_err(|_| AdminConfigError::CaInvalid)?;
            roots
                .add(certificate)
                .map_err(|_| AdminConfigError::CaInvalid)?;
            count += 1;
        }
        if count == 0 {
            return Err(AdminConfigError::CaInvalid);
        }
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(MakeRustlsConnect::new(config))
    } else {
        MakeRustlsConnect::with_native_certs()
            .map(|value| value.0)
            .map_err(|_| AdminConfigError::NativeRoots)
    }
}

/// Why a session could not be opened. Carries the SQLSTATE when the server
/// answered, never the driver's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConnectFailure {
    pub sqlstate: Option<String>,
}

/// One open session. Dropping it ends the connection task.
pub(crate) struct Session {
    pub client: Client,
    task: tokio::task::JoinHandle<Result<(), tokio_postgres::Error>>,
}

impl Session {
    async fn open(config: &Config, transport: &AdminTransport) -> Result<Self, ConnectFailure> {
        match transport {
            AdminTransport::Tls(tls) => {
                let attempt =
                    tokio::time::timeout(CONNECTION_TIMEOUT, config.connect(tls.clone())).await;
                match attempt {
                    Ok(Ok((client, connection))) => Ok(Self {
                        client,
                        task: tokio::spawn(connection),
                    }),
                    Ok(Err(error)) => Err(ConnectFailure {
                        sqlstate: error.code().map(|code| code.code().to_owned()),
                    }),
                    Err(_) => Err(ConnectFailure { sqlstate: None }),
                }
            }
            AdminTransport::LoopbackPlaintext => {
                let attempt =
                    tokio::time::timeout(CONNECTION_TIMEOUT, config.connect(tokio_postgres::NoTls))
                        .await;
                match attempt {
                    Ok(Ok((client, connection))) => Ok(Self {
                        client,
                        task: tokio::spawn(connection),
                    }),
                    Ok(Err(error)) => Err(ConnectFailure {
                        sqlstate: error.code().map(|code| code.code().to_owned()),
                    }),
                    Err(_) => Err(ConnectFailure { sqlstate: None }),
                }
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// How one database call ended, without the driver's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CallFailure {
    /// The server answered with this SQLSTATE.
    Server { sqlstate: String },
    /// The deadline passed or the connection broke: whether the server
    /// applied the call is unknown.
    Unconfirmed,
}

impl CallFailure {
    pub(crate) fn lacks_privilege(&self) -> bool {
        matches!(self, Self::Server { sqlstate } if sqlstate == "42501")
    }
}

pub(crate) async fn bounded_call<T>(
    future: impl Future<Output = Result<T, tokio_postgres::Error>>,
) -> Result<T, CallFailure> {
    match tokio::time::timeout(OPERATION_TIMEOUT, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(match error.as_db_error() {
            Some(db) => CallFailure::Server {
                sqlstate: db.code().code().to_owned(),
            },
            None => CallFailure::Unconfirmed,
        }),
        Err(_) => Err(CallFailure::Unconfirmed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "postgresql://admin:secret-pw@db.example:5433/postgres";

    /// A throwaway self-signed CA certificate. Only its structure matters here.
    fn test_ca_pem() -> &'static str {
        "-----BEGIN CERTIFICATE-----\n\
         MIIDGzCCAgOgAwIBAgIUXGhkX0Z058UoUVAxJidqxKazAaQwDQYJKoZIhvcNAQEL\n\
         BQAwHTEbMBkGA1UEAwwSbTMtczIgdGhyb3dhd2F5IENBMB4XDTI2MTEyNzAwMzA1\n\
         NVoXDTI2MTEyOTAwMzA1NVowHTEbMBkGA1UEAwwSbTMtczIgdGhyb3dhd2F5IENB\n\
         MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsKgPCAb1XWG8zeCpVIrg\n\
         IkAHtIqq7KlkqgGhTDBLTwFMoyBlnHUT+3qd87+0scqpv0IJA38DthaVVOo3UUkg\n\
         pPUBZySYSljOAfkDvBdJ3ev40Ww8uFl9br/XlWrrskfwC1HAjswdAzRUMSqnV/wH\n\
         In5Sb++75rnZbfUUYBbHcvT2MLlULWX98wDFGQXbEMvWbPsDlzFmYga3K98XUQDr\n\
         clbDEFACakpK2SpKFPS2azvfnRehN28eOauBlRbRHnZcS1gLDeqmnRviJoYsoOvE\n\
         tYIMN+YZCaSNZUpuD7bN1iHGOeTBDatT7ZSwArKDBV0yJHbhi/6nfPka/M3e8b1/\n\
         xQIDAQABo1MwUTAdBgNVHQ4EFgQUeaMUxXla07H5aYfj7dYnVJlTKHYwHwYDVR0j\n\
         BBgwFoAUeaMUxXla07H5aYfj7dYnVJlTKHYwDwYDVR0TAQH/BAUwAwEB/zANBgkq\n\
         hkiG9w0BAQsFAAOCAQEACC7s1MOYnU7322I3dvweCuwJvZ7a1T6KO0GyaMsw1uZZ\n\
         2vvaTrJgQBDi5n4/pNOgx9ZzQxyBQR7QvVEV/z20x/gVOH1uQq9gQnMGAA+rFdHR\n\
         LgoNLe1zY6THUkD4l+KWQgraUKtAf0Ko1ruLrrMbH4tq3w6bJX7KeHrWsKDY04/d\n\
         /HyACVlWnoGeuyPppd6009SuMwQvKMUDz+UU55Jj49FLHWAH9V9AbuLmHkbdKQ1x\n\
         qE5kizB4UytufC/y99522L3p2bD0pAvHSxDIXYtAlC3Fx4XyFbT+5/JY3hYRwbfs\n\
         6NlpU4TdevxbiVlIM5anyYHY+yhBKdIQH1D+0lOfvw==\n\
         -----END CERTIFICATE-----\n"
    }

    fn refused(url: &str) -> AdminConfigError {
        admin_config(url, Some(b"")).expect_err("the URL should be refused")
    }

    #[test]
    fn url_rules_are_named_and_never_echo_the_url() {
        let cases = [
            ("not a url", AdminConfigError::NotParseable),
            ("mysql://a:b@h/db", AdminConfigError::NotAPostgresUrl),
            (
                "postgresql://h/db",
                AdminConfigError::MissingEndpointOrCredentials,
            ),
            (
                "postgresql://a:secret-pw@h/",
                AdminConfigError::MissingDatabase,
            ),
            (
                "postgresql://a:secret-pw@h/db?port=1",
                AdminConfigError::QueryOverridesEndpoint,
            ),
            (
                "postgresql://a:secret-pw@h/db?sslmode=disable",
                AdminConfigError::UnsupportedSslMode,
            ),
            (
                "postgresql://a:secret-pw@h/db?sslmode=verify-ca",
                AdminConfigError::UnsupportedSslMode,
            ),
            (
                "postgresql://a:secret-pw@h/db?sslrootcert=/x",
                AdminConfigError::SslRootCertInUrl,
            ),
            (
                "postgresql://a:secret-pw@h/db?options=x",
                AdminConfigError::UnsupportedQueryParameter,
            ),
            (
                "postgresql://a:secret-pw@h/db?connect_timeout=soon",
                AdminConfigError::InvalidQueryValue,
            ),
        ];
        for (url, expected) in cases {
            let error = refused(url);
            // The CA is checked after the URL, so a URL rule is what fires first.
            assert_eq!(error, expected, "{url}");
            let code = if expected == AdminConfigError::UnsupportedSslMode {
                "platform.database.unsupported-sslmode"
            } else {
                "platform.provision.admin-url-invalid"
            };
            assert_eq!(error.code(), code);
            assert!(!error.to_string().contains("secret-pw"));
            assert!(!format!("{error:?}").contains("secret-pw"));
        }
    }

    #[test]
    fn a_ca_without_certificates_is_refused_with_its_own_code() {
        let error = admin_config(URL, Some(b"")).unwrap_err();
        assert_eq!(error, AdminConfigError::CaInvalid);
        assert_eq!(error.code(), "platform.provision.admin-ca-invalid");
        let error = admin_config(URL, Some(b"not a certificate")).unwrap_err();
        assert_eq!(error, AdminConfigError::CaInvalid);
    }

    #[test]
    fn debug_prints_the_endpoint_and_no_password() {
        let ca = test_ca_pem();
        let config = admin_config(URL, Some(ca.as_bytes())).expect("valid administrator URL");
        let printed = format!("{config:?}");
        assert!(printed.contains("db.example"));
        assert!(printed.contains("5433"));
        assert!(!printed.contains("secret-pw"));
        assert_eq!(config.host(), "db.example");
        assert_eq!(config.port(), 5433);
        assert_eq!(config.user(), "admin");
        assert_eq!(config.database(), "postgres");
    }

    #[test]
    fn session_options_carry_the_deadline_and_the_self_grant() {
        let ca = test_ca_pem();
        let config = admin_config(URL, Some(ca.as_bytes())).expect("valid administrator URL");
        let options = config.config.get_options().expect("options are set");
        assert!(options.contains("statement_timeout=10000"));
        assert!(options.contains("createrole_self_grant=set,inherit"));
    }

    #[test]
    fn the_port_defaults_to_5432() {
        let ca = test_ca_pem();
        let config = admin_config("postgresql://a:secret-pw@h/db", Some(ca.as_bytes()))
            .expect("valid administrator URL");
        assert_eq!(config.port(), 5432);
    }

    #[test]
    fn loopback_plaintext_accepts_numeric_loopback_hosts_and_pins_hostaddr() {
        let fail_resolve = |_: &str| -> std::io::Result<Vec<std::net::IpAddr>> {
            panic!("literal must not resolve")
        };
        for (url, expected_ip, expected_host) in [
            (
                "postgresql://admin:secret-pw@127.0.0.1:5433/postgres",
                std::net::IpAddr::from([127, 0, 0, 1]),
                "127.0.0.1",
            ),
            (
                "postgresql://admin:secret-pw@127.0.0.1:5433/postgres?sslmode=disable",
                std::net::IpAddr::from([127, 0, 0, 1]),
                "127.0.0.1",
            ),
            (
                "postgresql://admin:secret-pw@[::1]:5433/postgres",
                std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
                "::1",
            ),
        ] {
            let config = admin_config_with_resolver(
                url,
                None,
                DatabaseTransport::LoopbackPlaintext,
                &fail_resolve,
            )
            .unwrap_or_else(|error| panic!("loopback URL refused ({url}): {error}"));
            assert_eq!(config.host(), expected_host);
            assert_eq!(config.port(), 5433);
            assert_eq!(config.config.get_ssl_mode(), SslMode::Disable);
            assert!(config.config.get_hosts().is_empty());
            assert_eq!(config.config.get_hostaddrs(), &[expected_ip]);
            assert!(!format!("{config:?}").contains("secret-pw"));
        }
    }

    #[test]
    fn loopback_plaintext_pins_localhost_and_refuses_non_loopback_hosts() {
        let loopback_resolve = |name: &str| -> std::io::Result<Vec<std::net::IpAddr>> {
            assert_eq!(name, "localhost");
            Ok(vec![
                std::net::IpAddr::from([127, 0, 0, 1]),
                std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
            ])
        };
        let config = admin_config_with_resolver(
            "postgresql://admin:secret-pw@localhost:5433/postgres",
            None,
            DatabaseTransport::LoopbackPlaintext,
            &loopback_resolve,
        )
        .expect("localhost resolving only to loopback is accepted");
        assert_eq!(config.host(), "localhost");
        assert!(config.config.get_hosts().is_empty());
        assert_eq!(
            config.config.get_hostaddrs(),
            &[
                std::net::IpAddr::from([127, 0, 0, 1]),
                std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
            ]
        );

        let mixed_resolve = |_: &str| -> std::io::Result<Vec<std::net::IpAddr>> {
            Ok(vec![
                std::net::IpAddr::from([127, 0, 0, 1]),
                std::net::IpAddr::from([10, 0, 0, 5]),
            ])
        };
        let error = admin_config_with_resolver(
            "postgresql://admin:secret-pw@localhost:5433/postgres",
            None,
            DatabaseTransport::LoopbackPlaintext,
            &mixed_resolve,
        )
        .expect_err("localhost resolving to a non-loopback address is refused");
        assert_eq!(error.code(), "platform.provision.admin-url-invalid");
        assert!(!error.to_string().contains("secret-pw"));

        let empty_resolve = |_: &str| -> std::io::Result<Vec<std::net::IpAddr>> { Ok(vec![]) };
        let error = admin_config_with_resolver(
            "postgresql://admin:secret-pw@localhost:5433/postgres",
            None,
            DatabaseTransport::LoopbackPlaintext,
            &empty_resolve,
        )
        .expect_err("unresolvable localhost is refused");
        assert_eq!(error.code(), "platform.provision.admin-url-invalid");

        for non_loopback in [
            "postgresql://admin:secret-pw@db.example:5433/postgres",
            "postgresql://admin:secret-pw@10.0.0.5:5433/postgres",
        ] {
            let error = admin_config_with_resolver(
                non_loopback,
                None,
                DatabaseTransport::LoopbackPlaintext,
                &loopback_resolve,
            )
            .expect_err("non-loopback host is refused");
            assert_eq!(error.code(), "platform.provision.admin-url-invalid");
            assert!(!error.to_string().contains("secret-pw"));
        }
    }

    #[test]
    fn loopback_plaintext_refuses_tls_sslmode_and_private_network_is_refused() {
        let fail_resolve =
            |_: &str| -> std::io::Result<Vec<std::net::IpAddr>> { panic!("must not resolve") };
        for mode in ["require", "verify-ca", "verify-full", "allow", "prefer"] {
            let error = admin_config_with_resolver(
                &format!("postgresql://admin:secret-pw@127.0.0.1:5433/postgres?sslmode={mode}"),
                None,
                DatabaseTransport::LoopbackPlaintext,
                &fail_resolve,
            )
            .expect_err("disagreeing or weak sslmode is refused");
            let expected = if matches!(mode, "require" | "verify-full") {
                AdminConfigError::SslModeDisagreesWithTransport
            } else {
                AdminConfigError::UnsupportedSslMode
            };
            assert_eq!(error, expected, "{mode}");
            assert!(!error.to_string().contains("secret-pw"));
        }

        let error = admin_config_with_resolver(
            "postgresql://admin:secret-pw@10.0.0.5:5433/postgres",
            None,
            DatabaseTransport::PrivateNetworkPlaintext,
            &fail_resolve,
        )
        .expect_err("private-network-plaintext is refused");
        assert_eq!(error.code(), "platform.provision.transport-unsupported");
        assert!(!error.to_string().contains("secret-pw"));
    }
}
