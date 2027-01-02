// SPDX-License-Identifier: Apache-2.0

use std::{
    cell::Cell,
    collections::BTreeSet,
    future::Future,
    net::IpAddr,
    thread,
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_platform_config::{DatabaseTransport, HostResolver};
use registry_platform_provision::{
    admin_config as shared_admin_config, execute_recording_on, plan_with_policy_roles,
    sql::{owned_schema_sql, quote_identifier, quote_literal},
    verify_logins, AdminConfig, DerivedPolicyRole, Mode, Plan, PolicyRolePlan, Probe,
    ProductDatabase, ProvisionError, ProvisionTarget, RoleCredential, SchemaLayout, Scope, Spatial,
    StatementOutcome,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::runtime::{Builder, Runtime};
use tokio_postgres::{
    config::{Host, SslMode},
    error::SqlState,
    Client, Config,
};
use tokio_postgres_rustls::MakeRustlsConnect;
use url::{Host as UrlHost, Url};
use zeroize::Zeroizing;

mod journal;

const BREG_SCHEMAS: [&str; 5] = [
    "registry_internal",
    "registry_data",
    "registry_source",
    "registry_derived",
    "registry_context",
];
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
const STATEMENT_TIMEOUT: Duration = Duration::from_secs(10);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(15);
const CLEANUP_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);
/// The first and longest pauses before a refused database drop is retried.
const DROP_RETRY_FIRST_PAUSE: Duration = Duration::from_millis(100);
const DROP_RETRY_MAX_PAUSE: Duration = Duration::from_secs(1);
/// A separate short allowance for diagnostic reads, shared across the same
/// cleanup attempt if its mutation deadline has passed.
const CLEANUP_REPORT_TIMEOUT: Duration = Duration::from_secs(2);
/// Counts the other backends in a database by type, without names. Without
/// `pg_read_all_stats` the administrator cannot read the type of a backend
/// whose role it does not hold, so such a backend is counted by whether it
/// has a role at all. Use fixed categories for extension-defined backend
/// types. Count object locks separately, since their holders may be
/// connected to the maintenance database instead.
const DATABASE_DROP_ACTIVITY_QUERY: &str = "SELECT 'backend', \
       CASE WHEN backend_type IN ('client backend', 'autovacuum worker', \
                  'logical replication worker', 'parallel worker', 'walsender') THEN backend_type \
            WHEN backend_type IS NOT NULL THEN 'other PostgreSQL backend' \
            WHEN usesysid IS NULL THEN 'background process without a role' \
            ELSE 'session of a role this administrator does not hold' END, \
       count(*) \
  FROM pg_catalog.pg_stat_activity \
 WHERE datname = $1 AND pid <> pg_catalog.pg_backend_pid() \
 GROUP BY 2 \
 UNION ALL \
 SELECT 'lock', (CASE WHEN granted THEN 'held ' ELSE 'waiting ' END) || mode, count(*) \
   FROM pg_catalog.pg_locks \
  WHERE locktype = 'object' AND classid = 'pg_catalog.pg_database'::regclass \
    AND objid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = $1) \
 GROUP BY granted, mode ORDER BY 1, 2";
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const RECOVERY_IDENTITY_QUERY: &str = "SELECT system_identifier, \
       pg_catalog.current_database()::text \
  FROM pg_catalog.pg_control_system()";
/// Lets a role holding CREATEROLE use the roles it creates. PostgreSQL 16 and
/// later grant such a creator only ADMIN on them, which is not enough for
/// `CREATE SCHEMA ... AUTHORIZATION` or `CREATE DATABASE ... OWNER`.
const CREATEROLE_SELF_GRANT: &str = "set,inherit";
/// Mirrors the BReg kernel's supported PostGIS floor
/// (`MIN_POSTGIS_MAJOR` and `MIN_POSTGIS_MINOR` in
/// `registry-breg/src/postgres/roles.rs`), so the runner can name it before
/// the kernel refuses with a generic connection error.
const MIN_POSTGIS: (u32, u32) = (3, 5);

async fn bounded_connection<T>(
    connection: impl Future<Output = std::result::Result<T, tokio_postgres::Error>>,
    timeout: Duration,
) -> Result<T> {
    tokio::time::timeout(timeout, connection)
        .await
        .map_err(|_| anyhow!("the PostgreSQL connection handshake timed out"))?
        .context("the PostgreSQL connection handshake failed")
}

#[derive(Debug, thiserror::Error)]
enum OperationFailure {
    #[error("the PostgreSQL {operation} operation exceeded its I/O deadline")]
    IoDeadline { operation: &'static str },
    #[error(
        "the PostgreSQL {operation} operation was canceled or exceeded its statement deadline"
    )]
    StatementDeadline { operation: &'static str },
    #[error("the PostgreSQL {operation} operation failed")]
    PostgreSql {
        operation: &'static str,
        #[source]
        source: tokio_postgres::Error,
    },
}

impl OperationFailure {
    fn postgres(operation: &'static str, source: tokio_postgres::Error) -> Self {
        if source.code() == Some(&tokio_postgres::error::SqlState::QUERY_CANCELED) {
            Self::StatementDeadline { operation }
        } else {
            Self::PostgreSql { operation, source }
        }
    }

    fn lacks_privilege(&self) -> bool {
        matches!(self, Self::PostgreSql { source, .. }
            if source.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE))
    }

    fn effect_is_unconfirmed(&self) -> bool {
        matches!(self, Self::IoDeadline { .. })
            || matches!(self, Self::PostgreSql { source, .. } if source.as_db_error().is_none())
    }

    fn is_deadline(&self) -> bool {
        matches!(
            self,
            Self::IoDeadline { .. } | Self::StatementDeadline { .. }
        )
    }
}

async fn bounded_operation<T>(
    operation: &'static str,
    future: impl Future<Output = std::result::Result<T, tokio_postgres::Error>>,
    timeout: Duration,
) -> std::result::Result<T, OperationFailure> {
    match tokio::time::timeout(timeout, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(OperationFailure::postgres(operation, error)),
        Err(_) => Err(OperationFailure::IoDeadline { operation }),
    }
}

fn lacks_privilege(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<OperationFailure>())
        .any(OperationFailure::lacks_privilege)
}

#[derive(Debug, thiserror::Error)]
#[error("the PostgreSQL cleanup operation could not be confirmed on retry ({first})")]
struct CleanupRetryFailure {
    first: OperationFailure,
    #[source]
    retry: anyhow::Error,
}

fn cleanup_timed_out(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<OperationFailure>()
            .is_some_and(OperationFailure::is_deadline)
            || cause
                .downcast_ref::<CleanupRetryFailure>()
                .is_some_and(|failure| failure.first.is_deadline())
    })
}

/// Keep our operation labels and PostgreSQL's error code. Server error text
/// can carry role names, hostnames or values that do not belong in a report.
fn cleanup_error_detail(error: &anyhow::Error) -> String {
    let mut parts = Vec::new();
    for cause in error.chain() {
        if let Some(postgres) = cause.downcast_ref::<tokio_postgres::Error>() {
            if let Some(code) = postgres.code() {
                let detail = match *code {
                    SqlState::INSUFFICIENT_PRIVILEGE
                        if postgres.as_db_error().is_some_and(|error| {
                            error.message() == "permission denied to terminate process"
                        }) =>
                    {
                        "permission denied to terminate process"
                    }
                    SqlState::DEPENDENT_OBJECTS_STILL_EXIST => {
                        "dependent database objects still exist"
                    }
                    _ => "server refused the operation",
                };
                parts.push(format!("{detail} (SQLSTATE {})", code.code()));
            }
            break;
        }
        parts.push(cause.to_string());
    }
    parts.join(": ")
}

fn retain_create_acquisition<T>(
    acquisitions: &mut Vec<Acquisition>,
    acquisition: Acquisition,
    created: &std::result::Result<T, OperationFailure>,
) {
    if created.is_ok()
        || created
            .as_ref()
            .is_err_and(OperationFailure::effect_is_unconfirmed)
    {
        acquisitions.push(acquisition);
    }
}

/// Startup options for every administrator session: the statement deadline and
/// the CREATEROLE self-grant. The comma in the self-grant value is not a
/// separator for the server's startup option parser, which splits on spaces.
fn apply_session_options(config: &mut Config) {
    let added = format!(
        "-c statement_timeout={} -c createrole_self_grant={CREATEROLE_SELF_GRANT}",
        STATEMENT_TIMEOUT.as_millis()
    );
    if let Some(existing) = config.get_options().filter(|value| !value.is_empty()) {
        config.options(format!("{existing} {added}"));
    } else {
        config.options(added);
    }
}

fn postgis_version_supported(version: &str) -> bool {
    let mut parts = version.split('.');
    let mut next = || parts.next().and_then(|value| value.parse::<u32>().ok());
    match (next(), next()) {
        (Some(major), Some(minor)) => (major, minor) >= MIN_POSTGIS,
        _ => false,
    }
}

/// Refuses a spatial BReg run when the server does not offer a supported
/// PostGIS. `available` is the `default_version` of the `postgis` row in
/// `pg_available_extensions`, or `None` when there is no such row.
fn require_postgis(available: Option<&str>) -> Result<()> {
    match available {
        None => bail!(
            "spatial BReg needs PostGIS {}.{} or later installed on the PostgreSQL server; \
             the server does not offer the postgis extension",
            MIN_POSTGIS.0,
            MIN_POSTGIS.1
        ),
        Some(version) if !postgis_version_supported(version) => bail!(
            "spatial BReg needs PostGIS {}.{} or later installed on the PostgreSQL server; \
             the server offers {version}",
            MIN_POSTGIS.0,
            MIN_POSTGIS.1
        ),
        Some(_) => Ok(()),
    }
}

fn remaining_timeout(deadline: Instant, maximum: Duration) -> Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        bail!("the PostgreSQL operation deadline expired");
    }
    Ok(remaining.min(maximum))
}

fn ownership_lock_statement(run_id: &str) -> Result<String> {
    let prefix = run_id
        .get(..16)
        .context("the database run id cannot form an ownership lock")?;
    let key = u64::from_str_radix(prefix, 16)
        .context("the validated database run id cannot form an ownership lock")?
        as i64;
    Ok(format!("SELECT pg_advisory_lock({key})"))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct RecoveryIdentity {
    system_identifier: i64,
    database: String,
}

fn require_recovery_identity(expected: &RecoveryIdentity, actual: &RecoveryIdentity) -> Result<()> {
    if expected.system_identifier != actual.system_identifier {
        bail!(
            "this run belongs to a different PostgreSQL cluster; use the administrator URL from startup"
        );
    }
    if expected.database != actual.database {
        bail!(
            "this run belongs to a different PostgreSQL maintenance database; use the administrator URL from startup"
        );
    }
    Ok(())
}

fn read_recovery_identity(
    runtime: &Runtime,
    client: &Client,
    deadline: Instant,
) -> Result<RecoveryIdentity> {
    let row = runtime
        .block_on(bounded_operation(
            "recovery identity check",
            client.query_one(RECOVERY_IDENTITY_QUERY, &[]),
            remaining_timeout(deadline, OPERATION_TIMEOUT)?,
        ))
        .map_err(anyhow::Error::new)
        .context(
            "cannot identify the PostgreSQL cluster; the administrator must be allowed to execute pg_catalog.pg_control_system()",
        )?;
    Ok(RecoveryIdentity {
        system_identifier: row
            .try_get(0)
            .context("cannot read the PostgreSQL cluster identifier")?,
        database: row
            .try_get(1)
            .context("cannot read the PostgreSQL administrator database name")?,
    })
}

type AdminConnectionTask = tokio::task::JoinHandle<Result<(), tokio_postgres::Error>>;

#[derive(Clone)]
enum AdminTransport {
    Tls(MakeRustlsConnect),
    Plaintext,
}

impl AdminTransport {
    async fn connect(
        &self,
        config: &Config,
        timeout: Duration,
    ) -> Result<(Client, AdminConnectionTask)> {
        match self {
            Self::Tls(tls) => {
                let (client, connection) =
                    bounded_connection(config.connect(tls.clone()), timeout).await?;
                Ok((client, tokio::spawn(connection)))
            }
            Self::Plaintext => {
                let (client, connection) =
                    bounded_connection(config.connect(tokio_postgres::NoTls), timeout).await?;
                Ok((client, tokio::spawn(connection)))
            }
        }
    }
}

fn connect_admin_session(
    runtime: &Runtime,
    config: &Config,
    transport: &AdminTransport,
    expected_identity: Option<&RecoveryIdentity>,
    deadline: Instant,
) -> Result<(Client, AdminConnectionTask, RecoveryIdentity)> {
    let (client, connection_task) = runtime
        .block_on(transport.connect(config, remaining_timeout(deadline, CONNECTION_TIMEOUT)?))?;
    let identity = match read_recovery_identity(runtime, &client, deadline) {
        Ok(identity) => identity,
        Err(error) => {
            connection_task.abort();
            return Err(error);
        }
    };
    if let Some(expected) = expected_identity {
        if let Err(error) = require_recovery_identity(expected, &identity) {
            connection_task.abort();
            return Err(error);
        }
    }
    Ok((client, connection_task, identity))
}

fn open_admin_session(
    runtime: &Runtime,
    config: &Config,
    transport: &AdminTransport,
    ownership_lock: &str,
    expected_identity: Option<&RecoveryIdentity>,
    deadline: Instant,
) -> Result<(Client, AdminConnectionTask, RecoveryIdentity)> {
    // PostgreSQL advisory locks are scoped to one cluster and database. Bind
    // both before acquiring the lock, or the same run id at another target
    // could appear to be exclusively owned.
    let (client, connection_task, identity) =
        connect_admin_session(runtime, config, transport, expected_identity, deadline)?;
    let locked = runtime.block_on(bounded_operation(
        "run ownership lock acquisition",
        client.batch_execute(ownership_lock),
        remaining_timeout(deadline, OPERATION_TIMEOUT)?,
    ));
    if let Err(error) = locked {
        connection_task.abort();
        return Err(error).context("cannot acquire the PostgreSQL run ownership lock");
    }
    Ok((client, connection_task, identity))
}

fn open_plaintext_candidates<T>(
    admin_url: &str,
    addresses: &[IpAddr],
    mut open: impl FnMut(&Config) -> Result<T>,
) -> Result<(Config, Endpoint, T)> {
    let mut last_error = None;
    for &address in addresses {
        let (mut candidate, endpoint) =
            admin_config_with_resolver(admin_url, &move |_| Ok(vec![address]))?;
        apply_session_options(&mut candidate);
        match open(&candidate) {
            Ok(session) => return Ok((candidate, endpoint, session)),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("no checked plaintext PostgreSQL address answered")))
}

#[derive(Clone)]
pub(super) struct DatabaseUrls {
    pub runtime: String,
    pub migration: String,
    pub transport: DatabaseTransport,
}

#[derive(Clone)]
enum Acquisition {
    Database(String),
    Role(String),
}

pub(super) struct Database {
    client: Client,
    _connection_task: AdminConnectionTask,
    admin_session_failed: bool,
    transport: AdminTransport,
    admin_config: Config,
    provision_admin: Option<AdminConfig>,
    ownership_lock: String,
    recovery_identity: RecoveryIdentity,
    endpoint: Endpoint,
    run_id: String,
    project_key: Option<String>,
    recovery_slot: Option<String>,
    acquisitions: Vec<Acquisition>,
    runtime: Runtime,
}

#[derive(Clone)]
struct Endpoint {
    host: UrlHost<String>,
    port: Option<u16>,
    transport: DatabaseTransport,
}

impl Endpoint {
    fn product_url(&self, database: &str, user: &str, password: &str) -> Result<String> {
        let mut url =
            Url::parse("postgresql://localhost/").expect("the fixed PostgreSQL URL base is valid");
        match &self.host {
            UrlHost::Domain(host) => url.set_host(Some(host)).map_err(|_| {
                anyhow!("the PostgreSQL host cannot be represented in a product URL")
            })?,
            UrlHost::Ipv4(address) => url.set_ip_host((*address).into()).map_err(|_| {
                anyhow!("the PostgreSQL host cannot be represented in a product URL")
            })?,
            UrlHost::Ipv6(address) => url.set_ip_host((*address).into()).map_err(|_| {
                anyhow!("the PostgreSQL host cannot be represented in a product URL")
            })?,
        }
        url.set_port(self.port)
            .map_err(|_| anyhow!("the PostgreSQL port cannot be represented in a product URL"))?;
        url.set_username(user)
            .map_err(|_| anyhow!("the generated PostgreSQL role cannot be represented in a URL"))?;
        url.set_password(Some(password)).map_err(|_| {
            anyhow!("the generated PostgreSQL password cannot be represented in a URL")
        })?;
        url.set_path(&format!("/{database}"));
        match self.transport {
            DatabaseTransport::VerifiedTls => {
                url.query_pairs_mut().append_pair("sslmode", "require");
            }
            DatabaseTransport::LoopbackPlaintext | DatabaseTransport::PrivateNetworkPlaintext => {
                url.query_pairs_mut().append_pair("sslmode", "disable");
            }
        }
        Ok(url.into())
    }
}

impl Database {
    pub(super) fn connect(admin_url: &str, ca_pem: Option<&[u8]>, run_id: &str) -> Result<Self> {
        Self::connect_checked(admin_url, ca_pem, run_id, None)
    }

    pub(super) fn connect_for_recovery(
        admin_url: &str,
        ca_pem: Option<&[u8]>,
        run_id: &str,
        expected_identity: &RecoveryIdentity,
    ) -> Result<Self> {
        Self::connect_checked(admin_url, ca_pem, run_id, Some(expected_identity))
    }

    fn connect_checked(
        admin_url: &str,
        ca_pem: Option<&[u8]>,
        run_id: &str,
        expected_identity: Option<&RecoveryIdentity>,
    ) -> Result<Self> {
        validate_run_id(run_id)?;
        let (mut admin_config, endpoint) = admin_config(admin_url)?;
        apply_session_options(&mut admin_config);
        let transport = match endpoint.transport {
            DatabaseTransport::VerifiedTls => AdminTransport::Tls(tls_connector(ca_pem)?),
            DatabaseTransport::LoopbackPlaintext | DatabaseTransport::PrivateNetworkPlaintext => {
                if ca_pem.is_some() {
                    bail!(
                        "RSTACK_DEV_DATABASE_CA cannot be set when the PostgreSQL administrator \
                         URL selects plaintext"
                    );
                }
                AdminTransport::Plaintext
            }
        };
        let session_context = match endpoint.transport {
            DatabaseTransport::LoopbackPlaintext => {
                "cannot establish the PostgreSQL administrator session over loopback plaintext"
            }
            DatabaseTransport::PrivateNetworkPlaintext => {
                "cannot establish the PostgreSQL administrator session over private network plaintext"
            }
            DatabaseTransport::VerifiedTls => {
                "cannot establish the PostgreSQL administrator session over verified TLS"
            }
        };
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .context("cannot initialize the PostgreSQL executor")?;
        let ownership_lock = ownership_lock_statement(run_id)?;
        let session_deadline = Instant::now() + CLEANUP_ATTEMPT_TIMEOUT;
        let (admin_config, endpoint, client, connection_task, recovery_identity) =
            if matches!(transport, AdminTransport::Plaintext)
                && admin_config.get_hostaddrs().len() > 1
            {
                let (config, endpoint, (client, task, identity)) = open_plaintext_candidates(
                    admin_url,
                    admin_config.get_hostaddrs(),
                    |candidate| {
                        open_admin_session(
                            &runtime,
                            candidate,
                            &transport,
                            &ownership_lock,
                            expected_identity,
                            session_deadline,
                        )
                    },
                )
                .context(session_context)
                .map_err(super::operational)?;
                (config, endpoint, client, task, identity)
            } else {
                let (client, connection_task, recovery_identity) = open_admin_session(
                    &runtime,
                    &admin_config,
                    &transport,
                    &ownership_lock,
                    expected_identity,
                    session_deadline,
                )
                .context(session_context)
                // The server is unreachable or refused the session: the environment
                // failed, not the request.
                .map_err(super::operational)?;
                (
                    admin_config,
                    endpoint,
                    client,
                    connection_task,
                    recovery_identity,
                )
            };
        let provision_admin = if endpoint.transport == DatabaseTransport::VerifiedTls {
            Some(
                shared_admin_config(admin_url, ca_pem)
                    .map_err(|error| super::operational(error.into()))?,
            )
        } else {
            None
        };
        Ok(Self {
            client,
            _connection_task: connection_task,
            admin_session_failed: false,
            transport,
            admin_config,
            provision_admin,
            ownership_lock,
            recovery_identity,
            endpoint,
            run_id: run_id.to_owned(),
            project_key: None,
            recovery_slot: None,
            acquisitions: Vec::new(),
            runtime,
        })
    }

    pub(super) fn product_transport(&self) -> DatabaseTransport {
        self.endpoint.transport
    }

    pub(super) fn recovery_identity(&self) -> &RecoveryIdentity {
        &self.recovery_identity
    }

    pub(super) fn set_project_key(&mut self, key: Option<String>) {
        self.project_key = key;
    }

    pub(super) fn provision(
        &mut self,
        label: &str,
        breg: bool,
        requires_postgis: bool,
    ) -> Result<DatabaseUrls> {
        self.provision_with_policy_roles(label, breg, requires_postgis, &[])
    }

    pub(super) fn provision_breg(
        &mut self,
        label: &str,
        requires_postgis: bool,
        access_profiles: &BTreeSet<String>,
    ) -> Result<DatabaseUrls> {
        let project_key = self
            .project_key
            .as_deref()
            .filter(|_| !is_rehearsal_label(label));
        let names = Names::new(project_key.unwrap_or(&self.run_id), label);
        let policy_roles = breg_policy_roles(&names.runtime_role, access_profiles);
        self.provision_with_policy_roles(label, true, requires_postgis, &policy_roles)
    }

    pub(super) fn provision_with_policy_roles(
        &mut self,
        label: &str,
        breg: bool,
        requires_postgis: bool,
        policy_roles: &[DerivedPolicyRole],
    ) -> Result<DatabaseUrls> {
        validate_label(label)?;
        if requires_postgis && !breg {
            bail!("PostGIS prerequisites may be provisioned only for a BReg database");
        }
        if !policy_roles.is_empty() && !breg {
            bail!("derived policy roles may be provisioned only for a BReg database");
        }
        let project_key = self
            .project_key
            .as_deref()
            .filter(|_| !is_rehearsal_label(label));
        let names = match project_key {
            Some(key) => Names::new(key, retained_name(label)),
            None => Names::new(&self.run_id, label),
        };
        let retained = project_key.is_some();
        if self.acquisitions.iter().any(|acquisition| {
            matches!(acquisition, Acquisition::Database(database) if database == &names.database)
        }) {
            bail!("the {label} database was already provisioned for this run");
        }

        if self.provision_admin.is_some() {
            self.ensure_admin_connection(Instant::now() + CLEANUP_ATTEMPT_TIMEOUT)?;
        }
        if requires_postgis {
            self.check_postgis_available()?;
        }

        let migration_password = random_password()?;
        let runtime_password = random_password()?;
        let target = ProvisionTarget {
            database: names.database.clone(),
            migration: RoleCredential::new(&names.migration_role, migration_password.as_str()),
            runtime: RoleCredential::new(&names.runtime_role, runtime_password.as_str()),
        };
        let policy_plan = breg.then(|| PolicyRolePlan {
            roles: policy_roles.to_vec(),
            derived_prefixes: derived_policy_role_prefixes(&names.runtime_role),
        });
        let plan = plan_with_policy_roles(
            &product_database(&names, breg, requires_postgis),
            &target,
            policy_plan.as_ref(),
        )
        .context("cannot plan the PostgreSQL provisioning")?;
        if let Some(admin) = self.provision_admin.clone() {
            self.provision_verified(&admin, &plan, retained)?;
            if retained {
                self.rotate_retained_passwords(&names, &migration_password, &runtime_password)?;
            }
            self.runtime.block_on(verify_logins(&admin, &target))?;
        } else {
            let batches = Batches::from_plan(&plan)?;
            if retained {
                self.provision_retained(&names, &batches, &migration_password, &runtime_password)?;
            } else {
                self.create_role(&names.migration_role, &migration_password)?;
                self.create_role(&names.runtime_role, &runtime_password)?;
                if let Some(statement) = &batches.bbox_role {
                    self.create_spatial_bbox_role(&spatial_bbox_role(&names), statement)?;
                }
                for (name, statement) in &batches.policy_roles {
                    self.create_policy_role(name, statement)?;
                }
                self.create_database(&names, &batches)?;
            }
            self.configure_database(&names, &batches, retained)?;
        }

        Ok(DatabaseUrls {
            runtime: self.product_url(&names.database, &names.runtime_role, &runtime_password)?,
            migration: self.product_url(
                &names.database,
                &names.migration_role,
                &migration_password,
            )?,
            transport: self.endpoint.transport,
        })
    }

    fn create_policy_role(&mut self, name: &str, statement: &str) -> Result<()> {
        let created = self.execute_admin_operation(
            statement,
            "development policy role creation",
            OPERATION_TIMEOUT,
        );
        retain_create_acquisition(
            &mut self.acquisitions,
            Acquisition::Role(name.to_owned()),
            &created,
        );
        created
            .map_err(anyhow::Error::new)
            .context("cannot create the PostgreSQL derived policy role")
    }

    fn provision_verified(
        &mut self,
        admin: &AdminConfig,
        plan: &Plan,
        retained: bool,
    ) -> Result<()> {
        let mode = if retained {
            Mode::ReconcileAccess
        } else {
            Mode::CreateOnly
        };
        let result = self
            .runtime
            .block_on(execute_recording_on(&self.client, admin, plan, mode));
        let (reached, error) = match result {
            Ok(outcome) => (outcome.statements, None),
            Err(failure) => (failure.reached, Some(failure.error)),
        };
        let unconfirmed = match &error {
            Some(ProvisionError::EffectUnconfirmed { step }) => {
                // A replacement session must wait on the provisioning backend's
                // ownership lock before cleanup can drop any recorded names.
                self.retire_admin_session();
                Some(*step)
            }
            _ => None,
        };
        if !retained {
            for (index, statement) in plan.statements().iter().enumerate() {
                // A disconnected or timed-out CREATE may have committed. Only
                // the failed statement itself can add an unconfirmed acquisition.
                let acquired = match reached.get(index) {
                    Some((_, outcome)) => *outcome == StatementOutcome::Created,
                    None => index == reached.len() && unconfirmed == Some(statement.step),
                };
                if acquired {
                    match &statement.probe {
                        Some(Probe::Role { name, .. }) => {
                            self.acquisitions.push(Acquisition::Role(name.clone()));
                        }
                        Some(Probe::Database { name }) => {
                            self.acquisitions.push(Acquisition::Database(name.clone()));
                        }
                        _ => {}
                    }
                }
            }
        }
        match error {
            Some(error) => {
                let context = match error.step() {
                    Some(step) => format!("PostgreSQL provisioning failed at {step}"),
                    None => "PostgreSQL provisioning failed".to_owned(),
                };
                Err(error).context(context)
            }
            None => Ok(()),
        }
    }

    fn rotate_retained_passwords(
        &mut self,
        names: &Names,
        migration_password: &str,
        runtime_password: &str,
    ) -> Result<()> {
        let migration = Zeroizing::new(postgres_protocol::password::scram_sha_256(
            migration_password.as_bytes(),
        ));
        let runtime = Zeroizing::new(postgres_protocol::password::scram_sha_256(
            runtime_password.as_bytes(),
        ));
        let migration = Zeroizing::new(retained_password_sql(&names.migration_role, &migration));
        let runtime = Zeroizing::new(retained_password_sql(&names.runtime_role, &runtime));
        let statements = Zeroizing::new(format!(
            "{migration}; {runtime}",
            migration = migration.as_str(),
            runtime = runtime.as_str()
        ));
        self.execute_admin(&statements)
            .context("cannot rotate retained PostgreSQL role passwords")
    }

    fn provision_retained(
        &mut self,
        names: &Names,
        batches: &Batches,
        migration_password: &str,
        runtime_password: &str,
    ) -> Result<()> {
        for (name, password) in [
            (&names.migration_role, migration_password),
            (&names.runtime_role, runtime_password),
        ] {
            let verifier = Zeroizing::new(postgres_protocol::password::scram_sha_256(
                password.as_bytes(),
            ));
            let create = Zeroizing::new(registry_platform_provision::sql::create_role_sql(
                name, &verifier,
            ));
            self.create_if_missing(&create, &SqlState::DUPLICATE_OBJECT)?;
            let alter = Zeroizing::new(retained_password_sql(name, &verifier));
            self.execute_admin(&alter)?;
        }
        if let Some(statement) = &batches.bbox_role {
            self.create_if_missing(statement, &SqlState::DUPLICATE_OBJECT)?;
        }
        for (_, statement) in &batches.policy_roles {
            self.create_if_missing(statement, &SqlState::DUPLICATE_OBJECT)?;
        }
        self.create_if_missing(&batches.create_database, &SqlState::DUPLICATE_DATABASE)?;
        self.execute_admin(&batches.access)
    }

    fn create_if_missing(&mut self, statement: &str, duplicate: &SqlState) -> Result<()> {
        match self.execute_admin_operation(statement, "development provisioning", OPERATION_TIMEOUT)
        {
            Err(OperationFailure::PostgreSql { source, .. })
                if source.code() == Some(duplicate) =>
            {
                Ok(())
            }
            result => result.map_err(Into::into),
        }
    }

    pub(super) fn cleanup(&mut self) -> Result<()> {
        self.cleanup_until(Instant::now() + CLEANUP_ATTEMPT_TIMEOUT)
    }

    fn cleanup_until(&mut self, deadline: Instant) -> Result<()> {
        let mut failures = Vec::new();
        let mut retained = Vec::new();
        let acquisitions = self.acquisitions.clone();
        for acquisition in acquisitions.into_iter().rev() {
            let result = match &acquisition {
                Acquisition::Database(name) => self.drop_database(name, deadline),
                Acquisition::Role(name) => self.execute_cleanup(
                    &format!("DROP ROLE IF EXISTS {}", quote_identifier(name)),
                    deadline,
                ),
            };
            if let Err(error) = result {
                let kind = match &acquisition {
                    Acquisition::Database(_) => "database",
                    Acquisition::Role(_) => "role",
                };
                failures.push(format!("{kind}: {}", cleanup_error_detail(&error)));
                retained.push(acquisition);
            }
        }
        retained.reverse();
        self.acquisitions = retained;
        if failures.is_empty() {
            self.clear_recovery(deadline)
        } else {
            bail!(
                "PostgreSQL cleanup is incomplete for {} resource(s): {}",
                failures.len(),
                failures.join("; ")
            )
        }
    }

    /// `WITH (FORCE)` terminates the database's other sessions, but
    /// PostgreSQL refuses the whole drop when one of them belongs to a role
    /// this administrator does not hold, or to no role, as a background
    /// worker does. Such a backend is normally about to exit, so the drop is
    /// retried until the cleanup deadline. A final privilege refusal or
    /// timeout reports the database activity we can still observe.
    fn drop_database(&mut self, name: &str, deadline: Instant) -> Result<()> {
        let statement = format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            quote_identifier(name)
        );
        let mut pause = DROP_RETRY_FIRST_PAUSE;
        loop {
            let error = match self.execute_cleanup(&statement, deadline) {
                Err(error) => error,
                other => return other,
            };
            let timed_out = cleanup_timed_out(&error);
            if lacks_privilege(&error) {
                if deadline.saturating_duration_since(Instant::now()) > pause {
                    thread::sleep(pause);
                    pause = (pause * 2).min(DROP_RETRY_MAX_PAUSE);
                    continue;
                }
            } else if !timed_out {
                return Err(error);
            }
            let Some((backends, locks)) = self.database_drop_activity(name, deadline) else {
                return Err(error.context("database activity could not be sampled"));
            };
            let error = error.context(format!(
                "backends still using the database, by type: {backends}"
            ));
            return Err(if timed_out {
                error.context(format!("database object locks, by mode: {locks}"))
            } else {
                error
            });
        }
    }

    fn database_drop_activity(
        &self,
        database: &str,
        cleanup_deadline: Instant,
    ) -> Option<(String, String)> {
        let deadline = (Instant::now() + CLEANUP_REPORT_TIMEOUT)
            .min(cleanup_deadline + CLEANUP_REPORT_TIMEOUT);
        // An I/O timeout can leave the mutation session busy holding the run
        // lock. Observe the same cluster on a separate read-only path. Only
        // the administrator session holding that lock can perform cleanup.
        let (client, task, _) = connect_admin_session(
            &self.runtime,
            &self.admin_config,
            &self.transport,
            Some(&self.recovery_identity),
            deadline,
        )
        .ok()?;
        let queried = remaining_timeout(deadline, CLEANUP_REPORT_TIMEOUT)
            .ok()
            .and_then(|timeout| {
                self.runtime
                    .block_on(bounded_operation(
                        "database drop activity",
                        client.query(DATABASE_DROP_ACTIVITY_QUERY, &[&database]),
                        timeout,
                    ))
                    .ok()
            });
        task.abort();

        let mut backends = Vec::new();
        let mut locks = Vec::new();
        for row in queried? {
            let counts = match row.try_get::<_, &str>(0).ok()? {
                "backend" => &mut backends,
                "lock" => &mut locks,
                _ => return None,
            };
            let kind: &str = row.try_get(1).ok()?;
            let count: i64 = row.try_get(2).ok()?;
            counts.push(format!("{kind} ({count})"));
        }
        let describe = |counts: Vec<String>| {
            if counts.is_empty() {
                "none".to_owned()
            } else {
                counts.join(", ")
            }
        };
        Some((describe(backends), describe(locks)))
    }

    fn reconnect_admin(&mut self, deadline: Instant) -> Result<()> {
        // The old server backend can outlive the client-side I/O timeout. Its
        // session lock orders this replacement session after an unconfirmed
        // CREATE has committed or rolled back, so cleanup cannot run too early.
        self.retire_admin_session();
        let (client, connection_task, _) = open_admin_session(
            &self.runtime,
            &self.admin_config,
            &self.transport,
            &self.ownership_lock,
            Some(&self.recovery_identity),
            deadline,
        )
        .context("cannot reconnect to the PostgreSQL administrator database")?;
        self.client = client;
        self._connection_task = connection_task;
        self.admin_session_failed = false;
        if let Err(error) = self.check_reconnected_run(deadline) {
            self.retire_admin_session();
            return Err(error);
        }
        Ok(())
    }

    fn retire_admin_session(&mut self) {
        self._connection_task.abort();
        self.admin_session_failed = true;
    }

    fn ensure_admin_connection(&mut self, deadline: Instant) -> Result<()> {
        if self.admin_session_failed || self.client.is_closed() {
            self.reconnect_admin(deadline)?;
        }
        Ok(())
    }

    fn execute_cleanup(&mut self, statement: &str, deadline: Instant) -> Result<()> {
        self.ensure_admin_connection(deadline)?;
        let first = self.execute_admin_operation(
            statement,
            "cleanup",
            remaining_timeout(deadline, OPERATION_TIMEOUT)?,
        );
        match first {
            Ok(()) => Ok(()),
            Err(first) if first.effect_is_unconfirmed() => self
                .reconnect_admin(deadline)
                .and_then(|()| {
                    self.execute_admin_operation(
                        statement,
                        "cleanup",
                        remaining_timeout(deadline, OPERATION_TIMEOUT)?,
                    )
                    .map_err(Into::into)
                })
                .map_err(|retry| CleanupRetryFailure { first, retry }.into()),
            Err(error) => Err(error.into()),
        }
    }

    fn create_role(&mut self, role: &str, password: &str) -> Result<()> {
        let verifier = Zeroizing::new(postgres_protocol::password::scram_sha_256(
            password.as_bytes(),
        ));
        let statement = Zeroizing::new(registry_platform_provision::sql::create_role_sql(
            role, &verifier,
        ));
        self.create_owned_role(
            role,
            &statement,
            "cannot create a least-privilege PostgreSQL role",
        )
    }

    fn create_spatial_bbox_role(&mut self, role: &str, statement: &str) -> Result<()> {
        self.create_owned_role(role, statement, "cannot create the BReg spatial bbox role")
    }

    fn create_owned_role(
        &mut self,
        role: &str,
        statement: &str,
        context: &'static str,
    ) -> Result<()> {
        let created = self.execute_admin_operation(statement, "role creation", OPERATION_TIMEOUT);
        // A transport/protocol failure or I/O deadline cannot tell us whether
        // PostgreSQL committed the statement. Retaining the exact run-owned name
        // lets cleanup's idempotent DROP cover both outcomes without replaying CREATE.
        retain_create_acquisition(
            &mut self.acquisitions,
            Acquisition::Role(role.to_owned()),
            &created,
        );
        created.map_err(anyhow::Error::new).context(context)
    }

    fn create_database(&mut self, names: &Names, batches: &Batches) -> Result<()> {
        let created = self.execute_admin_operation(
            &batches.create_database,
            "database creation",
            OPERATION_TIMEOUT,
        );
        retain_create_acquisition(
            &mut self.acquisitions,
            Acquisition::Database(names.database.clone()),
            &created,
        );
        created
            .map_err(anyhow::Error::new)
            .context("cannot create an isolated PostgreSQL database")?;

        self.execute_admin(&batches.access)
            .context("cannot restrict the PostgreSQL database to this run's roles")
    }

    fn configure_database(&self, names: &Names, batches: &Batches, retained: bool) -> Result<()> {
        let statement = if retained {
            &batches.retained_setup
        } else {
            &batches.setup
        };
        let postgis = &batches.postgis;

        let mut target = self.admin_config.clone();
        target.dbname(&names.database);
        self.runtime
            .block_on(async {
                let (client, connection_task) = self
                    .transport
                    .connect(&target, CONNECTION_TIMEOUT)
                    .await
                    .context("cannot connect to the provisioned PostgreSQL database")?;
                let executed = tokio::time::timeout(OPERATION_TIMEOUT, async {
                    client
                        .batch_execute(statement)
                        .await
                        .map_err(|error| {
                            OperationFailure::postgres("database configuration", error)
                        })
                        .map_err(anyhow::Error::new)
                        .context("cannot configure the provisioned PostgreSQL database")?;
                    if let Some(postgis) = postgis {
                        client
                            .batch_execute(postgis)
                            .await
                            .map_err(|error| {
                                OperationFailure::postgres("PostGIS provisioning", error)
                            })
                            .map_err(anyhow::Error::new)
                            .context(
                                "cannot provision BReg PostGIS prerequisites; the PostgreSQL \
                             administrator must be allowed to CREATE EXTENSION postgis, \
                             which normally needs a superuser",
                            )?;
                    }
                    Result::<()>::Ok(())
                })
                .await
                .map_err(|_| {
                    anyhow!(
                        "the PostgreSQL database configuration operation exceeded its I/O deadline"
                    )
                })
                .and_then(|result| result);
                connection_task.abort();
                executed
            })
            .context("cannot finish PostgreSQL database provisioning")
    }

    /// Reads the PostGIS version the server offers, before this run acquires
    /// any role or database.
    fn check_postgis_available(&mut self) -> Result<()> {
        let queried = self.runtime.block_on(bounded_operation(
            "PostGIS availability check",
            self.client.query_opt(
                "SELECT default_version FROM pg_available_extensions WHERE name = 'postgis'",
                &[],
            ),
            OPERATION_TIMEOUT,
        ));
        if queried
            .as_ref()
            .is_err_and(OperationFailure::effect_is_unconfirmed)
        {
            self.retire_admin_session();
        }
        let row = queried
            .map_err(anyhow::Error::new)
            .context("cannot check that the PostgreSQL server offers PostGIS")?;
        let version = row
            .map(|row| row.try_get::<_, Option<String>>(0))
            .transpose()
            .context("cannot read the PostGIS version the PostgreSQL server offers")?
            .flatten();
        require_postgis(version.as_deref())
    }

    fn execute_admin(&mut self, statement: &str) -> Result<()> {
        self.execute_admin_operation(statement, "administrator", OPERATION_TIMEOUT)
            .map_err(anyhow::Error::new)
            .context("the PostgreSQL administrator operation failed")
    }

    fn execute_admin_operation(
        &mut self,
        statement: &str,
        operation: &'static str,
        timeout: Duration,
    ) -> std::result::Result<(), OperationFailure> {
        let executed = self.runtime.block_on(bounded_operation(
            operation,
            self.client.batch_execute(statement),
            timeout,
        ));
        if executed
            .as_ref()
            .is_err_and(OperationFailure::effect_is_unconfirmed)
        {
            self.retire_admin_session();
        }
        executed
    }

    fn product_url(&self, database: &str, user: &str, password: &str) -> Result<String> {
        self.endpoint.product_url(database, user, password)
    }

    /// Take ownership of everything `provision` can create for one label, so
    /// that `cleanup` releases the objects of a run whose supervisor is lost.
    pub(super) fn adopt(&mut self, provisioned: &RunDatabase) -> Result<()> {
        let mut names = run_object_names(&self.run_id, provisioned)?;
        let database = names.pop().context("run has no database name")?;
        self.acquisitions
            .extend(names.into_iter().map(Acquisition::Role));
        self.acquisitions.push(Acquisition::Database(database));
        Ok(())
    }

    /// Names of the databases and roles this run still owns, oldest first.
    pub(super) fn pending_names(&self) -> Vec<String> {
        self.acquisitions
            .iter()
            .map(|acquisition| match acquisition {
                Acquisition::Database(name) | Acquisition::Role(name) => name.clone(),
            })
            .collect()
    }
}

/// One database a run provisions, as its captured plan describes it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunDatabase {
    pub(super) label: String,
    pub(super) spatial: bool,
    /// The access profiles `provision_breg` derives policy roles from. `None`
    /// for a database `provision` creates without policy roles.
    pub(super) access_profiles: Option<BTreeSet<String>>,
}

impl RunDatabase {
    pub(super) fn without_policy_roles(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            spatial: false,
            access_profiles: None,
        }
    }
}

/// Every database and role name `provision` and `provision_breg` can create
/// for one database of a run, in creation order. Recovery after a lost
/// supervisor uses this list, since the spatial bbox role and the derived
/// policy roles do not carry the run id.
pub(super) fn run_object_names(run_id: &str, provisioned: &RunDatabase) -> Result<Vec<String>> {
    validate_run_id(run_id)?;
    validate_label(&provisioned.label)?;
    let names = Names::new(run_id, &provisioned.label);
    let mut owned = vec![names.migration_role.clone(), names.runtime_role.clone()];
    if provisioned.spatial {
        owned.push(spatial_bbox_role(&names));
    }
    if let Some(profiles) = &provisioned.access_profiles {
        owned.extend(
            breg_policy_roles(&names.runtime_role, profiles)
                .into_iter()
                .map(|role| role.role_name),
        );
    }
    owned.push(names.database);
    Ok(owned)
}

struct Names {
    database: String,
    migration_role: String,
    runtime_role: String,
}

impl Names {
    fn new(run_id: &str, label: &str) -> Self {
        let database = format!("rstack_{run_id}_{label}");
        Self {
            migration_role: format!("{database}_migration"),
            runtime_role: format!("{database}_runtime"),
            database,
        }
    }
}

fn product_database(names: &Names, breg: bool, requires_postgis: bool) -> ProductDatabase {
    ProductDatabase {
        product: "rstack-dev",
        layout: if names
            .database
            .rsplit_once('_')
            .is_some_and(|(_, label)| project_database_label(label, b'f'))
        {
            // Flow's migration creates both its ledger and its worker schema.
            SchemaLayout::CreatedByApply
        } else if breg {
            SchemaLayout::Owned(BREG_SCHEMAS.map(str::to_owned).to_vec())
        } else {
            SchemaLayout::PublicForMigration
        },
        btree_gist: breg,
        spatial: requires_postgis.then(|| Spatial {
            schema: POSTGIS_SCHEMA.to_owned(),
            bbox_role: spatial_bbox_role(names),
            minimum_postgis: MIN_POSTGIS,
        }),
    }
}

/// The statements a plaintext attach sends, taken from the shared provisioning
/// plan and grouped as they are executed: the access statements as one batch
/// on the administrator session, the setup statements as one batch inside the
/// new database, and the PostGIS statements as a second batch there. The login
/// roles are created from their password verifiers, which the plan keeps
/// private.
struct Batches {
    bbox_role: Option<String>,
    policy_roles: Vec<(String, String)>,
    create_database: String,
    access: String,
    setup: String,
    retained_setup: String,
    postgis: Option<String>,
}

impl Batches {
    #[cfg(test)]
    fn new(
        names: &Names,
        breg: bool,
        requires_postgis: bool,
        migration_password: &str,
        runtime_password: &str,
    ) -> Result<Self> {
        let product = product_database(names, breg, requires_postgis);
        let target = ProvisionTarget {
            database: names.database.clone(),
            migration: RoleCredential::new(&names.migration_role, migration_password),
            runtime: RoleCredential::new(&names.runtime_role, runtime_password),
        };
        let plan = plan_with_policy_roles(&product, &target, None)
            .context("cannot plan the PostgreSQL provisioning")?;
        Self::from_plan(&plan)
    }

    fn from_plan(plan: &Plan) -> Result<Self> {
        let printable = |wanted: &dyn Fn(&str, Scope) -> bool| {
            plan.statements()
                .iter()
                .filter(|statement| wanted(statement.step, statement.scope))
                .map(|statement| statement.printable.clone())
                .collect::<Vec<_>>()
        };
        let one = |step: &str| {
            let mut found = printable(&|candidate, _| candidate == step);
            match (found.pop(), found.is_empty()) {
                (Some(statement), true) => Ok(statement),
                _ => Err(anyhow!(
                    "the provisioning plan has no single {step} statement"
                )),
            }
        };
        let policy_roles = plan
            .statements()
            .iter()
            .filter_map(|statement| {
                if statement.step != "role.policy" {
                    return None;
                }
                match &statement.probe {
                    Some(Probe::Role { name, .. }) => {
                        Some((name.clone(), statement.printable.clone()))
                    }
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        // The grant for the policy roles names the schema the extension
        // statements create, so both run as the one PostGIS batch.
        let is_postgis = |step: &str| matches!(step, "extension.postgis" | "role.policy-postgis");
        let postgis = printable(&|step, _| is_postgis(step));
        let retained_setup = plan
            .statements()
            .iter()
            .filter(|statement| statement.scope == Scope::Database && !is_postgis(statement.step))
            .map(|statement| match &statement.probe {
                Some(Probe::Extension { name, .. }) => {
                    format!("CREATE EXTENSION IF NOT EXISTS {}", quote_identifier(name))
                }
                Some(Probe::Schema { name, owner }) => retained_schema_sql(name, owner),
                _ => statement.printable.clone(),
            })
            .collect::<Vec<_>>()
            .join("; ");
        Ok(Self {
            bbox_role: printable(&|step, _| step == "role.spatial-bbox").pop(),
            policy_roles,
            create_database: one("database.create")?,
            access: printable(&|step, _| {
                step.starts_with("database.") && step != "database.create"
            })
            .join("; "),
            setup: printable(&|step, scope| scope == Scope::Database && !is_postgis(step))
                .join("; "),
            retained_setup,
            postgis: (!postgis.is_empty()).then(|| postgis.join("\n")),
        })
    }
}

fn retained_password_sql(name: &str, verifier: &str) -> String {
    format!(
        "ALTER ROLE {} PASSWORD {}",
        quote_identifier(name),
        quote_literal(verifier)
    )
}

fn retained_schema_sql(name: &str, owner: &str) -> String {
    owned_schema_sql(name, owner).replacen("CREATE SCHEMA ", "CREATE SCHEMA IF NOT EXISTS ", 1)
}

#[cfg(test)]
#[test]
fn retained_schema_quotes_identifiers() {
    assert_eq!(
        retained_schema_sql("foo\"; CREATE SCHEMA bar", "owner\"name"),
        r#"CREATE SCHEMA IF NOT EXISTS "foo""; CREATE SCHEMA bar" AUTHORIZATION "owner""name"; REVOKE ALL ON SCHEMA "foo""; CREATE SCHEMA bar" FROM PUBLIC"#
    );
    assert_eq!(
        retained_password_sql("owner\"name", "a'b"),
        r#"ALTER ROLE "owner""name" PASSWORD 'a''b'"#
    );
}

fn spatial_bbox_role(names: &Names) -> String {
    spatial_bbox_role_for(&names.runtime_role)
}

/// The no-login role BReg expects to own its spatial candidate views:
/// `<runtime>__spatial_bbox` when that fits PostgreSQL's 63-byte identifier
/// limit, else `breg_bbox_` and the first 16 hex digits of the SHA-256 of
/// `breg/spatial-bbox-role/v1:<runtime>`.
fn spatial_bbox_role_for(runtime_role: &str) -> String {
    let candidate = format!("{runtime_role}__spatial_bbox");
    if candidate.len() <= 63 {
        return candidate;
    }
    let digest = Sha256::digest(format!("breg/spatial-bbox-role/v1:{runtime_role}").as_bytes());
    let prefix: String = digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("breg_bbox_{prefix}")
}

/// The policy roles a BReg database gets for its declared access profiles.
fn breg_policy_roles(
    runtime_role: &str,
    access_profiles: &BTreeSet<String>,
) -> Vec<DerivedPolicyRole> {
    let role = |kind: &str, profile: &str| DerivedPolicyRole {
        kind: kind.to_owned(),
        profile_id: profile.to_owned(),
        role_name: policy_role_name_for(runtime_role, kind, profile),
    };
    let declared = access_profiles
        .iter()
        .flat_map(|profile| ["record", "action", "proposal"].map(|kind| role(kind, profile)));
    let system =
        ["system-proposal-apply", "system-record-timer"].map(|profile| role("system", profile));
    declared.chain(system).collect()
}

/// Mirrors `registry_breg::generated_ddl::policy_role_name_str`.
pub(super) fn policy_role_name_for(runtime_role: &str, kind: &str, profile_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"breg/policy-role/v1");
    for part in [runtime_role, kind, profile_id] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    let digest = hasher.finalize();
    let hex16: String = digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let candidate = format!("{runtime_role}__p_{hex16}");
    if candidate.len() <= 63 {
        candidate
    } else {
        format!("breg_p_{hex16}")
    }
}

fn derived_policy_role_prefixes(runtime_role: &str) -> Vec<String> {
    let mut prefixes = Vec::new();
    // `<runtime>__p_<16 hex>` fits PostgreSQL's 63-byte identifier limit only
    // when the runtime role is at most 43 bytes; longer names use `breg_p_`.
    if runtime_role.len() + 20 <= 63 {
        prefixes.push(format!("{runtime_role}__p_"));
    }
    prefixes.push("breg_p_".to_owned());
    prefixes
}

/// The schema BReg's generated spatial SQL reads PostGIS from.
const POSTGIS_SCHEMA: &str = "registry_spatial_ext";

fn validate_run_id(run_id: &str) -> Result<()> {
    if run_id.len() == 32
        && run_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        Ok(())
    } else {
        bail!("the database run id must be exactly 32 lowercase hexadecimal characters")
    }
}

fn project_database_label(label: &str, kind: u8) -> bool {
    label.len() == 13
        && label.as_bytes()[0] == kind
        && label.as_bytes()[1..]
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// The database of the run's Session, whose sealing key lives in the run
/// directory, so its rows never outlive the run.
pub(super) const SESSION_LABEL: &str = "session";

/// A managed project reopens its existing volume, roles, audit files and keys.
/// These are storage names, never product identifiers in a new plan. Leave
/// operator-defined project IDs (which carry a project prefix) intact.
pub(super) fn retained_name(name: &str) -> &str {
    match name {
        "booking" => "scheduling",
        "notifications" => "messaging",
        "document-generation" => "render",
        _ => name,
    }
}

/// Labels whose objects are named by the run, never retained on a kept
/// volume, and dropped when the run stops or its recovery runs.
pub(super) fn is_rehearsal_label(label: &str) -> bool {
    label == "breg_test"
        || label == SESSION_LABEL
        || project_database_label(label, b't')
        || project_database_label(label, b'f')
}

fn validate_label(label: &str) -> Result<()> {
    if matches!(
        label,
        "breg"
            | "breg_test"
            | "casework"
            | "notifications"
            | "booking"
            | "documents"
            | "adapter"
            | SESSION_LABEL
    ) || [b'p', b't', b'f']
        .into_iter()
        .any(|kind| project_database_label(label, kind))
    {
        Ok(())
    } else {
        bail!("the database label must identify a development PostgreSQL workload")
    }
}

fn admin_config(admin_url: &str) -> Result<(Config, Endpoint)> {
    admin_config_with_resolver(admin_url, &registry_platform_config::resolve_database_host)
}

fn admin_config_with_resolver(
    admin_url: &str,
    resolve: &HostResolver,
) -> Result<(Config, Endpoint)> {
    let parsed = Url::parse(admin_url)
        .map_err(|_| anyhow!("the PostgreSQL admin URL is not a parseable URL"))?;
    if !matches!(parsed.scheme(), "postgres" | "postgresql")
        || parsed.cannot_be_a_base()
        || parsed.fragment().is_some()
    {
        bail!("the PostgreSQL admin URL must be an absolute postgres:// or postgresql:// URL");
    }
    if parsed.username().is_empty()
        || parsed.password().is_none_or(str::is_empty)
        || parsed.host().is_none()
    {
        bail!("the PostgreSQL admin URL must include an explicit host, user, and password");
    }
    let database = parsed.path().strip_prefix('/').unwrap_or_default();
    if database.is_empty() || database.contains('/') {
        bail!("the PostgreSQL admin URL must include one explicit database name");
    }
    if parsed.query_pairs().any(|(key, _)| {
        matches!(
            key.as_ref(),
            "host" | "hostaddr" | "port" | "user" | "password" | "dbname"
        )
    }) {
        bail!(
            "the PostgreSQL admin URL must not override its endpoint or credentials in the query"
        );
    }
    let mut requested_transport: Option<DatabaseTransport> = None;
    let mut private_plaintext = false;
    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "sslmode" => {
                let next = match value.as_ref() {
                    "require" | "verify-full" => DatabaseTransport::VerifiedTls,
                    "disable" => DatabaseTransport::LoopbackPlaintext,
                    _ => bail!(
                        "platform.database.unsupported-sslmode: the PostgreSQL admin URL sslmode must be require or \
                         verify-full for verified TLS, or disable for loopback plaintext"
                    ),
                };
                if requested_transport.is_some_and(|previous| previous != next) {
                    bail!("the PostgreSQL admin URL must not mix TLS and plaintext sslmode values");
                }
                requested_transport = Some(next);
            }
            "sslrootcert" => bail!(
                "the PostgreSQL admin URL must not set sslrootcert; set RSTACK_DEV_DATABASE_CA \
                 to a CA PEM file instead"
            ),
            "transport" => {
                if private_plaintext || value != "private-network-plaintext" {
                    bail!(
                        "the PostgreSQL admin URL transport may specify private-network-plaintext once"
                    );
                }
                private_plaintext = true;
            }
            "connect_timeout" | "application_name" => {}
            other => bail!("the PostgreSQL admin URL query parameter {other} is not supported"),
        }
    }
    let transport = if private_plaintext {
        ensure!(
            requested_transport != Some(DatabaseTransport::VerifiedTls),
            "the PostgreSQL admin URL must not combine private-network-plaintext with TLS sslmode"
        );
        DatabaseTransport::PrivateNetworkPlaintext
    } else {
        requested_transport.unwrap_or(DatabaseTransport::VerifiedTls)
    };

    // Remove the runner's transport option before handing the URL to the driver.
    let mut sanitized = parsed.clone();
    let kept: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(key, _)| key != "transport")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    if kept.is_empty() {
        sanitized.set_query(None);
    } else {
        sanitized.query_pairs_mut().clear().extend_pairs(kept);
    }
    let mut config = registry_platform_postgres::parse_database_url(
        sanitized.as_str(),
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
            anyhow!("the PostgreSQL admin URL has an invalid query parameter value")
        } else {
            anyhow!("{}: {error}", error.code())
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
        bail!("the PostgreSQL admin URL must name one TCP host, user, password, and database");
    }

    match transport {
        DatabaseTransport::VerifiedTls => {
            config.ssl_mode(SslMode::Require);
        }
        DatabaseTransport::LoopbackPlaintext => {
            config = registry_platform_postgres::loopback_postgres_connection(config, resolve)
                .map_err(|_| {
                    anyhow!(
                        "the PostgreSQL admin URL with sslmode=disable must name a numeric \
                         loopback address or localhost resolving only to loopback addresses"
                    )
                })?;
            config.ssl_mode(SslMode::Disable);
        }
        DatabaseTransport::PrivateNetworkPlaintext => {
            let lookup_failed = Cell::new(false);
            let checked_resolver = |host: &str| {
                let result = resolve(host);
                lookup_failed.set(result.as_ref().map_or(true, Vec::is_empty));
                result
            };
            config = registry_platform_postgres::private_development_postgres_connection(
                config,
                &checked_resolver,
            )
            .map_err(|_| {
                if lookup_failed.get() {
                    super::operational(anyhow!(
                        "could not resolve the PostgreSQL admin host for private-network-plaintext"
                    ))
                } else {
                    anyhow!("the PostgreSQL admin URL with private-network-plaintext must resolve only to permitted private or loopback addresses")
                }
            })?;
            config.ssl_mode(SslMode::Disable);
        }
    }

    let host = match transport {
        DatabaseTransport::LoopbackPlaintext | DatabaseTransport::PrivateNetworkPlaintext => {
            let pinned = *config.get_hostaddrs().first().ok_or_else(|| {
                anyhow!("the PostgreSQL plaintext host did not resolve to an address")
            })?;
            ip_to_url_host(pinned)
        }
        DatabaseTransport::VerifiedTls => parsed.host().expect("the host was checked").to_owned(),
    };
    Ok((
        config,
        Endpoint {
            host,
            port: parsed.port(),
            transport,
        },
    ))
}

fn ip_to_url_host(address: std::net::IpAddr) -> UrlHost<String> {
    match address {
        std::net::IpAddr::V4(address) => UrlHost::Ipv4(address),
        std::net::IpAddr::V6(address) => UrlHost::Ipv6(address),
    }
}

pub(super) fn tls_connector(ca_pem: Option<&[u8]>) -> Result<MakeRustlsConnect> {
    registry_platform_crypto::tls::install_default_provider()
        .context("cannot initialize the PostgreSQL TLS provider")?;

    if let Some(pem) = ca_pem {
        let roots = registry_platform_postgres::pem_root_store(pem)
            .context("the PostgreSQL CA bundle is refused")?;
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(MakeRustlsConnect::new(config))
    } else {
        MakeRustlsConnect::with_native_certs()
            .map(|value| value.0)
            .map_err(|_| anyhow!("cannot load native roots for PostgreSQL TLS"))
    }
}

pub(super) fn random_password() -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(bytes.as_mut()).context("cannot generate a PostgreSQL credential")?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_provision::sql::quote_literal;
    use std::{future::pending, time::Instant};

    const RUN_ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn run_ids_are_exact_lowercase_hex() {
        assert!(validate_run_id(RUN_ID).is_ok());
        for invalid in [
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcdeg",
        ] {
            assert!(validate_run_id(invalid).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn flow_databases_belong_to_one_run_even_with_a_kept_volume() {
        assert!(validate_label("f123456789abc").is_ok());
        assert!(is_rehearsal_label("f123456789abc"));
        assert!(validate_label("f123456789abg").is_err());
    }

    #[test]
    fn only_owned_database_labels_are_accepted() {
        for label in ["breg", "breg_test", "casework", "notifications", "session"] {
            assert!(validate_label(label).is_ok(), "refused {label}");
        }
        for invalid in [
            "",
            "breg-test",
            "casework_test",
            "postgres",
            "coordinator",
            "c0123456789ab",
        ] {
            assert!(validate_label(invalid).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn generated_names_are_run_scoped_and_fit_postgresql() {
        let names = Names::new(RUN_ID, "breg_test");
        assert_eq!(
            names.database,
            "rstack_0123456789abcdef0123456789abcdef_breg_test"
        );
        assert!(names.migration_role.ends_with("_breg_test_migration"));
        assert!(names.runtime_role.ends_with("_breg_test_runtime"));
        assert!(names.database.len() <= 63);
        assert!(names.migration_role.len() <= 63);
        assert!(names.runtime_role.len() <= 63);
    }

    #[test]
    fn administrator_connection_attempt_has_a_deadline() {
        let runtime = Builder::new_current_thread().enable_time().build().unwrap();
        let started = Instant::now();
        let result: Result<()> = runtime.block_on(bounded_connection(
            pending::<std::result::Result<(), tokio_postgres::Error>>(),
            Duration::from_millis(20),
        ));
        assert!(result.unwrap_err().to_string().contains("timed out"));
        assert!(started.elapsed() < CONNECTION_TIMEOUT);

        assert_eq!(
            runtime
                .block_on(bounded_connection(
                    async { Ok::<_, tokio_postgres::Error>(7_u8) },
                    Duration::from_secs(1),
                ))
                .unwrap(),
            7
        );
    }

    /// A loopback server that accepts one connection and never answers it, as a
    /// PostgreSQL server does whose TLS negotiation stalls. The thread ends when
    /// the client closes the connection.
    fn stalled_server() -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            std::io::copy(&mut stream, &mut std::io::sink()).unwrap();
        });
        (port, server)
    }

    /// The administrator configuration `Database::connect` builds for `port`.
    fn stalled_admin_config(port: u16) -> Config {
        let (mut config, _) = admin_config(&format!(
            "postgresql://admin:secret@127.0.0.1:{port}/postgres"
        ))
        .unwrap();
        config.ssl_mode(SslMode::Require);
        apply_session_options(&mut config);
        config
    }

    /// A TLS connector that trusts nothing; a stalled server never reaches TLS.
    fn untrusting_tls() -> MakeRustlsConnect {
        registry_platform_crypto::tls::install_default_provider()
            .expect("the TLS provider installs");
        MakeRustlsConnect::new(
            rustls::ClientConfig::builder_with_provider(registry_platform_crypto::tls::provider())
                .with_safe_default_protocol_versions()
                .expect("TLS protocol versions")
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        )
    }

    #[test]
    fn a_stalled_server_cannot_hold_the_first_administrator_connection() {
        let (port, server) = stalled_server();
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let started = Instant::now();

        let Err(error) = open_admin_session(
            &runtime,
            &stalled_admin_config(port),
            &AdminTransport::Tls(untrusting_tls()),
            "SELECT 1",
            None,
            Instant::now() + Duration::from_millis(300),
        ) else {
            panic!("a server that never answers opened a session");
        };

        assert_eq!(
            format!("{error:#}"),
            "the PostgreSQL connection handshake timed out"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        // The abandoned attempt closed its connection.
        server.join().unwrap();
    }

    /// A plaintext server that completes one PostgreSQL startup without
    /// authentication, so a test can hold a real administrator `Client`.
    fn trusting_server() -> (u16, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut startup = vec![0_u8; u32::from_be_bytes(length) as usize - 4];
            stream.read_exact(&mut startup).unwrap();
            // AuthenticationOk, then ReadyForQuery while idle.
            stream
                .write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I")
                .unwrap();
            std::io::copy(&mut stream, &mut std::io::sink()).unwrap();
        });
        (port, server)
    }

    #[test]
    fn a_stalled_server_cannot_hold_the_cleanup_reconnection() {
        let (trusting_port, trusting) = trusting_server();
        let (stalled_port, stalled) = stalled_server();
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let mut first = Config::new();
        first
            .host("127.0.0.1")
            .port(trusting_port)
            .user("admin")
            .dbname("postgres")
            .ssl_mode(SslMode::Disable);
        let (client, connection) = runtime
            .block_on(first.connect(tokio_postgres::NoTls))
            .unwrap();
        let connection_task = runtime.spawn(connection);
        // The first session failed mid-operation, so cleanup must reconnect
        // first, and the replacement server never answers.
        let mut database = Database {
            client,
            _connection_task: connection_task,
            admin_session_failed: true,
            transport: AdminTransport::Tls(untrusting_tls()),
            admin_config: stalled_admin_config(stalled_port),
            provision_admin: None,
            ownership_lock: "SELECT 1".to_owned(),
            recovery_identity: RecoveryIdentity {
                system_identifier: 23,
                database: "postgres".to_owned(),
            },
            endpoint: Endpoint {
                host: UrlHost::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                port: Some(stalled_port),
                transport: DatabaseTransport::VerifiedTls,
            },
            run_id: RUN_ID.to_owned(),
            project_key: None,
            recovery_slot: None,
            acquisitions: Vec::new(),
            runtime,
        };
        let started = Instant::now();

        let error = database
            .execute_cleanup(
                "DROP ROLE IF EXISTS rstack_stalled_role",
                Instant::now() + Duration::from_millis(300),
            )
            .unwrap_err();

        assert_eq!(
            format!("{error:#}"),
            "cannot reconnect to the PostgreSQL administrator database: \
             the PostgreSQL connection handshake timed out"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(database.admin_session_failed);
        stalled.join().unwrap();
        drop(database);
        trusting.join().unwrap();
    }

    #[test]
    fn post_handshake_operation_deadline_marks_the_effect_unconfirmed() {
        let runtime = Builder::new_current_thread().enable_time().build().unwrap();
        let started = Instant::now();
        let result: std::result::Result<(), OperationFailure> =
            runtime.block_on(bounded_operation(
                "role creation",
                pending::<std::result::Result<(), tokio_postgres::Error>>(),
                Duration::from_millis(20),
            ));
        let failure = result.unwrap_err();
        assert!(failure.effect_is_unconfirmed());
        assert_eq!(
            failure.to_string(),
            "the PostgreSQL role creation operation exceeded its I/O deadline"
        );
        assert!(started.elapsed() < CONNECTION_TIMEOUT);
    }

    #[test]
    fn unconfirmed_create_retains_its_exact_acquisition_once() {
        let mut acquisitions = Vec::new();
        let created = Err::<(), _>(OperationFailure::IoDeadline {
            operation: "role creation",
        });
        retain_create_acquisition(
            &mut acquisitions,
            Acquisition::Role("rstack_exact_role".to_owned()),
            &created,
        );

        assert_eq!(acquisitions.len(), 1);
        assert!(matches!(
            &acquisitions[0],
            Acquisition::Role(role) if role == "rstack_exact_role"
        ));
    }

    #[test]
    fn confirmed_statement_cancellation_is_not_tracked_as_a_creation() {
        let mut acquisitions = Vec::new();
        let created = Err::<(), _>(OperationFailure::StatementDeadline {
            operation: "database creation",
        });
        retain_create_acquisition(
            &mut acquisitions,
            Acquisition::Database("rstack_refused_database".to_owned()),
            &created,
        );
        assert!(acquisitions.is_empty());
    }

    #[test]
    fn operation_deadlines_fit_the_worker_stop_budget() {
        let mut config = Config::new();
        config.options("-c application_name=rstack-dev");
        apply_session_options(&mut config);
        assert_eq!(
            config.get_options(),
            Some(
                "-c application_name=rstack-dev -c statement_timeout=10000 \
                 -c createrole_self_grant=set,inherit"
            )
        );
        let mut bare = Config::new();
        apply_session_options(&mut bare);
        assert_eq!(
            bare.get_options(),
            Some("-c statement_timeout=10000 -c createrole_self_grant=set,inherit")
        );
        assert!(STATEMENT_TIMEOUT < OPERATION_TIMEOUT);
        assert!(OPERATION_TIMEOUT < CLEANUP_ATTEMPT_TIMEOUT);
        assert!(CLEANUP_ATTEMPT_TIMEOUT < Duration::from_secs(60));
    }

    #[test]
    fn run_ownership_lock_uses_the_first_64_id_bits_as_a_session_key() {
        assert_eq!(
            ownership_lock_statement(RUN_ID).unwrap(),
            "SELECT pg_advisory_lock(81985529216486895)"
        );
        assert_eq!(
            ownership_lock_statement("fedcba98765432100123456789abcdef").unwrap(),
            "SELECT pg_advisory_lock(-81985529216486896)"
        );
        assert!(ownership_lock_statement("short").is_err());
    }

    #[test]
    fn recovery_refuses_a_different_postgresql_cluster() {
        let expected = RecoveryIdentity {
            system_identifier: 23,
            database: "postgres".to_owned(),
        };
        let actual = RecoveryIdentity {
            system_identifier: 42,
            database: "postgres".to_owned(),
        };
        let error = require_recovery_identity(&expected, &actual).unwrap_err();
        assert_eq!(
            error.to_string(),
            "this run belongs to a different PostgreSQL cluster; use the administrator URL from startup"
        );
    }

    #[test]
    fn recovery_refuses_a_different_administrator_database_in_the_same_cluster() {
        let expected = RecoveryIdentity {
            system_identifier: 23,
            database: "postgres".to_owned(),
        };
        let actual = RecoveryIdentity {
            system_identifier: 23,
            database: "template1".to_owned(),
        };
        let error = require_recovery_identity(&expected, &actual).unwrap_err();
        assert_eq!(
            error.to_string(),
            "this run belongs to a different PostgreSQL maintenance database; use the administrator URL from startup"
        );
    }

    #[test]
    fn recovery_accepts_the_original_postgresql_target() {
        let identity = RecoveryIdentity {
            system_identifier: 23,
            database: "postgres".to_owned(),
        };
        require_recovery_identity(&identity, &identity).unwrap();
    }

    #[test]
    fn admin_urls_require_one_explicit_password_authenticated_tcp_database() {
        let password = random_password().unwrap();
        let password = password.as_str();
        let endpoint = format!("postgresql://admin:{password}@db.example");
        assert!(admin_config(&format!("{endpoint}:5432/postgres?sslmode=require")).is_ok());
        assert!(admin_config(&format!("postgres://admin:{password}@[::1]:5432/postgres")).is_ok());
        let invalid = [
            format!("http://admin:{password}@db.example/postgres"),
            "postgresql://db.example/postgres".to_owned(),
            "postgresql://admin@db.example/postgres".to_owned(),
            "postgresql://admin:@db.example/postgres".to_owned(),
            endpoint.clone(),
            format!("{endpoint}/one/two"),
            format!("{endpoint}/postgres?host=other.example"),
            format!("{endpoint}/postgres?dbname=other"),
            format!("{endpoint}/postgres?hostaddr=127.0.0.1"),
            "postgresql:///postgres".to_owned(),
        ];
        for (case, url) in invalid.iter().enumerate() {
            assert!(
                admin_config(url).is_err(),
                "accepted invalid admin URL case {case}"
            );
        }
    }

    #[test]
    fn admin_url_query_keys_and_ssl_modes_are_checked_by_name() {
        let password = random_password().unwrap();
        let base = format!(
            "postgresql://admin:{}@db.example/postgres",
            password.as_str()
        );
        for accepted in [
            "sslmode=require",
            "sslmode=verify-full",
            "connect_timeout=5",
            "application_name=rstack",
        ] {
            assert!(
                admin_config(&format!("{base}?{accepted}")).is_ok(),
                "{accepted}"
            );
        }
        for (query, expected) in [
            ("sslmode=disable", "numeric loopback address or localhost"),
            ("sslmode=verify-ca", "platform.database.unsupported-sslmode"),
            (
                "sslmode=allow",
                "verified TLS, or disable for loopback plaintext",
            ),
            (
                "sslmode=prefer",
                "verified TLS, or disable for loopback plaintext",
            ),
            ("sslrootcert=/tmp/ca.pem", "RSTACK_DEV_DATABASE_CA"),
            (
                "options=-csearch_path%3Dx",
                "query parameter options is not supported",
            ),
            (
                "channel_binding=require",
                "query parameter channel_binding is not supported",
            ),
        ] {
            let message = admin_config(&format!("{base}?{query}"))
                .err()
                .unwrap_or_else(|| panic!("accepted {query}"))
                .to_string();
            assert!(message.contains(expected), "{query}: {message}");
            assert!(
                !message.contains(password.as_str()),
                "{query} leaked the URL"
            );
        }
        let unparseable = admin_config("not a url").err().unwrap().to_string();
        assert!(unparseable.contains("not a parseable URL"), "{unparseable}");
        let bad_value = admin_config(&format!("{base}?connect_timeout=soon"))
            .err()
            .unwrap()
            .to_string();
        assert!(
            bad_value.contains("invalid query parameter value"),
            "{bad_value}"
        );
        assert!(!bad_value.contains(password.as_str()));
    }

    #[test]
    fn admin_config_keeps_idle_connections_alive() {
        let (config, _) = admin_config("postgresql://admin:secret@db.example/postgres").unwrap();
        assert_eq!(config.get_keepalives_idle(), Duration::from_secs(30));
    }

    #[test]
    fn admin_url_accepts_loopback_plaintext_with_sslmode_disable_and_pins_hostaddr() {
        let password = random_password().unwrap();
        let password = password.as_str();
        for (url, expected_ip) in [
            (
                format!("postgresql://admin:{password}@127.0.0.1:5432/postgres?sslmode=disable"),
                std::net::IpAddr::from([127, 0, 0, 1]),
            ),
            (
                format!("postgresql://admin:{password}@[::1]:5432/postgres?sslmode=disable"),
                std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
            ),
        ] {
            let (config, endpoint) = admin_config(&url)
                .unwrap_or_else(|error| panic!("loopback sslmode=disable refused: {error}"));
            assert_eq!(config.get_ssl_mode(), SslMode::Disable);
            assert!(config.get_hosts().is_empty());
            assert_eq!(config.get_hostaddrs(), &[expected_ip]);
            let product_url = endpoint.product_url("owned", "runtime", "pw").unwrap();
            assert!(
                product_url.ends_with("/owned?sslmode=disable"),
                "{product_url}"
            );
        }
    }

    #[test]
    fn admin_url_loopback_plaintext_pins_localhost_and_refuses_non_loopback_or_ca() {
        let password = random_password().unwrap();
        let password = password.as_str();
        let loopback_resolve = |name: &str| -> std::io::Result<Vec<std::net::IpAddr>> {
            assert_eq!(name, "localhost");
            Ok(vec![
                std::net::IpAddr::from([127, 0, 0, 1]),
                std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
            ])
        };
        let (config, endpoint) = admin_config_with_resolver(
            &format!("postgresql://admin:{password}@localhost:5432/postgres?sslmode=disable"),
            &loopback_resolve,
        )
        .expect("localhost resolving only to loopback is accepted");
        assert_eq!(config.get_ssl_mode(), SslMode::Disable);
        assert!(config.get_hosts().is_empty());
        assert_eq!(
            config.get_hostaddrs(),
            &[
                std::net::IpAddr::from([127, 0, 0, 1]),
                std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
            ]
        );
        let product_url = endpoint.product_url("owned", "runtime", "pw").unwrap();
        assert_eq!(
            product_url,
            "postgresql://runtime:pw@127.0.0.1:5432/owned?sslmode=disable"
        );
        assert!(
            !product_url.contains("localhost"),
            "child product URL must pin the checked loopback address: {product_url}"
        );

        let ipv6_first_resolve = |name: &str| -> std::io::Result<Vec<std::net::IpAddr>> {
            assert_eq!(name, "localhost");
            Ok(vec![
                std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
                std::net::IpAddr::from([127, 0, 0, 1]),
            ])
        };
        let (_, ipv6_endpoint) = admin_config_with_resolver(
            &format!("postgresql://admin:{password}@localhost:5432/postgres?sslmode=disable"),
            &ipv6_first_resolve,
        )
        .expect("localhost resolving IPv6-first to loopback is accepted");
        assert_eq!(
            ipv6_endpoint.product_url("owned", "runtime", "pw").unwrap(),
            "postgresql://runtime:pw@[::1]:5432/owned?sslmode=disable"
        );

        let mixed_resolve = |_: &str| -> std::io::Result<Vec<std::net::IpAddr>> {
            Ok(vec![
                std::net::IpAddr::from([127, 0, 0, 1]),
                std::net::IpAddr::from([10, 0, 0, 5]),
            ])
        };
        let error = admin_config_with_resolver(
            &format!("postgresql://admin:{password}@localhost:5432/postgres?sslmode=disable"),
            &mixed_resolve,
        )
        .err()
        .expect("localhost resolving to non-loopback is refused")
        .to_string();
        assert!(!error.contains(password));

        for bad in [
            format!("postgresql://admin:{password}@10.0.0.5:5432/postgres?sslmode=disable"),
            format!(
                "postgresql://admin:{password}@127.0.0.1:5432/postgres?sslmode=require&sslmode=disable"
            ),
        ] {
            let error = admin_config_with_resolver(&bad, &loopback_resolve)
                .err()
                .expect("invalid plaintext admin URL is refused")
                .to_string();
            assert!(!error.contains(password));
        }

        let ca_conflict = Database::connect(
            &format!("postgresql://admin:{password}@127.0.0.1:5432/postgres?sslmode=disable"),
            Some(b"unused-ca-bytes"),
            RUN_ID,
        )
        .err()
        .expect("CA with sslmode=disable is refused")
        .to_string();
        assert!(
            ca_conflict.contains("RSTACK_DEV_DATABASE_CA"),
            "{ca_conflict}"
        );
        assert!(!ca_conflict.contains(password));
    }

    #[test]
    fn explicitly_selected_private_plaintext_pins_every_checked_address() {
        let url = "postgresql://admin:synthetic-url-value@postgres.compose:5432/postgres?transport=private-network-plaintext";
        let private = std::net::IpAddr::from([172, 20, 0, 7]);
        let (config, endpoint) =
            admin_config_with_resolver(url, &move |_| Ok(vec![private])).unwrap();
        assert_eq!(config.get_ssl_mode(), SslMode::Disable);
        assert!(config.get_hosts().is_empty());
        assert_eq!(config.get_hostaddrs(), &[private]);
        assert_eq!(
            endpoint.transport,
            DatabaseTransport::PrivateNetworkPlaintext
        );
        assert_eq!(
            endpoint.product_url("owned", "runtime", "pw").unwrap(),
            "postgresql://runtime:pw@172.20.0.7:5432/owned?sslmode=disable"
        );
        let (explicit, selected) =
            admin_config_with_resolver(&format!("{url}&sslmode=disable"), &move |_| {
                Ok(vec![private])
            })
            .unwrap();
        assert_eq!(explicit.get_ssl_mode(), SslMode::Disable);
        assert_eq!(explicit.get_hostaddrs(), &[private]);
        assert_eq!(
            selected.transport,
            DatabaseTransport::PrivateNetworkPlaintext
        );
        for addresses in [
            vec![private, std::net::IpAddr::from([203, 0, 113, 1])],
            vec![std::net::IpAddr::from([169, 254, 169, 254])],
        ] {
            let error = admin_config_with_resolver(url, &move |_| Ok(addresses.clone()))
                .err()
                .expect("public or mixed answers must be refused")
                .to_string();
            assert!(error.contains("private-network-plaintext"), "{error}");
            assert!(!error.contains("synthetic-url-value"));
        }
        for suffix in ["&sslmode=require", "&transport=private-network-plaintext"] {
            assert!(admin_config_with_resolver(&format!("{url}{suffix}"), &|_| {
                panic!("contradictory inputs must be refused before lookup");
            })
            .is_err());
        }
        assert!(admin_config(
            "postgresql://admin:synthetic-url-value@172.20.0.7/postgres?sslmode=disable"
        )
        .is_err());
    }

    #[test]
    fn private_admin_url_distinguishes_lookup_failure_from_refused_addresses() {
        let base =
            "postgresql://admin:synthetic-url-value@postgres.compose:5432/postgres?transport=";
        for value in ["", "loopback-plaintext", "verified-tls"] {
            assert!(admin_config_with_resolver(&format!("{base}{value}"), &|_| {
                panic!("an invalid selector must be refused before lookup");
            })
            .is_err());
        }
        let url = format!("{base}private-network-plaintext");
        let failure = admin_config_with_resolver(&url, &|_| {
            Err(std::io::Error::other("synthetic-private-dns-error"))
        })
        .err()
        .unwrap();
        let refusal =
            admin_config_with_resolver(&url, &|_| Ok(vec!["203.0.113.1".parse().unwrap()]))
                .err()
                .unwrap();
        for (error, code, class, message) in [
            (failure, 3, "operational", "could not resolve the PostgreSQL admin host for private-network-plaintext"),
            (refusal, 1, "domain", "the PostgreSQL admin URL with private-network-plaintext must resolve only to permitted private or loopback addresses"),
        ] {
            let mut wire = Vec::new();
            crate::reply(&mut wire, &crate::WorkerReply::failed(&error)).unwrap();
            let crate::WorkerReply::Failed { error, operational } = serde_json::from_slice(&wire).unwrap() else {
                panic!("a refused lookup must produce a worker failure");
            };
            let (report, exit_code) = crate::error_report(&crate::restore_failure(error, operational));
            assert_eq!(exit_code, code);
            assert_eq!(report, serde_json::json!({
                "schema_version": "registry.rstack.error.v1",
                "status": "refused",
                "error": {"class": class, "message": message},
            }));
        }
    }

    #[test]
    fn private_plaintext_tries_checked_candidates_in_order_and_pins_the_winner() {
        let url = "postgresql://admin:synthetic-url-value@postgres.compose:5432/postgres?transport=private-network-plaintext";
        let addresses = ["172.20.0.7", "172.20.0.9", "172.20.0.11"].map(|ip| ip.parse().unwrap());
        let (checked, _) =
            admin_config_with_resolver(url, &move |_| Ok(addresses.to_vec())).unwrap();
        let mut attempted = Vec::new();
        let (config, endpoint, ()) =
            open_plaintext_candidates(url, checked.get_hostaddrs(), |config| {
                let [address] = config.get_hostaddrs() else {
                    panic!("expected one checked candidate")
                };
                attempted.push(*address);
                if *address == addresses[0] {
                    bail!("first address refused")
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(attempted, &addresses[..2]);
        assert_eq!(config.get_hostaddrs(), &addresses[1..2]);
        assert_eq!(
            endpoint.product_url("owned", "runtime", "pw").unwrap(),
            "postgresql://runtime:pw@172.20.0.9:5432/owned?sslmode=disable"
        );
    }

    #[test]
    fn spatial_runs_are_refused_without_a_supported_postgis() {
        assert!(require_postgis(Some("3.5.2")).is_ok());
        assert!(require_postgis(Some("3.5")).is_ok());
        assert!(require_postgis(Some("3.10.0")).is_ok());
        assert!(require_postgis(Some("4.0.0")).is_ok());
        let missing = require_postgis(None).unwrap_err().to_string();
        assert!(
            missing.starts_with(
                "spatial BReg needs PostGIS 3.5 or later installed on the PostgreSQL server"
            ),
            "{missing}"
        );
        for old in ["3.4.9", "2.5.5", "garbage", ""] {
            let message = require_postgis(Some(old)).unwrap_err().to_string();
            assert!(message.contains("PostGIS 3.5 or later"), "{old}: {message}");
            assert!(message.contains(&format!("offers {old}")), "{message}");
        }
    }

    #[test]
    fn generated_product_urls_contain_only_generated_credentials_and_required_tls() {
        let endpoint = Endpoint {
            host: UrlHost::Domain("db.example".to_owned()),
            port: Some(5543),
            transport: DatabaseTransport::VerifiedTls,
        };
        let password = random_password().unwrap();
        let password = password.as_str();
        let url = endpoint.product_url("owned", "runtime", password).unwrap();
        assert!(
            url == format!("postgresql://runtime:{password}@db.example:5543/owned?sslmode=require"),
            "unexpected product connection URL"
        );
    }

    #[test]
    fn generated_product_urls_round_trip_ipv6_hosts_and_credentials() {
        let admin_password = random_password().unwrap();
        let admin_password = admin_password.as_str();
        for address_text in ["::1", "2001:db8:1234:5678::9"] {
            let address = address_text.parse().unwrap();
            let (_, endpoint) = admin_config(&format!(
                "postgresql://admin:{admin_password}@[{address_text}]:5543/postgres"
            ))
            .unwrap();
            for (user, database) in [("runtime", "owned"), ("migration", "owned_test")] {
                let password = random_password().unwrap();
                let password = password.as_str();
                let rendered = endpoint.product_url(database, user, password).unwrap();
                let parsed = Url::parse(&rendered).unwrap();
                assert_eq!(parsed.host(), Some(UrlHost::Ipv6(address)));
                assert_eq!(parsed.port(), Some(5543));
                assert_eq!(parsed.username(), user);
                assert!(
                    parsed.password() == Some(password),
                    "unexpected product password"
                );
                assert_eq!(parsed.path(), format!("/{database}"));
                assert_eq!(parsed.query(), Some("sslmode=require"));
                assert!(rendered.contains(&format!("@[{address}]:5543/")));
            }
        }
    }

    #[test]
    fn spatial_breg_uses_the_governed_bbox_role_for_its_runtime() {
        for label in ["breg_test", "breg"] {
            let names = Names::new(RUN_ID, label);
            let expected = spatial_bbox_role_for(&names.runtime_role);
            assert_eq!(spatial_bbox_role(&names), expected);
            assert!(expected.starts_with("breg_bbox_"));
            assert!(expected.len() <= 63);
            let batches =
                Batches::new(&names, true, true, "migration-secret", "runtime-secret").unwrap();
            let statement = batches.bbox_role.unwrap();
            assert_eq!(
                statement,
                format!(
                    "CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS",
                    quote_identifier(&expected)
                )
            );
            assert!(!statement.contains("PASSWORD"));
        }
    }

    /// Vectors for BReg's `spatial_bbox_role`, which names the role BReg
    /// checks for at startup. The run-shaped vector is the name BReg looked up
    /// on a PostgreSQL server for that runtime role.
    #[test]
    fn spatial_bbox_role_matches_breg() {
        assert_eq!(
            spatial_bbox_role_for("abc_runtime"),
            "abc_runtime__spatial_bbox"
        );
        let at_the_limit = "r".repeat(49);
        assert_eq!(
            spatial_bbox_role_for(&at_the_limit),
            format!("{at_the_limit}__spatial_bbox")
        );
        assert_eq!(
            spatial_bbox_role_for(&"r".repeat(60)),
            "breg_bbox_254fe84b299dbd51"
        );
        assert_eq!(
            spatial_bbox_role_for("rstack_9e563cecd9554dcca89e0615844796bd_breg_test_runtime"),
            "breg_bbox_a49e726b4d6452da"
        );
    }

    #[test]
    fn long_runtime_role_plans_with_valid_policy_role_prefix() {
        let runtime_role = format!("rstack_{}_extra_project_runtime", "0".repeat(32));
        assert!(runtime_role.len() > 43);
        let target = ProvisionTarget {
            database: "rstack_test".to_owned(),
            migration: RoleCredential::new("rstack_migration", "secret"),
            runtime: RoleCredential::new(&runtime_role, "secret"),
        };
        let policy = PolicyRolePlan {
            roles: vec![DerivedPolicyRole {
                kind: "record".to_owned(),
                profile_id: "reader".to_owned(),
                role_name: policy_role_name_for(&runtime_role, "record", "reader"),
            }],
            derived_prefixes: derived_policy_role_prefixes(&runtime_role),
        };
        let product = ProductDatabase {
            product: "rstack-dev",
            layout: SchemaLayout::Owned(BREG_SCHEMAS.map(str::to_owned).to_vec()),
            btree_gist: true,
            spatial: None,
        };
        let planned = plan_with_policy_roles(&product, &target, Some(&policy))
            .expect("long runtime role must produce a valid derived prefix plan");
        assert_eq!(policy.derived_prefixes, vec!["breg_p_".to_owned()]);
        assert!(planned.statements().iter().any(|s| s.step == "role.policy"));
    }

    /// The grant names the schema the PostGIS statements create, so it runs
    /// after them, on a fresh database and on a retained one.
    #[test]
    fn spatial_policy_roles_get_postgis_usage_after_the_extension() {
        let names = Names::new(RUN_ID, "breg");
        let role = policy_role_name_for(&names.runtime_role, "record", "reader");
        let policy = PolicyRolePlan {
            roles: vec![DerivedPolicyRole {
                kind: "record".to_owned(),
                profile_id: "reader".to_owned(),
                role_name: role.clone(),
            }],
            derived_prefixes: derived_policy_role_prefixes(&names.runtime_role),
        };
        let target = ProvisionTarget {
            database: names.database.clone(),
            migration: RoleCredential::new(&names.migration_role, "secret"),
            runtime: RoleCredential::new(&names.runtime_role, "secret"),
        };
        let planned = plan_with_policy_roles(
            &product_database(&names, true, true),
            &target,
            Some(&policy),
        )
        .unwrap();
        let batches = Batches::from_plan(&planned).unwrap();
        let grant = format!(
            "GRANT USAGE ON SCHEMA registry_spatial_ext TO {}",
            quote_identifier(&role)
        );
        assert!(batches.postgis.unwrap().ends_with(&grant));
        assert!(!batches.setup.contains("registry_spatial_ext"));
        assert!(!batches.retained_setup.contains("registry_spatial_ext"));
    }

    #[test]
    fn policy_role_name_matches_breg() {
        assert_eq!(
            policy_role_name_for("abc_runtime", "record", "reader"),
            "abc_runtime__p_bf6586b2068b1cfd"
        );
        assert_eq!(
            policy_role_name_for(&"r".repeat(44), "record", "reader"),
            "breg_p_96f4b8948175ce65"
        );
        assert_eq!(
            policy_role_name_for(&"r".repeat(45), "record", "reader"),
            "breg_p_16fd9c769d1b0d91"
        );
        assert_eq!(
            policy_role_name_for(
                "rstack_9e563cecd9554dcca89e0615844796bd_breg_test_runtime",
                "system",
                "system-record-timer"
            ),
            "breg_p_fc0d404addab9c7a"
        );
    }

    #[test]
    fn run_object_names_list_every_name_provision_creates() {
        let profiles = || BTreeSet::from(["officer".to_owned(), "reader".to_owned()]);
        for (label, spatial, access_profiles) in [
            ("breg", true, Some(profiles())),
            ("breg_test", false, Some(profiles())),
            ("casework", false, None),
            ("notifications", false, None),
        ] {
            let names = Names::new(RUN_ID, label);
            let mut expected = vec![names.migration_role.clone(), names.runtime_role.clone()];
            if spatial {
                let bbox = spatial_bbox_role(&names);
                assert!(!bbox.contains(RUN_ID), "the bbox role is not run-scoped");
                expected.push(bbox);
            }
            if access_profiles.is_some() {
                for (kind, profile) in [
                    ("record", "officer"),
                    ("action", "officer"),
                    ("proposal", "officer"),
                    ("record", "reader"),
                    ("action", "reader"),
                    ("proposal", "reader"),
                    ("system", "system-proposal-apply"),
                    ("system", "system-record-timer"),
                ] {
                    let role = policy_role_name_for(&names.runtime_role, kind, profile);
                    assert!(!role.contains(RUN_ID), "{role} is not run-scoped");
                    expected.push(role);
                }
            }
            expected.push(names.database.clone());
            let provisioned = RunDatabase {
                label: label.to_owned(),
                spatial,
                access_profiles,
            };
            assert_eq!(run_object_names(RUN_ID, &provisioned).unwrap(), expected);
        }
        let breg = RunDatabase::without_policy_roles("breg");
        assert!(run_object_names("not-a-run", &breg).is_err());
        let other = RunDatabase::without_policy_roles("other");
        assert!(run_object_names(RUN_ID, &other).is_err());
    }

    #[test]
    fn the_session_database_is_per_run_with_two_roles_and_no_postgis() {
        assert!(is_rehearsal_label(SESSION_LABEL));
        for retained in ["breg", "casework", "notifications", "documents"] {
            assert!(!is_rehearsal_label(retained), "{retained} is retained");
        }
        let prefix = format!("rstack_{RUN_ID}_session");
        assert_eq!(
            run_object_names(RUN_ID, &RunDatabase::without_policy_roles(SESSION_LABEL)).unwrap(),
            [
                format!("{prefix}_migration"),
                format!("{prefix}_runtime"),
                prefix.clone()
            ]
        );
        assert!(format!("{prefix}_migration").len() <= 63);
        let names = Names::new(RUN_ID, SESSION_LABEL);
        let session = product_database(&names, false, false);
        assert!(matches!(session.layout, SchemaLayout::PublicForMigration));
        assert!(!session.btree_gist);
        assert!(session.spatial.is_none());
    }

    /// The statements `rstack dev` issued before it used the shared plan,
    /// written out as text. The shared plan must keep rendering exactly this
    /// for the same input.
    #[test]
    fn shared_plan_renders_the_statements_rstack_dev_has_always_issued() {
        for (label, breg, postgis) in [
            ("breg", true, false),
            ("breg", true, true),
            ("casework", false, false),
            ("notifications", false, false),
        ] {
            let names = Names::new(RUN_ID, label);
            let batches =
                Batches::new(&names, breg, postgis, "migration-secret", "runtime-secret").unwrap();
            let (database, migration, runtime) = (
                quote_identifier(&names.database),
                quote_identifier(&names.migration_role),
                quote_identifier(&names.runtime_role),
            );
            assert_eq!(
                batches.create_database,
                format!("CREATE DATABASE {database} WITH ALLOW_CONNECTIONS false"),
                "{label}"
            );
            assert_eq!(
                batches.access,
                format!(
                    "REVOKE ALL ON DATABASE {database} FROM PUBLIC; \
                     GRANT CONNECT ON DATABASE {database} TO {migration}, {runtime}; \
                     ALTER DATABASE {database} ALLOW_CONNECTIONS true"
                ),
                "{label}"
            );
            let expected_setup = if breg {
                let schemas = BREG_SCHEMAS
                    .iter()
                    .map(|schema| {
                        format!(
                            "CREATE SCHEMA \"{schema}\" AUTHORIZATION {migration}; \
                             REVOKE ALL ON SCHEMA \"{schema}\" FROM PUBLIC"
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                format!("CREATE EXTENSION btree_gist; {schemas}")
            } else {
                format!(
                    "REVOKE CREATE ON SCHEMA public FROM PUBLIC; \
                     GRANT USAGE, CREATE ON SCHEMA public TO {migration}; \
                     GRANT USAGE ON SCHEMA public TO {runtime}"
                )
            };
            assert_eq!(batches.setup, expected_setup, "{label}");
            if postgis {
                let bbox_role = spatial_bbox_role(&names);
                let bbox = quote_identifier(&bbox_role);
                assert_eq!(
                    batches.bbox_role.as_deref(),
                    Some(
                        format!(
                            "CREATE ROLE {bbox} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE \
                             NOINHERIT NOBYPASSRLS"
                        )
                        .as_str()
                    )
                );
                assert_eq!(
                    batches.postgis.as_deref(),
                    Some(
                        format!(
                            "CREATE SCHEMA IF NOT EXISTS registry_spatial_ext;\n\
                             REVOKE ALL ON SCHEMA registry_spatial_ext FROM PUBLIC;\n\
                             CREATE EXTENSION IF NOT EXISTS postgis WITH SCHEMA registry_spatial_ext;\n\
                             GRANT USAGE ON SCHEMA registry_spatial_ext TO {migration}, {runtime};\n\
                             GRANT {bbox} TO {migration} WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;\n\
                             GRANT USAGE ON SCHEMA registry_spatial_ext TO {bbox};"
                        )
                        .as_str()
                    )
                );
            } else {
                assert!(
                    batches.bbox_role.is_none() && batches.postgis.is_none(),
                    "{label}"
                );
            }
        }
    }

    #[test]
    fn casework_setup_gives_the_runtime_role_usage_on_public_and_only_the_migration_role_creation()
    {
        let names = Names::new(RUN_ID, "casework");
        let sql = Batches::new(&names, false, false, "migration-secret", "runtime-secret")
            .unwrap()
            .setup;
        assert!(
            sql.starts_with("REVOKE CREATE ON SCHEMA public FROM PUBLIC;"),
            "{sql}"
        );
        assert!(sql.contains(&format!(
            "GRANT USAGE, CREATE ON SCHEMA public TO {}",
            quote_identifier(&names.migration_role)
        )));
        assert!(sql.ends_with(&format!(
            "GRANT USAGE ON SCHEMA public TO {}",
            quote_identifier(&names.runtime_role)
        )));
        assert_eq!(sql.matches(&names.runtime_role).count(), 1, "{sql}");
    }

    #[test]
    fn notifications_setup_gives_the_runtime_role_no_public_schema_creation() {
        let names = Names::new(RUN_ID, "notifications");
        let sql = Batches::new(&names, false, false, "migration-secret", "runtime-secret")
            .unwrap()
            .setup;
        assert!(
            sql.starts_with("REVOKE CREATE ON SCHEMA public FROM PUBLIC;"),
            "{sql}"
        );
        assert!(!sql.contains(&format!(
            "CREATE ON SCHEMA public TO {}",
            quote_identifier(&names.runtime_role)
        )));
        assert_eq!(
            names.database,
            format!("rstack_{RUN_ID}_notifications"),
            "the notifications database is run-scoped"
        );
    }

    #[test]
    fn identifiers_and_passwords_are_quoted_for_postgresql() {
        assert_eq!(quote_identifier("a\"b"), "\"a\"\"b\"");
        assert_eq!(quote_literal("a'b"), "'a''b'");
    }

    #[test]
    fn role_statement_carries_a_postgresql_scram_verifier_not_cleartext() {
        let password = random_password().unwrap();
        let verifier = postgres_protocol::password::scram_sha_256(password.as_bytes());
        let sql = registry_platform_provision::sql::create_role_sql("rstack_role", &verifier);
        let expected = format!(
            "CREATE ROLE \"rstack_role\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{verifier}'"
        );
        assert!(verifier.starts_with("SCRAM-SHA-256$"));
        assert!(sql == expected && !sql.contains(password.as_str()));
    }

    #[test]
    fn empty_or_malformed_custom_root_sets_are_refused() {
        assert!(tls_connector(Some(b"")).is_err());
        assert!(tls_connector(Some(b"not a certificate")).is_err());
    }
}

/// Cleanup against a real server. `RSTACK_DEV_TEST_DATABASE_URL` names a
/// disposable PostgreSQL superuser over TLS and `RSTACK_DEV_TEST_DATABASE_CA`
/// its CA PEM file. Each test creates its own least-privilege owner, which
/// holds only CREATEROLE and CREATEDB, like the administrator a developer
/// gives `rstack dev`.
#[cfg(all(test, feature = "postgres-test"))]
pub(crate) mod postgres_tests {
    use super::*;
    use registry_platform_provision::sql::quote_literal;
    use std::{
        cell::RefCell,
        sync::{mpsc, Arc, Barrier},
        thread,
    };

    pub(crate) struct Server {
        runtime: Runtime,
        client: Client,
        _connection: AdminConnectionTask,
        url: Url,
        ca: Vec<u8>,
        suffix: String,
        owner_password: Zeroizing<String>,
        foreign_password: Zeroizing<String>,
        objects: RefCell<Vec<Names>>,
    }

    impl Server {
        pub(crate) fn start() -> Self {
            let url = std::env::var("RSTACK_DEV_TEST_DATABASE_URL")
                .expect("the postgres-test feature needs RSTACK_DEV_TEST_DATABASE_URL");
            let ca_file = std::env::var_os("RSTACK_DEV_TEST_DATABASE_CA")
                .expect("the postgres-test feature needs RSTACK_DEV_TEST_DATABASE_CA");
            let ca = std::fs::read(ca_file).unwrap();
            let (mut config, _) = admin_config(&url).unwrap();
            config.ssl_mode(SslMode::Require);
            let runtime = Builder::new_current_thread().enable_all().build().unwrap();
            let (client, connection) = runtime
                .block_on(config.connect(tls_connector(Some(&ca)).unwrap()))
                .unwrap();
            let connection = runtime.spawn(connection);
            let mut suffix = [0_u8; 6];
            getrandom::fill(&mut suffix).unwrap();
            let server = Self {
                runtime,
                client,
                _connection: connection,
                url: Url::parse(&url).unwrap(),
                ca,
                suffix: suffix.iter().map(|byte| format!("{byte:02x}")).collect(),
                owner_password: random_password().unwrap(),
                foreign_password: random_password().unwrap(),
                objects: RefCell::default(),
            };
            server.execute(&format!(
                "CREATE ROLE {} LOGIN CREATEROLE CREATEDB PASSWORD {}; \
                 CREATE ROLE {} LOGIN PASSWORD {}",
                quote_identifier(&server.owner()),
                quote_literal(&server.owner_password),
                quote_identifier(&server.foreign()),
                quote_literal(&server.foreign_password),
            ));
            server
        }

        fn owner(&self) -> String {
            format!("rstack_test_owner_{}", self.suffix)
        }

        /// A login role the owner neither created nor holds, so the owner
        /// may not signal its sessions.
        fn foreign(&self) -> String {
            format!("rstack_test_foreign_{}", self.suffix)
        }

        fn execute(&self, statement: &str) {
            self.runtime
                .block_on(self.client.batch_execute(statement))
                .unwrap();
        }

        fn exists(&self, catalog_query: &str, name: &str) -> bool {
            self.runtime
                .block_on(self.client.query_opt(catalog_query, &[&name]))
                .unwrap()
                .is_some()
        }

        fn url_as(&self, user: &str, password: &str, database: &str) -> String {
            let mut url = self.url.clone();
            url.set_username(user).unwrap();
            url.set_password(Some(password)).unwrap();
            url.set_path(&format!("/{database}"));
            url.into()
        }

        fn track(&self, key: &str, label: &str) -> Names {
            self.objects.borrow_mut().push(Names::new(key, label));
            Names::new(key, label)
        }

        /// Connects the owner as `rstack dev` does and provisions one
        /// database the foreign role may also enter.
        fn provision(&self, run_id: &str) -> (Database, String) {
            let owner_url = self.url_as(&self.owner(), &self.owner_password, "postgres");
            let mut database = Database::connect(&owner_url, Some(&self.ca), run_id).unwrap();
            let name = self.track(run_id, "breg_test").database;
            database.provision("breg_test", false, false).unwrap();
            self.execute(&format!(
                "GRANT CONNECT ON DATABASE {} TO {}",
                quote_identifier(&name),
                quote_identifier(&self.foreign()),
            ));
            (database, name)
        }

        /// Opens a session to `database` as the foreign role on its own
        /// thread, and closes it when `release` fires or is dropped.
        fn foreign_session(&self, database: &str) -> (mpsc::Sender<()>, thread::JoinHandle<()>) {
            let (mut config, _) =
                admin_config(&self.url_as(&self.foreign(), &self.foreign_password, database))
                    .unwrap();
            config.ssl_mode(SslMode::Require);
            let tls = tls_connector(Some(&self.ca)).unwrap();
            let (opened, ready) = mpsc::channel();
            let (release, released) = mpsc::channel::<()>();
            let session = thread::spawn(move || {
                let runtime = Builder::new_current_thread().enable_all().build().unwrap();
                runtime.block_on(async {
                    let (client, connection) = config.connect(tls).await.unwrap();
                    let connection = tokio::spawn(connection);
                    client.batch_execute("SELECT 1").await.unwrap();
                    opened.send(()).unwrap();
                    tokio::task::spawn_blocking(move || {
                        let _ = released.recv();
                    })
                    .await
                    .unwrap();
                    drop(client);
                    let _ = connection.await;
                });
            });
            ready.recv().expect("the foreign session opened");
            (release, session)
        }

        fn run_id() -> String {
            let mut bytes = [0_u8; 16];
            getrandom::fill(&mut bytes).unwrap();
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let mut statements = Vec::new();
            for names in self.objects.get_mut() {
                statements.push(format!(
                    "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                    quote_identifier(&names.database)
                ));
                for role in [&names.migration_role, &names.runtime_role] {
                    statements.push(format!("DROP ROLE IF EXISTS {}", quote_identifier(role)));
                }
            }
            for role in [self.owner(), self.foreign()] {
                statements.push(format!("DROP ROLE IF EXISTS {}", quote_identifier(&role)));
            }
            // One statement at a time: DROP DATABASE refuses to run inside
            // the implicit transaction of a multi-statement batch.
            for statement in statements {
                if self
                    .runtime
                    .block_on(self.client.batch_execute(&statement))
                    .is_err()
                {
                    eprintln!("could not clean up fixture object with {statement}");
                }
            }
        }
    }

    /// Isolated disposable database fixture for a non-admin role tracked by `Server`.
    pub(crate) struct MigrationDb {
        url: Zeroizing<String>,
        database: String,
        role: String,
        password: Zeroizing<String>,
    }

    impl MigrationDb {
        pub(crate) fn is_role(&self, candidate: &str) -> bool {
            self.role == candidate
        }
    }

    /// Temporary owner-only `ca_file` and `credential_file` backing one `HostInput::Postgres`.
    pub(crate) struct MigrationHostInput {
        _dir: tempfile::TempDir,
        input: crate::connections::HostInput,
    }

    impl MigrationHostInput {
        pub(crate) fn host_input(&self) -> &crate::connections::HostInput {
            &self.input
        }

        pub(crate) fn assert_no_secret_leak(&self, db: &MigrationDb, text: &str, ctx: &str) {
            let crate::connections::HostInput::Postgres {
                port,
                ca_file,
                credential_file,
                ..
            } = &self.input
            else {
                unreachable!("migration fixture always builds HostInput::Postgres");
            };
            let port_text = port.to_string();
            let dir = self._dir.path().to_string_lossy();
            let ca = ca_file.to_string_lossy();
            let cred = credential_file.to_string_lossy();
            let needles: [&str; 8] = [
                db.password.as_str(),
                db.url.as_str(),
                db.role.as_str(),
                db.database.as_str(),
                port_text.as_str(),
                dir.as_ref(),
                ca.as_ref(),
                cred.as_ref(),
            ];
            assert!(
                needles.iter().all(|s| !s.is_empty() && !text.contains(s)),
                "{ctx}: refusal leaked fixture secret, identifier, port, or path"
            );
        }
    }

    pub(crate) struct RoleSession {
        client: Option<Client>,
        connection: Option<AdminConnectionTask>,
    }

    impl RoleSession {
        pub(crate) fn client_mut(&mut self) -> &mut Client {
            self.client.as_mut().expect("role session is open")
        }

        pub(crate) async fn close(mut self) {
            drop(self.client.take());
            match self.connection.take().expect("role session is open").await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => panic!("migration test connection closed with a driver error"),
                Err(_) => panic!("migration test connection task failed"),
            }
        }
    }

    impl Drop for RoleSession {
        fn drop(&mut self) {
            drop(self.client.take());
            if let Some(connection) = self.connection.take() {
                connection.abort();
            }
        }
    }

    impl Server {
        pub(crate) fn block_on<F: Future>(&self, future: F) -> F::Output {
            self.runtime.block_on(future)
        }

        /// Provision one unique isolated database and non-admin role with
        /// CONNECT on the database and USAGE, CREATE on `public`. Call outside `block_on`.
        pub(crate) fn create_migration_db(&self) -> MigrationDb {
            use registry_platform_provision::sql::{
                create_database_sql, database_access_sql, public_schema_sql,
            };

            let names = self.track(&Self::run_id(), "mig");
            let (role, password) = (names.runtime_role, random_password().unwrap());
            self.execute(&format!(
                "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE \
                 NOINHERIT NOBYPASSRLS PASSWORD {}",
                quote_identifier(&role),
                quote_literal(&password),
            ));
            // CREATE DATABASE refuses to run inside a multi-statement batch.
            self.execute(&create_database_sql(&names.database));
            self.execute(&database_access_sql(&names.database, &role, &role));

            let mut admin_url = self.url.clone();
            admin_url.set_path(&format!("/{}", names.database));
            self.block_on(async {
                let mut admin = self.connect_verified_tls(admin_url.as_str()).await;
                admin
                    .client_mut()
                    .batch_execute(&public_schema_sql(&role, &role))
                    .await
                    .unwrap();
                admin.close().await;
            });
            let url = Zeroizing::new(self.url_as(&role, &password, &names.database));
            MigrationDb {
                url,
                database: names.database,
                role,
                password,
            }
        }

        /// Build temporary owner-only `ca_file` and `credential_file` matching
        /// `docker::Docker::start_function_postgres` for a disposable non-admin DB.
        pub(crate) fn migration_host_input(
            &self,
            db: &MigrationDb,
            connection: &str,
            ca_pem: Option<&[u8]>,
            port_override: Option<u16>,
        ) -> MigrationHostInput {
            #[derive(Serialize)]
            struct Credential<'a> {
                user: &'a str,
                password: &'a str,
            }
            let dir = tempfile::tempdir().unwrap();
            let credential_file = dir.path().join(format!("connection-{connection}"));
            let pg_dir = dir.path().join(format!("function-postgres-{connection}"));
            crate::private_directory(&pg_dir).unwrap();
            let ca_file = pg_dir.join("postgres-ca.crt");
            crate::write_private(&ca_file, ca_pem.unwrap_or(&self.ca)).unwrap();
            let credential = Zeroizing::new(
                serde_json::to_vec(&Credential {
                    user: &db.role,
                    password: &db.password,
                })
                .unwrap(),
            );
            crate::write_private(&credential_file, &credential).unwrap();
            MigrationHostInput {
                _dir: dir,
                input: crate::connections::HostInput::Postgres {
                    port: port_override.unwrap_or_else(|| self.url.port().unwrap_or(5432)),
                    database: db.database.clone(),
                    ca_file,
                    credential_file,
                },
            }
        }

        /// Open a verified-TLS session as the test role with no admin startup options.
        pub(crate) async fn connect_migration_db(&self, db: &MigrationDb) -> RoleSession {
            self.connect_verified_tls(&db.url).await
        }

        async fn connect_verified_tls(&self, url: &str) -> RoleSession {
            let (mut config, endpoint) = admin_config(url).unwrap();
            assert_eq!(endpoint.transport, DatabaseTransport::VerifiedTls);
            assert!(
                config.get_options().is_none(),
                "migration test session must not carry admin startup options"
            );
            config.ssl_mode(SslMode::Require);
            let (client, connection) = config
                .connect(tls_connector(Some(&self.ca)).unwrap())
                .await
                .unwrap();
            let mut session = RoleSession {
                client: Some(client),
                connection: Some(tokio::spawn(connection)),
            };
            let tls_sql = "SELECT COALESCE((SELECT ssl FROM pg_catalog.pg_stat_ssl \
                           WHERE pid = pg_backend_pid()), false)";
            assert!(
                session
                    .client_mut()
                    .query_one(tls_sql, &[])
                    .await
                    .unwrap()
                    .get::<_, bool>(0),
                "migration test session must use TLS"
            );
            session
        }
    }

    const DATABASE_EXISTS: &str = "SELECT 1 FROM pg_database WHERE datname = $1";
    const ROLE_EXISTS: &str = "SELECT 1 FROM pg_roles WHERE rolname = $1";

    fn catalog_snapshot(server: &Server, names: &Names, guard_creates: bool) -> String {
        let roles = [&names.migration_role, &names.runtime_role];
        let mut config = admin_config(server.url.as_str()).unwrap().0;
        config.dbname(&names.database);
        let (client, task) = server
            .runtime
            .block_on(
                AdminTransport::Tls(tls_connector(Some(&server.ca)).unwrap())
                    .connect(&config, CONNECTION_TIMEOUT),
            )
            .unwrap();
        let sections = server.runtime.block_on(async {
            let roles = roles.map(String::as_str).to_vec();
            let roles_and_members = client
                .query_one(
                    "SELECT ARRAY(SELECT concat_ws('|', rolname, rolsuper, rolinherit, rolcreaterole, \
                         rolcreatedb, rolcanlogin, rolreplication, rolbypassrls, rolconnlimit, \
                         rolvaliduntil, rolconfig) FROM pg_roles WHERE rolname = ANY($1) ORDER BY rolname), \
                     ARRAY(SELECT concat_ws('|', pg_get_userbyid(roleid), pg_get_userbyid(member), \
                         pg_get_userbyid(grantor), admin_option, inherit_option, set_option) \
                         FROM pg_auth_members WHERE pg_get_userbyid(roleid) = ANY($1) \
                         OR pg_get_userbyid(member) = ANY($1) ORDER BY 1)",
                    &[&roles],
                )
                .await
                .unwrap();
            let database = client
                .query_one(
                    "SELECT concat_ws('|', pg_get_userbyid(datdba), datallowconn, datistemplate), \
                     ARRAY(SELECT acl::text FROM unnest(datacl) acl ORDER BY 1) \
                     FROM pg_database WHERE datname::text = $1",
                    &[&names.database],
                )
                .await
                .unwrap();
            let inside = client
                .query_one(
                    "SELECT ARRAY(SELECT concat_ws('|', nspname, pg_get_userbyid(nspowner), \
                         ARRAY(SELECT acl::text FROM unnest(nspacl) acl ORDER BY 1)) \
                         FROM pg_namespace WHERE nspname !~ '^pg_' \
                         AND nspname <> 'information_schema' ORDER BY nspname), \
                     ARRAY(SELECT concat_ws('|', extname, extversion, nspname) \
                         FROM pg_extension JOIN pg_namespace ON pg_namespace.oid = extnamespace ORDER BY extname)",
                    &[],
                )
                .await
                .unwrap();
            if guard_creates {
                client
                    .batch_execute(
                        "GRANT USAGE, CREATE ON SCHEMA registry_internal TO PUBLIC; \
                         CREATE FUNCTION public.reject_creation() RETURNS event_trigger \
                         LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'unexpected create'; END $$; \
                         CREATE EVENT TRIGGER reject_creation ON ddl_command_start \
                         WHEN TAG IN ('CREATE SCHEMA', 'CREATE EXTENSION') \
                         EXECUTE FUNCTION public.reject_creation()",
                    )
                    .await
                    .unwrap();
            }
            [
                roles_and_members.get::<_, Vec<String>>(0).join("\n"),
                roles_and_members.get::<_, Vec<String>>(1).join("\n"),
                database.get::<_, String>(0),
                database.get::<_, Vec<String>>(1).join("\n"),
                inside.get::<_, Vec<String>>(0).join("\n"),
                inside.get::<_, Vec<String>>(1).join("\n"),
            ]
        });
        drop(client);
        server.runtime.block_on(task).unwrap().unwrap();
        sections
            .join("\n--\n")
            .replace(&names.migration_role, "<migration>")
            .replace(&names.runtime_role, "<runtime>")
    }

    #[test]
    fn fresh_and_retained_breg_match_the_shared_plan() {
        use registry_platform_provision::{admin_config as shared_admin_config, execute, Mode};

        let server = Server::start();
        let owner_url = server.url_as(&server.owner(), &server.owner_password, "postgres");
        let project = Server::run_id();
        let fresh_run = Server::run_id();
        let actual = server.track(&project, "breg");
        let fresh = server.track(&fresh_run, "breg");
        let expected = server.track(&Server::run_id(), "breg");
        let admin = shared_admin_config(&owner_url, Some(&server.ca)).unwrap();
        let password = random_password().unwrap();
        let target = ProvisionTarget {
            database: expected.database.clone(),
            migration: RoleCredential::new(&expected.migration_role, password.as_str()),
            runtime: RoleCredential::new(&expected.runtime_role, password.as_str()),
        };
        let product = ProductDatabase {
            product: "rstack-dev",
            layout: SchemaLayout::Owned(BREG_SCHEMAS.map(str::to_owned).to_vec()),
            btree_gist: true,
            spatial: None,
        };
        server
            .runtime
            .block_on(execute(
                &admin,
                &registry_platform_provision::plan(&product, &target).unwrap(),
                Mode::Converge,
            ))
            .expect("provision the reference BReg database");
        let reference = catalog_snapshot(&server, &expected, false);
        assert!(reference.contains("btree_gist|"));

        let mut attached = Database::connect(&owner_url, Some(&server.ca), &fresh_run).unwrap();
        attached.provision("breg", true, false).unwrap();
        assert_eq!(catalog_snapshot(&server, &fresh, false), reference);
        attached.cleanup().unwrap();

        let mut first = Database::connect(&owner_url, Some(&server.ca), &Server::run_id()).unwrap();
        first.set_project_key(Some(project.clone()));
        let initial = first.provision("breg", true, false).unwrap();
        drop(first);
        assert_eq!(catalog_snapshot(&server, &actual, true), reference);
        server.execute(&format!(
            "GRANT CONNECT, CREATE ON DATABASE {} TO PUBLIC",
            quote_identifier(&actual.database)
        ));

        let mut second =
            Database::connect(&owner_url, Some(&server.ca), &Server::run_id()).unwrap();
        second.set_project_key(Some(project));
        let restarted = second
            .provision("breg", true, false)
            .expect("the second start must skip creation");
        assert_eq!(catalog_snapshot(&server, &actual, false), reference);
        for (before, after) in [
            (&initial.migration, &restarted.migration),
            (&initial.runtime, &restarted.runtime),
        ] {
            let tls = tls_connector(Some(&server.ca)).unwrap();
            let prior = server
                .runtime
                .block_on(tokio_postgres::connect(before, tls.clone()));
            assert_eq!(
                prior.err().and_then(|error| error.code().cloned()),
                Some(SqlState::INVALID_PASSWORD),
                "the prior credential must fail SCRAM authentication"
            );
            let (client, connection) = server
                .runtime
                .block_on(tokio_postgres::connect(after, tls))
                .expect("the rotated credential opens a session");
            drop(connection);
            drop(client);
        }
    }

    #[test]
    fn verified_tls_cleanup_waits_for_an_unconfirmed_create() {
        let server = Server::start();
        let run_id = Server::run_id();
        let names = server.track(&run_id, "breg");
        let ownership_key = u64::from_str_radix(&run_id[..16], 16).unwrap();
        let lock_high = (ownership_key >> 32) as i64;
        let lock_low = (ownership_key & u64::from(u32::MAX)) as i64;
        let admin_url = server.url_as(&server.owner(), &server.owner_password, "postgres");
        let ca = server.ca.clone();

        // A conflicting, uncommitted catalog entry delays only this CREATE.
        // Rolling back the blocker lets the original backend finish its CREATE.
        server.execute(&format!(
            "BEGIN; CREATE ROLE {}",
            quote_identifier(&names.migration_role)
        ));
        let (reported, report) = mpsc::channel();
        let provision = thread::spawn(move || {
            let mut runner = Database::connect(&admin_url, Some(&ca), &run_id)?;
            // Let the I/O deadline fire before PostgreSQL's statement deadline.
            runner.execute_admin("SET statement_timeout = '60s'")?;
            let result = runner.provision("breg", true, false);
            let unconfirmed = matches!(
                result
                    .as_ref()
                    .err()
                    .and_then(|error| error.downcast_ref::<ProvisionError>()),
                Some(ProvisionError::EffectUnconfirmed {
                    step: "role.migration"
                })
            );
            reported.send((unconfirmed, runner.pending_names()))?;
            runner.cleanup()
        });

        let observed = server.runtime.block_on(async {
            tokio::time::timeout(OPERATION_TIMEOUT, async {
                loop {
                    server
                        .client
                        .batch_execute("SELECT pg_stat_clear_snapshot()")
                        .await
                        .unwrap();
                    let row = server.client.query_opt(
                        "SELECT EXISTS (SELECT FROM pg_locks held WHERE held.pid = activity.pid \
                             AND held.locktype = 'advisory' AND held.granted AND held.objsubid = 1 \
                             AND held.classid::bigint = $2 AND held.objid::bigint = $3) \
                         FROM pg_stat_activity activity \
                         WHERE activity.wait_event = 'transactionid' \
                         AND left(activity.query, 12) = 'CREATE ROLE ' \
                         AND strpos(activity.query, $1) > 0",
                        &[&names.migration_role, &lock_high, &lock_low],
                    ).await.unwrap();
                    if let Some(row) = row {
                        break row.get::<_, bool>(0);
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
        });

        let report = if matches!(observed, Ok(true)) {
            report
                .recv_timeout(OPERATION_TIMEOUT + Duration::from_secs(5))
                .ok()
        } else {
            None
        };
        let cleanup_waited =
            report.as_ref().is_some_and(|(unconfirmed, _)| *unconfirmed)
                && server.runtime.block_on(async {
                    tokio::time::timeout(CLEANUP_ATTEMPT_TIMEOUT, async {
                        loop {
                            let waiting = server.client.query_one(
                            "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' \
                             AND NOT granted AND objsubid = 1 \
                             AND classid::bigint = $1 AND objid::bigint = $2)",
                            &[&lock_high, &lock_low],
                        ).await.unwrap().get::<_, bool>(0);
                            if waiting {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    })
                    .await
                    .is_ok()
                });
        server.execute("ROLLBACK");
        let cleanup = provision.join().unwrap();

        assert!(
            observed.expect("the fixture observed the delayed CREATE"),
            "the CREATE backend must hold the run ownership lock"
        );
        assert_eq!(report, Some((true, vec![names.migration_role.clone()])));
        assert!(
            cleanup_waited,
            "cleanup must wait on the original CREATE backend"
        );
        cleanup.expect("cleanup succeeds after the original backend finishes");
        assert!(!server.exists(ROLE_EXISTS, &names.migration_role));
        assert!(!server.exists(DATABASE_EXISTS, &names.database));
    }

    #[test]
    fn verified_tls_confirmed_statement_cancellation_keeps_the_admin_session() {
        let server = Server::start();
        let run_id = Server::run_id();
        let names = server.track(&run_id, "breg");
        let admin_url = server.url_as(&server.owner(), &server.owner_password, "postgres");
        let mut runner = Database::connect(&admin_url, Some(&server.ca), &run_id).unwrap();
        runner
            .execute_admin("SET statement_timeout = '1s'")
            .unwrap();
        server.execute(&format!(
            "BEGIN; CREATE ROLE {}",
            quote_identifier(&names.migration_role)
        ));
        let result = runner.provision("breg", true, false);
        server.execute("ROLLBACK");

        let error = result.err().expect("the blocked CREATE was canceled");
        assert!(matches!(
            error.downcast_ref::<ProvisionError>(),
            Some(ProvisionError::StatementFailed { step: "role.migration", sqlstate })
                if sqlstate == SqlState::QUERY_CANCELED.code()
        ));
        assert!(runner.pending_names().is_empty());
        assert!(!runner.admin_session_failed);
        runner.execute_admin("SELECT 1").unwrap();
        assert!(!server.exists(ROLE_EXISTS, &names.migration_role));
    }

    #[test]
    fn cleanup_outlasts_a_session_it_may_not_signal() {
        let server = Server::start();
        let run_id = Server::run_id();
        let (mut database, name) = server.provision(&run_id);
        let (release, session) = server.foreign_session(&name);
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_secs(1));
            drop(release);
        });

        database
            .cleanup()
            .expect("cleanup waits out the foreign session");

        releaser.join().unwrap();
        session.join().unwrap();
        assert!(database.pending_names().is_empty());
        assert!(!server.exists(DATABASE_EXISTS, &name));
        let names = Names::new(&run_id, "breg_test");
        for role in [names.migration_role, names.runtime_role] {
            assert!(!server.exists(ROLE_EXISTS, &role), "{role} was dropped");
        }
    }

    #[test]
    fn cleanup_names_the_backends_it_could_not_outlast() {
        let server = Server::start();
        let run_id = Server::run_id();
        let (mut database, name) = server.provision(&run_id);
        let (release, session) = server.foreign_session(&name);
        let started = Instant::now();

        let error = database
            .cleanup_until(Instant::now() + Duration::from_secs(3))
            .unwrap_err();

        let elapsed = started.elapsed();
        let message = format!("{error:#}");
        assert!(
            elapsed >= Duration::from_secs(2),
            "cleanup retried until its deadline, not {elapsed:?}: {message}"
        );
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
        assert!(
            message.starts_with("PostgreSQL cleanup is incomplete for 3 resource(s): database: "),
            "{message}"
        );
        assert!(
            message.contains("permission denied to terminate process"),
            "{message}"
        );
        assert!(
            message.contains(
                "backends still using the database, by type: \
                 session of a role this administrator does not hold (1): "
            ),
            "{message}"
        );
        assert!(!message.contains(&server.foreign()), "{message}");
        assert_eq!(
            database.pending_names(),
            run_object_names(&run_id, &RunDatabase::without_policy_roles("breg_test")).unwrap(),
            "the run keeps every resource it could not release"
        );
        assert!(server.exists(DATABASE_EXISTS, &name));

        drop(release);
        session.join().unwrap();
        database
            .cleanup()
            .expect("a later attempt releases the retained resources");
        assert!(database.pending_names().is_empty());
        assert!(!server.exists(DATABASE_EXISTS, &name));
    }

    #[test]
    fn journal_recovers_only_the_selected_run_and_survives_a_failed_drop() {
        let server = Server::start();
        let maintenance = server.track(&Server::run_id(), "session").database;
        server.execute(&format!(
            "CREATE DATABASE {} OWNER {}",
            quote_identifier(&maintenance),
            quote_identifier(&server.owner())
        ));
        super::journal::exercise_recovery(
            &server.url_as(&server.owner(), &server.owner_password, &maintenance),
            &server.ca,
            &Server::run_id(),
            &Server::run_id(),
        );
    }

    #[test]
    fn a_lost_run_leaves_no_policy_role_behind() {
        let server = Server::start();
        let admin_url = server.url_as(&server.owner(), &server.owner_password, "postgres");
        let run_id = Server::run_id();
        server.track(&run_id, "breg_test");
        let provisioned = RunDatabase {
            label: "breg_test".to_owned(),
            spatial: false,
            access_profiles: Some(BTreeSet::from(["officer".to_owned(), "reader".to_owned()])),
        };
        let mut run = Database::connect(&admin_url, Some(&server.ca), &run_id).unwrap();
        run.provision_breg(
            &provisioned.label,
            provisioned.spatial,
            provisioned.access_profiles.as_ref().unwrap(),
        )
        .unwrap();
        let created = run.pending_names();
        let (database, roles) = created.split_last().unwrap();
        assert_eq!(roles.len(), 10, "two login roles and eight policy roles");
        for role in roles {
            assert!(server.exists(ROLE_EXISTS, role), "{role}");
        }

        // The supervisor is lost: nothing is cleaned up by the run itself.
        let identity = run.recovery_identity().clone();
        drop(run);
        let mut recovery =
            Database::connect_for_recovery(&admin_url, Some(&server.ca), &run_id, &identity)
                .unwrap();
        recovery.adopt(&provisioned).unwrap();
        assert_eq!(recovery.pending_names(), created);
        recovery.cleanup().unwrap();
        assert!(!server.exists(DATABASE_EXISTS, database));
        for role in roles {
            assert!(
                !server.exists(ROLE_EXISTS, role),
                "{role} survived recovery"
            );
        }
    }

    #[test]
    fn concurrent_rehearsal_drop_deadlines_report_activity_and_preserve_project_data() {
        let server = Server::start();
        let admin_url = server.url_as(&server.owner(), &server.owner_password, "postgres");
        let project_key = Server::run_id();
        server.track(&project_key, "breg");
        let statement_run = Server::run_id();
        let io_run = Server::run_id();
        let statement_names = server.track(&statement_run, "breg_test");
        let io_names = server.track(&io_run, "breg_test");
        let mut statement = Database::connect(&admin_url, Some(&server.ca), &statement_run)
            .expect("connect the first run's administrator");
        statement.set_project_key(Some(project_key));
        let retained = statement.provision("breg", true, false).unwrap();
        statement.provision("breg_test", true, false).unwrap();
        let mut io = Database::connect(&admin_url, Some(&server.ca), &io_run)
            .expect("connect the second run's administrator");
        io.provision("breg_test", true, false).unwrap();

        let (retained_client, retained_session) = server
            .runtime
            .block_on(
                AdminTransport::Tls(tls_connector(Some(&server.ca)).unwrap()).connect(
                    &admin_config(&retained.migration).unwrap().0,
                    CONNECTION_TIMEOUT,
                ),
            )
            .unwrap();
        server
            .runtime
            .block_on(retained_client.batch_execute(
                "CREATE TABLE registry_data.cleanup_canary (id integer PRIMARY KEY); \
                 INSERT INTO registry_data.cleanup_canary VALUES (42)",
            ))
            .unwrap();

        for names in [&statement_names, &io_names] {
            server.execute(&format!(
                "GRANT CONNECT ON DATABASE {} TO {}",
                quote_identifier(&names.database),
                quote_identifier(&server.foreign()),
            ));
        }
        let (release_statement, statement_session) =
            server.foreign_session(&statement_names.database);
        let (release_io, io_session) = server.foreign_session(&io_names.database);

        statement
            .execute_admin("SET statement_timeout = '2s'")
            .unwrap();
        // Longer than the I/O deadline below, so that deadline fires first.
        io.execute_admin("SET statement_timeout = '6s'").unwrap();
        // COMMENT locks the database object against DROP until this transaction
        // rolls back. The locks do not block inspection of the maintenance catalog.
        server.execute(&format!(
            "BEGIN; COMMENT ON DATABASE {} IS 'cleanup-lock-sentinel'; \
             COMMENT ON DATABASE {} IS 'cleanup-lock-sentinel'",
            quote_identifier(&statement_names.database),
            quote_identifier(&io_names.database),
        ));
        let start = Arc::new(Barrier::new(3));
        let cleanup = |mut database: Database, seconds| {
            let start = start.clone();
            thread::spawn(move || {
                start.wait();
                let result = database.cleanup_until(Instant::now() + Duration::from_secs(seconds));
                (result, database)
            })
        };
        let statement = cleanup(statement, 5);
        let io = cleanup(io, 3);
        start.wait();
        let waiting_drops = || async {
            server
                .client
                .query_one(
                    "SELECT COUNT(*) FROM pg_catalog.pg_locks \
                      WHERE locktype = 'object' AND classid = 'pg_catalog.pg_database'::regclass \
                        AND NOT granted AND mode = 'AccessExclusiveLock' \
                        AND objid IN (SELECT oid FROM pg_catalog.pg_database WHERE datname IN ($1, $2))",
                    &[&statement_names.database, &io_names.database],
                )
                .await
                .unwrap()
                .get::<_, i64>(0)
        };
        let both_waited = server.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                while waiting_drops().await != 2 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .is_ok()
        });
        let (statement_result, statement) = statement.join().unwrap();
        let (io_result, io) = io.join().unwrap();
        // The client that met its I/O deadline is gone, but PostgreSQL still
        // runs its DROP. Released now, the lock could let that DROP succeed.
        let both_ended = server.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(15), async {
                while waiting_drops().await != 0 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .is_ok()
        });
        server.execute("ROLLBACK");
        drop(release_statement);
        drop(release_io);
        statement_session.join().unwrap();
        io_session.join().unwrap();

        assert!(
            both_waited,
            "both drops must contend concurrently on their database locks"
        );
        assert!(both_ended, "PostgreSQL must give up both blocked drops");
        for (result, runner, id, names, expected_failure) in [
            (
                statement_result,
                statement,
                &statement_run,
                &statement_names,
                "statement deadline",
            ),
            (io_result, io, &io_run, &io_names, "I/O deadline"),
        ] {
            let message = format!(
                "{:#}",
                result.expect_err("the database lock blocks cleanup")
            );
            assert!(message.contains(expected_failure), "{message}");
            assert!(
                message
                    .contains("database object locks, by mode: held ShareUpdateExclusiveLock (1)"),
                "{message}"
            );
            assert!(
                message.contains("session of a role this administrator does not hold (1)"),
                "{message}"
            );
            for private in [
                server.owner().as_str(),
                server.foreign().as_str(),
                server.url.host_str().unwrap(),
                &names.database,
                &names.migration_role,
                &names.runtime_role,
                "cleanup-lock-sentinel",
                "DETAIL:",
                "DROP DATABASE",
            ] {
                assert!(!message.contains(private), "{message}");
            }
            assert_eq!(
                runner.pending_names(),
                run_object_names(id, &RunDatabase::without_policy_roles("breg_test")).unwrap()
            );
            assert!(server.exists(DATABASE_EXISTS, &names.database));
            assert!(server.exists(ROLE_EXISTS, &names.migration_role));
            assert!(server.exists(ROLE_EXISTS, &names.runtime_role));

            let identity = runner.recovery_identity().clone();
            drop(runner);
            let mut recovery =
                Database::connect_for_recovery(&admin_url, Some(&server.ca), id, &identity)
                    .expect("reattach using the same cluster and maintenance database");
            recovery
                .adopt(&RunDatabase::without_policy_roles("breg_test"))
                .unwrap();
            recovery.cleanup().expect("recover the interrupted cleanup");
            assert!(recovery.pending_names().is_empty());
            assert!(!server.exists(DATABASE_EXISTS, &names.database));
            assert!(!server.exists(ROLE_EXISTS, &names.migration_role));
            assert!(!server.exists(ROLE_EXISTS, &names.runtime_role));
        }
        let rows = server
            .runtime
            .block_on(retained_client.query("SELECT id FROM registry_data.cleanup_canary", &[]))
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get::<_, i32>(0), 42);
        retained_session.abort();
    }
}

/// Explicit plaintext attach against a real server without TLS.
/// `RSTACK_DEV_TEST_PLAINTEXT_DATABASE_URL` names a disposable loopback
/// PostgreSQL administrator URL with `?sslmode=disable`. Without the variable
/// the test fails on the spot: a skipped database test is not database
/// verification.
#[cfg(all(test, feature = "postgres-test"))]
mod plaintext_postgres_tests {
    use super::*;

    #[test]
    fn loopback_plaintext_attach_provisions_and_cleans_up() {
        let admin_url = std::env::var("RSTACK_DEV_TEST_PLAINTEXT_DATABASE_URL")
            .expect("RSTACK_DEV_TEST_PLAINTEXT_DATABASE_URL names a plain loopback PostgreSQL URL");
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).unwrap();
        let run_id: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();

        let mut database = Database::connect(&admin_url, None, &run_id)
            .expect("attach to plain loopback PostgreSQL with sslmode=disable");
        let urls = database
            .provision("documents", false, false)
            .expect("provision documents database over loopback plaintext");
        assert_eq!(urls.transport, DatabaseTransport::LoopbackPlaintext);
        assert!(urls.runtime.ends_with("?sslmode=disable"));
        assert!(urls.migration.ends_with("?sslmode=disable"));
        for url in [&urls.migration, &urls.runtime] {
            let parsed = Url::parse(url).expect("product URL parses");
            let host = parsed.host_str().expect("product URL has a host");
            let ip: std::net::IpAddr = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse()
                .unwrap_or_else(|_| panic!("child product URL host must be a numeric IP: {host}"));
            assert!(
                ip.is_loopback(),
                "child product URL host must be a numeric loopback address: {host}"
            );
        }

        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        for url in [&urls.migration, &urls.runtime] {
            let (client, connection) = runtime
                .block_on(tokio_postgres::connect(url, tokio_postgres::NoTls))
                .expect("provisioned role logs in over plaintext loopback");
            let task = runtime.spawn(connection);
            let value: i32 = runtime
                .block_on(client.query_one("SELECT 1", &[]))
                .unwrap()
                .get(0);
            assert_eq!(value, 1);
            task.abort();
        }

        database
            .cleanup()
            .expect("cleanup drops every provisioned database and role");
        assert!(database.pending_names().is_empty());
        drop(database);

        // The workflow selects this test by its existing name. Exercise the
        // private selector against the same disposable server on loopback.
        let mut private_url = Url::parse(&admin_url).unwrap();
        private_url
            .query_pairs_mut()
            .append_pair("transport", "private-network-plaintext");
        let mut database = Database::connect(private_url.as_str(), None, &run_id)
            .expect("attach over the explicitly selected private transport");
        let urls = database.provision("documents", false, false).unwrap();
        assert_eq!(urls.transport, DatabaseTransport::PrivateNetworkPlaintext);
        let recorded_identity = database.recovery_identity().clone();
        let mut different_cluster = recorded_identity.clone();
        different_cluster.system_identifier ^= 1;
        let names = database.pending_names();
        assert!(!names.is_empty());
        drop(database);
        let refusal =
            Database::connect_for_recovery(private_url.as_str(), None, &run_id, &different_cluster)
                .err()
                .expect("a different cluster cannot take over the run");
        assert!(format!("{refusal:#}").contains("different PostgreSQL cluster"));
        let mut recovery =
            Database::connect_for_recovery(private_url.as_str(), None, &run_id, &recorded_identity)
                .expect("recover the private attachment from the recorded cluster");
        recovery
            .adopt(&RunDatabase::without_policy_roles("documents"))
            .unwrap();
        assert_eq!(recovery.pending_names(), names);
        recovery.cleanup().unwrap();
        assert!(recovery.pending_names().is_empty());
    }

    /// On a kept volume, Session's database stays per run beside a retained
    /// product database, and a lost run's recovery drops it with its roles.
    #[test]
    fn a_session_database_is_per_run_beside_retained_ones_and_recovered_after_a_lost_run() {
        let admin_url = std::env::var("RSTACK_DEV_TEST_PLAINTEXT_DATABASE_URL")
            .expect("RSTACK_DEV_TEST_PLAINTEXT_DATABASE_URL names a plain loopback PostgreSQL URL");
        let random_id = || {
            let mut bytes = [0_u8; 16];
            getrandom::fill(&mut bytes).unwrap();
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let (run_id, project_key) = (random_id(), random_id());
        let session = Names::new(&run_id, SESSION_LABEL);
        let retained = Names::new(&project_key, "casework");

        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let (admin, connection) = runtime
            .block_on(tokio_postgres::connect(&admin_url, tokio_postgres::NoTls))
            .unwrap();
        let admin_task = runtime.spawn(connection);
        let exists = |query: &str, name: &str| {
            runtime
                .block_on(admin.query_opt(query, &[&name]))
                .unwrap()
                .is_some()
        };
        let role_exists = |name: &str| exists("SELECT 1 FROM pg_roles WHERE rolname = $1", name);
        let database_exists =
            |name: &str| exists("SELECT 1 FROM pg_database WHERE datname = $1", name);

        let mut database = Database::connect(&admin_url, None, &run_id).unwrap();
        database.set_project_key(Some(project_key.clone()));
        let urls = database.provision(SESSION_LABEL, false, false).unwrap();
        let casework = database.provision("casework", false, false).unwrap();
        for (url, role) in [
            (&urls.migration, &session.migration_role),
            (&urls.runtime, &session.runtime_role),
            (&casework.runtime, &retained.runtime_role),
        ] {
            let parsed = Url::parse(url).unwrap();
            assert_eq!(parsed.username(), role.as_str());
            let (client, connection) = runtime
                .block_on(tokio_postgres::connect(url, tokio_postgres::NoTls))
                .expect("the provisioned role logs in");
            let task = runtime.spawn(connection);
            runtime.block_on(client.query_one("SELECT 1", &[])).unwrap();
            drop(client);
            task.abort();
        }
        let pending = database.pending_names();
        for name in [
            &session.migration_role,
            &session.runtime_role,
            &session.database,
        ] {
            assert!(pending.contains(name), "{name} is not owned by the run");
        }
        assert!(
            pending.iter().all(|name| !name.contains(&project_key)),
            "a retained object is owned by the run: {pending:?}"
        );

        // The supervisor is lost: nothing is cleaned up by the run itself.
        let identity = database.recovery_identity().clone();
        drop(database);
        let mut recovery =
            Database::connect_for_recovery(&admin_url, None, &run_id, &identity).unwrap();
        recovery
            .adopt(&RunDatabase::without_policy_roles(SESSION_LABEL))
            .unwrap();
        recovery.cleanup().unwrap();
        assert!(recovery.pending_names().is_empty());
        for role in [&session.migration_role, &session.runtime_role] {
            assert!(!role_exists(role), "{role} survived recovery");
        }
        assert!(!database_exists(&session.database));
        assert!(
            database_exists(&retained.database),
            "recovery dropped kept data"
        );

        for statement in [
            format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                quote_identifier(&retained.database)
            ),
            format!(
                "DROP ROLE IF EXISTS {}",
                quote_identifier(&retained.migration_role)
            ),
            format!(
                "DROP ROLE IF EXISTS {}",
                quote_identifier(&retained.runtime_role)
            ),
        ] {
            runtime.block_on(admin.batch_execute(&statement)).unwrap();
        }
        drop(admin);
        admin_task.abort();
    }
}
