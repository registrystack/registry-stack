// SPDX-License-Identifier: Apache-2.0

mod posture;
pub(crate) mod upgrade;
use crate::{ownership, Error, InstalledPlan, Package, Plan, Result};
use deadpool_postgres::{Client, Manager, ManagerConfig, Pool, PoolError, RecyclingMethod};
use duroxide_pg::{MigrationPolicy, PostgresProvider, ProviderConfig};
use registry_platform_activation as activation;
use registry_platform_dispatch::postgres::{enqueue, JobKey, JobTable};
use registry_platform_postgres as pg;
use registry_platform_posture::Posture;
use serde_json::Value;
use std::{cell::Cell, future::Future, io::Write, sync::Arc, time::Duration};
use tokio_postgres::{error::SqlState, NoTls, Transaction};
use uuid::Uuid;
use zeroize::Zeroizing;

pub struct Migration {
    pub id: &'static str,
    pub sql: &'static str,
}

/// Why a start got no use of its database.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    Unreachable,
    Login,
    NoDatabase,
    Certificate,
    NoTables,
}

impl Refusal {
    /// Only the kind of the error counts. The driver's text can name the host,
    /// the login or the database, so it goes nowhere.
    fn of(error: &PoolError, verified: bool) -> Self {
        let PoolError::Backend(error) = error else {
            return Self::Unreachable;
        };
        if let Some(code) = error.code() {
            return match *code {
                SqlState::INVALID_PASSWORD
                | SqlState::INVALID_AUTHORIZATION_SPECIFICATION
                | SqlState::INSUFFICIENT_PRIVILEGE => Self::Login,
                SqlState::INVALID_CATALOG_NAME => Self::NoDatabase,
                _ => Self::Unreachable,
            };
        }
        if error.is_closed() {
            return Self::Unreachable;
        }
        let mut io = None;
        let mut source = std::error::Error::source(error);
        while let Some(cause) = source {
            if cause.is::<rustls::Error>() {
                return Self::Certificate;
            }
            io = cause.downcast_ref::<std::io::Error>().or(io);
            source = cause.source();
        }
        // The TLS library reports a refused certificate as invalid data. A
        // server without TLS gives an error that has no cause.
        match io {
            Some(fault) if fault.kind() != std::io::ErrorKind::InvalidData => Self::Unreachable,
            _ if verified => Self::Certificate,
            _ => Self::Unreachable,
        }
    }
}

impl Migration {
    fn digest(&self) -> Result<String> {
        registry_platform_yaml::LocalId::new(self.id)
            .map_err(|_invalid_migration_id| Error::Invalid)?;
        Ok(crate::model::identity(
            b"flow-extension-v1",
            &[self.id, self.sql],
        ))
    }
}

const SCHEMA_VERSIONS: &[i64] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14, 16, 17, 18];
const ENGINE_SCHEMA: &str = "registry_flow_engine";

#[derive(Clone)]
pub struct Database {
    pool: Pool,
    retention: Option<crate::runtime::Retention>,
    url: Arc<Zeroizing<String>>,
    database: String,
    login: String,
    production: Option<posture::Production>,
    _ca: Option<Arc<tempfile::NamedTempFile>>,
    verified: bool,
}

// A failed inspection cannot establish deployment compatibility. During
// activation, a failed ledger operation instead leaves the write unconfirmed.
// Neither result may expose the underlying PostgreSQL details.
fn unverified_ledger(_inspection_failed: activation::Error) -> Error {
    Error::Incompatible
}

fn activation_unavailable(_operation_failed: activation::Error) -> Error {
    Error::Unavailable
}

fn layout() -> activation::Layout {
    // The installed delivery adapter maintains its protected handoffs with
    // these triggers. Unknown triggers still fail the split-role check.
    const DELIVERY: &[activation::KnownTrigger] = &[
        activation::KnownTrigger {
            relation: "flow_effects",
            trigger: "flow_retire_delivery_children",
            function: "flow_retire_delivery_children",
        },
        activation::KnownTrigger {
            relation: "flow_runs",
            trigger: "flow_clear_ended_content",
            function: "flow_clear_ended_content",
        },
        activation::KnownTrigger {
            relation: "flow_delivery_content",
            trigger: "flow_guard_staging",
            function: "flow_guard_staging",
        },
    ];
    activation::Layout::new(
        "flow",
        "flow_activations",
        "flow_migrations",
        DELIVERY,
        true,
    )
    .expect("static SQL names")
}

tokio::task_local! {
    /// Set when a statement or a connection attempt of this task failed
    /// because the server went away.
    static DISCONNECTED: Cell<bool>;
}

/// Report whether `work` met a lost connection. The public error of the
/// ledger stays the same for every cause.
pub(crate) async fn watch_disconnect<T>(work: impl Future<Output = T>) -> (T, bool) {
    DISCONNECTED
        .scope(Cell::new(false), async {
            let result = work.await;
            (result, DISCONNECTED.with(Cell::get))
        })
        .await
}

pub(crate) fn note_disconnect(error: &tokio_postgres::Error) {
    use std::error::Error as _;
    let lost = match error.code() {
        Some(code) => {
            code.code().starts_with("08")
                || [
                    SqlState::ADMIN_SHUTDOWN,
                    SqlState::CRASH_SHUTDOWN,
                    SqlState::CANNOT_CONNECT_NOW,
                ]
                .contains(code)
        }
        None => {
            error.is_closed()
                || error
                    .source()
                    .is_some_and(|cause| cause.is::<std::io::Error>())
        }
    };
    if lost {
        // Outside a watched activity nobody asks.
        let _ = DISCONNECTED.try_with(|seen| seen.set(true));
    }
}

fn table() -> JobTable {
    JobTable::new("registry_flow", "flow_outbox", "run_id", "intent").expect("static SQL names")
}

pub(crate) async fn intent(tx: &Transaction<'_>, run: Uuid, part: &str) -> Result<()> {
    let key = JobKey::new(run, part).map_err(|_invalid_outbox_key| Error::Invalid)?;
    enqueue(tx, &table(), &key, None)
        .await
        .map_err(|_may_include_database_detail| Error::Unavailable)
}

pub(crate) async fn audit(
    tx: &Transaction<'_>,
    run: Uuid,
    action: &str,
    actor: &str,
    detail: Value,
) -> Result<()> {
    tx.execute(
        "INSERT INTO flow_audit_intents (event_id, run_id, action, actor_key, detail)
                VALUES ($1,$2,$3,$4,$5)",
        &[&Uuid::new_v4(), &run, &action, &actor, &detail],
    )
    .await?;
    Ok(())
}

/// An older worker cannot participate in a new locking protocol. During an
/// upgrade also check for connections using the ledger role, including idle
/// pool members. This is a backstop, not permission to restart writers before
/// migration completes. The operator must fence reconnects throughout.
async fn require_quiescence(tx: &Transaction<'_>, runtime_role: &str) -> Result<()> {
    let occupied = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity s
           WHERE s.datname=current_database() AND s.pid<>pg_backend_pid()
             AND (s.usename=current_user OR s.usename=$1
                  OR s.usename IN (SELECT runtime_role FROM flow_activations)))",
            &[&runtime_role],
        )
        .await?
        .get::<_, bool>(0);
    if occupied {
        return Err(Error::Incompatible);
    }
    Ok(())
}

/// Activation and worker startup must accept exactly the same deployment.
pub(crate) fn matches_activation(p: &Package, row: &tokio_postgres::Row) -> bool {
    row.get::<_, &[u8]>("package") == p.bytes
        && row.get::<_, &str>("version") == p.version
        && row.get::<_, &str>("package_digest") == p.package_digest
        && row.get::<_, &str>("institution") == p.institution
        && row.get::<_, &str>("project") == p.project
        && p.binding_revision()
            .is_ok_and(|r| r == row.get::<_, &str>("binding_revision"))
        && serde_json::to_value(&p.bindings).is_ok_and(|b| b == row.get::<_, Value>("bindings"))
}

// Cancellation ends execution, but late receipt lookup still uses the original binding.
pub(crate) const NEEDS_DEPLOYMENT: &str =
    "(r.ended_at IS NULL OR (r.state='cancelled' AND r.reason='delivery-unknown'))";

impl Database {
    /// Pin retention at activation. A schema-only or read-only connection
    /// never retroactively sets retention on existing installations.
    pub fn with_retention(mut self, policy: crate::runtime::Retention) -> Self {
        self.retention = Some(policy);
        self
    }

    /// Explicit numeric loopback transport. Both database drivers must use
    /// the identical numeric loopback host, role and named database.
    pub async fn local(url: &str) -> Result<Self> {
        let endpoint = Self::transport_endpoint(url, false)?;
        let config = pg::parse_database_url(endpoint.as_str(), false)
            .map_err(|_private_connection_settings| Error::Invalid)?;
        let config = pg::loopback_postgres_connection(
            config,
            &registry_platform_config::resolve_database_host,
        )
        .map_err(|_loopback_not_verified| Error::Invalid)?;
        Self::connect(config, endpoint, false, None)
    }

    pub(crate) fn transport_endpoint(url: &str, verified: bool) -> Result<url::Url> {
        let mut endpoint = url::Url::parse(url).map_err(|_invalid_database_url| Error::Invalid)?;
        if !matches!(endpoint.scheme(), "postgres" | "postgresql")
            || endpoint.host_str().is_none()
            || endpoint.username().is_empty()
            || endpoint.fragment().is_some()
            || endpoint.path().trim_start_matches('/').is_empty()
            || endpoint.path().trim_start_matches('/').contains('/')
        {
            return Err(Error::Invalid);
        }
        match (verified, endpoint.query()) {
            (true, None | Some("sslmode=verify-full" | "sslmode=require")) => {
                endpoint.set_query(Some("sslmode=verify-full"));
            }
            (false, None | Some("sslmode=disable"))
                if matches!(endpoint.host_str(), Some("127.0.0.1" | "[::1]")) =>
            {
                endpoint.set_query(Some("sslmode=disable"));
            }
            _ => return Err(Error::Invalid),
        }
        Ok(endpoint)
    }

    /// Require chain and hostname verification in *both* drivers. Supplying
    /// only a CA path to one of them would permit a different engine store.
    pub async fn verified(url: &str, ca: Option<&[u8]>) -> Result<Self> {
        let endpoint = Self::transport_endpoint(url, true)?;
        let config = pg::parse_database_url(endpoint.as_str(), true)
            .map_err(|_private_connection_settings| Error::Invalid)?;
        Self::connect(config, endpoint, true, ca)
    }

    fn connect(
        mut config: tokio_postgres::Config,
        mut endpoint: url::Url,
        verified: bool,
        ca: Option<&[u8]>,
    ) -> Result<Self> {
        let login = config.get_user().ok_or(Error::Invalid)?.to_owned();
        let database = config
            .get_dbname()
            .filter(|s| !s.is_empty())
            .ok_or(Error::Invalid)?
            .to_string();
        config.options("-c search_path=registry_flow,pg_catalog");
        pg::set_runtime_session_defaults(&mut config);
        let mut certificate = None;
        // A restart of the server leaves dead sessions in the pool.
        let recycling = ManagerConfig {
            recycling_method: RecyclingMethod::Verified,
        };
        let manager = if verified {
            use tokio_postgres_rustls::MakeRustlsConnect;
            let tls = if let Some(ca) = ca {
                let roots = pg::pem_root_store(ca).map_err(|_invalid_ca_bundle| Error::Invalid)?;
                // SQLx accepts a path in its connection URL. Use exactly
                // the checked document, never reread a mutable alias.
                let mut file = tempfile::NamedTempFile::new().map_err(Error::io_unavailable)?;
                file.write_all(ca).map_err(Error::io_unavailable)?;
                endpoint
                    .query_pairs_mut()
                    .append_pair("sslrootcert", file.path().to_str().ok_or(Error::Invalid)?);
                certificate = Some(Arc::new(file));
                MakeRustlsConnect::new(
                    rustls::ClientConfig::builder_with_provider(
                        registry_platform_crypto::tls::provider(),
                    )
                    .with_safe_default_protocol_versions()
                    .map_err(|_invalid_tls_versions| Error::Invalid)?
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
                )
            } else {
                MakeRustlsConnect::with_native_certs()
                    .map_err(|_native_trust_store_unreadable| Error::Invalid)?
                    .0
            };
            Manager::from_config(config, tls, recycling)
        } else {
            Manager::from_config(config, NoTls, recycling)
        };
        let pool = Pool::builder(manager)
            .max_size(8)
            .wait_timeout(Some(Duration::from_secs(5)))
            .recycle_timeout(Some(Duration::from_secs(5)))
            .runtime(deadpool_postgres::Runtime::Tokio1)
            .build()
            .map_err(|_pool_setup_failed| Error::Unavailable)?;
        Ok(Self {
            pool,
            retention: None,
            url: Arc::new(Zeroizing::new(endpoint.into())),
            database,
            login,
            production: None,
            _ca: certificate,
            verified,
        })
    }

    pub(crate) async fn client(&self) -> Result<Client> {
        self.pool
            .get()
            .await
            .map_err(|_may_include_connection_detail| {
                let _ = DISCONNECTED.try_with(|seen| seen.set(true));
                Error::Unavailable
            })
    }

    /// The first connection of a start. A migration makes the tables, so only
    /// the other commands need them already.
    pub(crate) async fn first_connection(
        &self,
        migration: bool,
    ) -> std::result::Result<(), Refusal> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|error| Refusal::of(&error, self.verified))?;
        if migration {
            return Ok(());
        }
        // Any other state of the tables is for the check of the migrations.
        match activation::schema_state(&**client, &layout(), SCHEMA_VERSIONS).await {
            Ok(state) if state.applied.is_empty() => Err(Refusal::NoTables),
            _ => Ok(()),
        }
    }

    /// Before any write and before the schema check: a run of a retired
    /// history form can neither be replayed nor repaired by this version.
    pub(crate) async fn refuse_retired_history(&self) -> Result<()> {
        self.require_connection(false)?;
        upgrade::refuse_retired(&**self.client().await?).await
    }

    pub(crate) async fn provider(&self, migrate: bool) -> Result<Arc<PostgresProvider>> {
        self.require_connection(migrate)?;
        self.open_provider(migrate).await
    }

    async fn open_provider(&self, migrate: bool) -> Result<Arc<PostgresProvider>> {
        let client = self.client().await?;
        let ledger = self.verify_schema(&**client, migrate).await?;
        let mut config = ProviderConfig::url(self.url.as_str());
        config.schema_name = Some(ENGINE_SCHEMA.to_string());
        config.migration_policy = if migrate {
            MigrationPolicy::ApplyAll
        } else {
            MigrationPolicy::VerifyOnly
        };
        let provider = PostgresProvider::new_with_config(config)
            .await
            .map_err(|_may_include_provider_url| Error::Unavailable)?;
        let role = client
            .query_one(
                "SELECT current_user::text, current_database(), ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()",
                &[],
            )
            .await?;
        let (user, database, engine_ledger, ssl): (String, String, String, bool) = sqlx::query_as(
            "SELECT current_user::text,current_database()::text,ledger_id::text,
               (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())
             FROM registry_flow.flow_ledger WHERE current_user=session_user
               AND has_schema_privilege('registry_flow_engine','USAGE')
               AND has_table_privilege('registry_flow_engine.instances','SELECT')
               AND has_table_privilege('registry_flow_engine.instances','INSERT')
               AND has_table_privilege('registry_flow_engine.instances','UPDATE')",
        )
        .fetch_one(provider.pool())
        .await
        .map_err(|_may_include_role_detail| Error::Unavailable)?;
        if role.get::<_, String>(0) != user
            || role.get::<_, String>(1) != database
            || self.database != database
            || engine_ledger != ledger.to_string()
            || ssl != self.verified
            || role.get::<_, bool>(2) != self.verified
            || provider.schema_name() != ENGINE_SCHEMA
        {
            return Err(Error::Incompatible);
        }
        Ok(Arc::new(provider))
    }

    /// The schema owner runs migration explicitly. Starting a worker only
    /// verifies the provider's embedded migrations.
    pub async fn migrate(&self) -> Result<()> {
        self.migrate_with(&[]).await
    }

    /// Scoped connection for installed adapters. Callers must acquire a
    /// session per operation and release it before the next worker turn.
    pub async fn protected_session(&self) -> Result<Client> {
        self.require_connection(false)?;
        let client = self.client().await?;
        self.verify_schema(&**client, false).await?;
        Ok(client)
    }

    async fn verify_schema(
        &self,
        client: &impl tokio_postgres::GenericClient,
        migrate: bool,
    ) -> Result<Uuid> {
        let state = activation::schema_state(client, &layout(), SCHEMA_VERSIONS)
            .await
            .map_err(unverified_ledger)?;
        if state.applied != SCHEMA_VERSIONS {
            return Err(Error::Incompatible);
        }
        let ledger = self.ledger(client).await?;
        self.check_roles(client).await?;
        if !migrate {
            self.check_grants(client).await?;
        }
        Ok(ledger)
    }

    pub async fn verify_migrations(&self, migrations: &[Migration]) -> Result<()> {
        self.require_connection(false)?;
        let client = self.client().await?;
        self.verify_schema(&**client, false).await?;
        for migration in migrations {
            let expected = migration.digest()?;
            if client
                .query_opt(
                    "SELECT 1 FROM flow_extension_migrations WHERE id=$1 AND digest=$2",
                    &[&migration.id, &expected],
                )
                .await?
                .is_none()
            {
                return Err(Error::Incompatible);
            }
        }
        Ok(())
    }

    pub async fn migrate_with(&self, migrations: &[Migration]) -> Result<()> {
        self.require_connection(true)?;
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        tx.batch_execute(pg::migration_lock_timeout_sql()).await?;
        tx.batch_execute(
            "SELECT pg_advisory_xact_lock(1874711);
            CREATE SCHEMA IF NOT EXISTS registry_flow;
            REVOKE ALL ON SCHEMA registry_flow FROM PUBLIC;
            CREATE SCHEMA IF NOT EXISTS registry_flow_engine;
            REVOKE ALL ON SCHEMA registry_flow_engine FROM PUBLIC;",
        )
        .await?;
        let schema = activation::schema_state(&*tx, &layout(), SCHEMA_VERSIONS)
            .await
            .map_err(unverified_ledger)?;
        upgrade::refuse_retired(&*tx).await?;
        if !SCHEMA_VERSIONS.starts_with(&schema.applied) {
            return Err(Error::Incompatible);
        }
        let upgrading = !schema.applied.is_empty() && schema.applied != SCHEMA_VERSIONS;
        if self.production.is_some()
            && schema.applied.len() < 11
            && (upgrading
                || tx
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM pg_class WHERE relnamespace IN
                    ('registry_flow'::regnamespace,'registry_flow_engine'::regnamespace))",
                        &[],
                    )
                    .await?
                    .get::<_, bool>(0))
        {
            return Err(Error::Incompatible);
        }
        self.check_roles(&*tx).await?;
        // Even when Flow is current, Duroxide may have independent DDL.
        if upgrading || (self.production.is_some() && !schema.applied.is_empty()) {
            require_quiescence(&tx, self.runtime_role()).await?;
        }
        if schema.applied.is_empty() {
            tx.batch_execute(include_str!("../migrations/001.sql"))
                .await?;
            for ddl in table().create_statements() {
                tx.batch_execute(&ddl).await?;
            }
        }
        if schema.applied.is_empty() || schema.applied == [1] {
            tx.batch_execute(include_str!("../migrations/002.sql"))
                .await?;
        }
        if schema.applied.len() < 3 {
            tx.batch_execute(include_str!("../migrations/003.sql"))
                .await?;
            ownership::backfill(&tx).await?;
        }
        if schema.applied.len() < 4 {
            tx.batch_execute(include_str!("../migrations/004.sql"))
                .await?;
        }
        if schema.applied.len() < 5 {
            tx.batch_execute(include_str!("../migrations/005.sql"))
                .await?;
            ownership::backfill_events(&tx).await?;
        }
        if schema.applied.len() < 6 {
            tx.batch_execute(include_str!("../migrations/006.sql"))
                .await?;
        }
        if schema.applied.len() < 7 {
            tx.batch_execute(include_str!("../migrations/007.sql"))
                .await?;
        }
        if schema.applied.len() < 8 {
            tx.batch_execute(include_str!("../migrations/008.sql"))
                .await?;
        }
        if schema.applied.len() < 9 {
            tx.batch_execute(include_str!("../migrations/009.sql"))
                .await?;
        }
        if schema.applied.len() < 10 {
            tx.batch_execute(include_str!("../migrations/010.sql"))
                .await?;
            crate::worker::execution::returns::backfill(&tx).await?;
        }
        if schema.applied.len() < 11 {
            tx.batch_execute(include_str!("../migrations/011.sql"))
                .await?;
            if let Some(production) = &self.production {
                tx.execute(
                    "UPDATE flow_ledger SET posture='production',runtime_role=$1",
                    &[&production.runtime_role],
                )
                .await?;
            }
        }
        if !schema.applied.contains(&14) {
            tx.batch_execute(include_str!("../migrations/014.sql"))
                .await?;
        }
        if !schema.applied.contains(&16) {
            tx.batch_execute(include_str!("../migrations/016.sql"))
                .await?;
        }
        if !schema.applied.contains(&17) {
            tx.batch_execute(include_str!("../migrations/017.sql"))
                .await?;
        }
        if !schema.applied.contains(&18) {
            tx.batch_execute(include_str!("../migrations/018.sql"))
                .await?;
        }
        self.ledger(&*tx).await?;
        for migration in migrations {
            let expected = migration.digest()?;
            if let Some(row) = tx
                .query_opt(
                    "SELECT digest FROM flow_extension_migrations WHERE id=$1",
                    &[&migration.id],
                )
                .await?
            {
                if row.get::<_, String>(0) != expected {
                    return Err(Error::Incompatible);
                }
            } else {
                if self.production.is_none() && !schema.applied.is_empty() && !upgrading {
                    require_quiescence(&tx, self.runtime_role()).await?;
                }
                tx.batch_execute(migration.sql).await?;
                tx.execute(
                    "INSERT INTO flow_extension_migrations (id,digest) VALUES ($1,$2)",
                    &[&migration.id, &expected],
                )
                .await?;
            }
        }
        self.check_roles(&*tx).await?;
        tx.commit().await?;
        // Release both migration connections before a subsequent quiescence check.
        drop(client);
        self.provider(true).await?.pool().close().await;
        if self.production.is_some() {
            let mut client = self.client().await?;
            let tx = client.transaction().await?;
            self.verify_schema(&*tx, true).await?;
            self.grant_runtime(&tx).await?;
            tx.commit().await?;
        }
        Ok(())
    }

    pub async fn inspect(&self) -> Result<Inventory> {
        self.inspect_for(None, &[]).await
    }

    pub(crate) async fn inspect_for(
        &self,
        current: Option<Arc<dyn Plan>>,
        priors: &[Arc<dyn Plan>],
    ) -> Result<Inventory> {
        self.refuse_retired_history().await?;
        self.provider(false).await?;
        let mut client = self.client().await?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await?;
        let row = tx
            .query_one("SELECT ledger_id,current_user::text FROM flow_ledger", &[])
            .await?;
        let active = activation::active_activation(&*tx, &layout())
            .await
            .map_err(unverified_ledger)?;
        let plans = match current {
            Some(plan) => Some(upgrade::deployments(&*tx, plan, priors).await?),
            None => None,
        };
        let review = upgrade::assess(&tx, plans.as_ref(), false).await?;
        tx.commit().await?;
        Ok(Inventory {
            ledger: row.get(0),
            role: row.get(1),
            active: active.map(|a| a.activation_id),
            open: review.open,
            incompatible: review.incompatible,
            blocked: review.blocked,
        })
    }

    /// The binding revision of the version that this ledger runs.
    pub async fn active_binding_revision(&self) -> Result<Option<String>> {
        let client = self.client().await?;
        let active = activation::active_activation(&**client, &layout())
            .await
            .map_err(unverified_ledger)?;
        let Some(active) = active else {
            return Ok(None);
        };
        let row = client
            .query_opt(
                "SELECT binding_revision FROM flow_packages WHERE activation_id=$1",
                &[&active.activation_id],
            )
            .await?;
        Ok(row.map(|row| row.get(0)))
    }

    /// Refuse a stale plan, wrong database, changed role, or incompatible
    /// history before admitting any runs under a new activation.
    pub async fn activate(
        &self,
        package: &Package,
        binding_revision: &str,
        database_id: &str,
        expected: Option<Uuid>,
        operator_hash: &str,
    ) -> Result<Uuid> {
        self.activate_with_priors(
            package,
            binding_revision,
            database_id,
            expected,
            operator_hash,
            &[],
        )
        .await
    }

    /// Use the same verified prior plans here and in Flow::open.
    pub async fn activate_with_priors(
        &self,
        package: &Package,
        binding_revision: &str,
        database_id: &str,
        expected: Option<Uuid>,
        operator_hash: &str,
        priors: &[Arc<dyn Plan>],
    ) -> Result<Uuid> {
        self.activate_reviewed(
            package,
            binding_revision,
            database_id,
            expected,
            operator_hash,
            upgrade::Approval {
                expected_ledger: None,
                priors,
                blocked: &[],
            },
        )
        .await
    }

    pub(crate) async fn activate_reviewed(
        &self,
        package: &Package,
        binding_revision: &str,
        database_id: &str,
        expected: Option<Uuid>,
        operator_hash: &str,
        approval: upgrade::Approval<'_>,
    ) -> Result<Uuid> {
        self.require_connection(true)?;
        if self.production.is_some() && approval.expected_ledger.is_none() {
            return Err(Error::Incompatible);
        }
        if package.binding_revision()? != binding_revision
            || package.bytes.is_empty()
            || package.package_digest.is_empty()
            || database_id.is_empty()
            || operator_hash.is_empty()
        {
            return Err(Error::Incompatible);
        }
        let policy = self.retention.as_ref().ok_or(Error::Incompatible)?;
        policy.check(&package.bindings)?;
        let verified = Arc::new(InstalledPlan::restore(package)?);
        let mut client = self.client().await?;
        upgrade::refuse_retired(&**client).await?;
        self.open_provider(false).await?;
        let tx = client.transaction().await?;
        // Fence admissions (FOR SHARE on flow_packages) before the first
        // snapshot, so even repeatable read sees every admission we waited for.
        tx.batch_execute("LOCK TABLE flow_activations, flow_packages IN EXCLUSIVE MODE")
            .await?;
        let ledger = self.verify_schema(&*tx, false).await?;
        if approval
            .expected_ledger
            .is_some_and(|expected| expected != ledger)
        {
            return Err(Error::Incompatible);
        }
        let layout = layout();
        let prior = activation::active_activation(&*tx, &layout)
            .await
            .map_err(activation_unavailable)?;
        if prior.as_ref().map(|x| x.activation_id) != expected {
            return Err(Error::Conflict);
        }
        if prior.as_ref().is_some_and(|x| x.database_id != database_id) {
            return Err(Error::Incompatible);
        }
        let role = self.runtime_role();
        if prior
            .as_ref()
            .is_some_and(|x| x.runtime_role.as_deref() != Some(role))
        {
            return Err(Error::Denied);
        }
        let observed =
            activation::observe_role(&*tx, &layout, self.production.as_ref().map(|_| role), &[])
                .await
                .map_err(activation_unavailable)?
                .ok_or(Error::Incompatible)?;
        // The shared profile expects CRUD on all non-ledger tables. Flow's
        // split role uses the narrower grants checked by verify_schema.
        if observed.mode != self.role_mode()
            || !observed.readable
            || (self.production.is_none() && !observed.grants_current)
        {
            return Err(Error::Denied);
        }
        upgrade::apply(&tx, verified.clone(), approval, operator_hash).await?;
        if let Some(previous) = expected {
            if tx
                .execute(
                    "UPDATE flow_packages SET closed=true WHERE activation_id=$1
                AND institution=$2 AND project=$3 AND NOT closed",
                    &[&previous, &package.institution, &package.project],
                )
                .await?
                != 1
            {
                return Err(Error::Incompatible);
            }
            tx.execute(
                "UPDATE flow_exclusive_targets SET released_at=clock_timestamp()
                WHERE activation_id=$1 AND released_at IS NULL",
                &[&previous],
            )
            .await?;
        }
        let id = Uuid::new_v4();
        let record = activation::NewActivation {
            activation_id: id,
            package_digest: &package.package_digest,
            database_id,
            operator_reference_hash: Some(operator_hash),
            backup_references: &[],
            role_mode: observed.mode,
            posture: self.posture(),
            runtime_role: Some(role),
        };
        activation::append_activation(&*tx, &layout, &record)
            .await
            .map_err(activation_unavailable)?;
        tx.execute(
            "INSERT INTO flow_packages
            (activation_id,institution,project,version,binding_revision,package,bindings)
            VALUES ($1,$2,$3,$4,$5,$6,$7)",
            &[
                &id,
                &package.institution,
                &package.project,
                &package.version,
                &binding_revision,
                &package.bytes,
                &serde_json::to_value(&package.bindings)?,
            ],
        )
        .await?;
        ownership::reserve(&tx, id, &verified, false).await?;
        crate::schedule::activate(&tx, id, &verified, &verified.schedules).await?;
        tx.execute(
            "INSERT INTO flow_retention
                (activation_id,payload_seconds,history_seconds,audit_seconds,backup_seconds)
                VALUES ($1,$2,$3,$4,$5)",
            &[
                &id,
                &i64::from(policy.payload_seconds.get()),
                &i64::from(policy.history_seconds.get()),
                &i64::from(policy.audit_seconds.get()),
                &i64::from(policy.backup_seconds.get()),
            ],
        )
        .await?;
        if tx.commit().await.is_err() {
            drop(client);
            let fresh = self.client().await?;
            if !activation::activation_recorded(&**fresh, &layout, id)
                .await
                .map_err(activation_unavailable)?
            {
                return Err(Error::Unavailable);
            }
        }
        Ok(id)
    }

    pub(crate) async fn verify(&self, package: &Package, database_id: &str) -> Result<Uuid> {
        self.provider(false).await?;
        let client = self.client().await?;
        let policy = self.retention.as_ref().ok_or(Error::Incompatible)?;
        let a = activation::check_active_package(
            &**client,
            &layout(),
            database_id,
            &package.package_digest,
            self.posture(),
        )
        .await
        .map_err(|_unverified_active_package| Error::Incompatible)?;
        if client
            .query_opt(
                "SELECT 1 FROM flow_packages JOIN flow_retention USING(activation_id)
             WHERE activation_id=$1 AND package=$2 AND bindings=$3 AND binding_revision=$4 AND NOT closed
             AND current_user=$5 AND institution=$6 AND project=$7 AND version=$8
             AND payload_seconds=$9 AND history_seconds=$10 AND audit_seconds=$11 AND backup_seconds=$12",
                &[
                    &a.activation_id,
                    &package.bytes,
                    &serde_json::to_value(&package.bindings)?,
                    &package.binding_revision()?,
                    &a.runtime_role,
                    &package.institution,
                    &package.project,
                    &package.version,
                    &i64::from(policy.payload_seconds.get()),
                    &i64::from(policy.history_seconds.get()),
                    &i64::from(policy.audit_seconds.get()),
                    &i64::from(policy.backup_seconds.get()),
                ],
            )
            .await?
            .is_none()
        {
            return Err(Error::Incompatible);
        }
        Ok(a.activation_id)
    }
}

#[derive(serde::Serialize)]
pub struct Inventory {
    pub ledger: Uuid,
    pub role: String,
    pub active: Option<Uuid>,
    /// Runs still requiring a deployment for execution or late receipt lookup.
    pub open: Vec<Uuid>,
    /// The candidate would remove required settlement or lookup support.
    pub incompatible: Vec<Uuid>,
    /// Apply can isolate these runs only with exact operator approval.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<upgrade::BlockedRun>,
}
