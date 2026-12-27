// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of the session store.
//!
//! # Connections
//!
//! A replica keeps a pool of [`POOL_SIZE`] connections over the runtime URL.
//! At most [`RENEWAL_LIMIT`], half of them, hold a renewal lock at once, so a
//! check always finds a connection while renewals wait on the issuer. The
//! migration URL is used once, at start, to migrate the schema and grant the
//! runtime role what it lacks, and is then let go.
//!
//! # The renewal lock
//!
//! One replica at a time renews a session's tokens. It holds a
//! transaction-level advisory lock keyed by the session, not a lock on the
//! session row, for the length of the issuer call, so a sign-out's `DELETE`,
//! a touch or a change of the chosen party never waits for the issuer. The
//! lock ends with its transaction, on commit, on rollback, or when the
//! holder's connection is lost.
//!
//! The key is the first eight bytes of the session key read as one `bigint`,
//! in the one-argument space of the advisory locks. The two-argument space,
//! which PostgreSQL keeps apart from it, is left to the migration lock.
//!
//! The lock's transaction sits idle while the issuer is asked, so it turns off
//! `idle_in_transaction_session_timeout` for itself: a server default must not
//! end it and release the lock in the middle of a refresh. The issuer call's
//! own timeout bounds it instead.
//!
//! # Times
//!
//! The store's callers hold process instants. Rows and seals hold absolute
//! times on the database's clock. A statement that reads or writes times also
//! returns the database's `statement_timestamp()`, and the process instant
//! taken as its answer arrives is paired with it. Each time is converted at its
//! offset from that pair, never through the process's own wall clock.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use deadpool_postgres::{Manager, ManagerConfig, Object, Pool, RecyclingMethod, Runtime};
use registry_platform_config::{
    DatabaseConfig, DatabaseMember, DatabaseTransport, DevelopmentWitness, SecretResolver,
};
use time::OffsetDateTime;
use tokio::sync::{OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout_at, Instant};
use tokio_postgres::error::SqlState;
use tokio_postgres::{GenericClient, Row};
use zeroize::Zeroizing;

use crate::config::{describe_secret_failure, StoreConfig};
use crate::store::KeyLocks;
use crate::store_seal::{open, Sealed, SealingKey, SealingKeys, Table};

mod migrations;
mod pending;
mod review;
mod sessions;

pub(crate) use pending::{
    insert_pending_sign_in, sweep_pending_sign_ins, take_pending_sign_in, PendingInsertError,
    PendingTake,
};
pub(crate) use review::{review_read, sweep_review_bearers, ReviewFound};
pub(crate) use sessions::{
    apply_renewed, clear_acting_for, ended_among, insert_session, note_unavailable, read_session,
    remove_session, session_count, set_acting_for, sweep_sessions, ApplyRenewed, ClearActingFor,
    NewSession, ReadSession, RenewedGrant, SessionInsert, SessionRemoval, SetActingFor,
    SweptSession,
};

/// How many connections a replica keeps to its database.
pub(crate) const POOL_SIZE: usize = 16;

/// How many renewals one replica holds a lock for at once: half its
/// connections, so the checks always find one.
pub(crate) const RENEWAL_LIMIT: usize = POOL_SIZE / 2;

/// How long a store call waits for a connection, to open one, or to check one
/// it takes back.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

/// How long readiness, and each batch of a background sweep, waits for the
/// database in all. Readiness and the first batch of a sweep count their wait
/// for a connection inside it; a later batch reuses the sweep's connection.
pub(crate) const STATEMENT_BOUND: Duration = Duration::from_secs(5);

/// The database could not be asked. Carries no value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Unavailable;

/// The PostgreSQL backend of one replica: its pool of runtime connections,
/// the keys that seal its rows, and the pairing of a process instant with
/// the database's clock that converts the times it writes.
pub(crate) struct Postgres {
    pool: Pool,
    keys: SealingKeys,
    renewals: Arc<Semaphore>,
    /// Renewals of one session wait their turn here, before they take a
    /// permit or a connection, so waiters for a busy session leave both to
    /// renewals of other sessions.
    turns: KeyLocks<[u8; 32]>,
    /// The most recent read's pairing of the two clocks.
    read_time: Mutex<ReadTime>,
}

impl std::fmt::Debug for Postgres {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Postgres").finish_non_exhaustive()
    }
}

impl Postgres {
    /// Opens the store `config` names: resolves its keys and URLs, migrates
    /// the schema and grants the runtime role what it lacks over the
    /// migration URL, warns of rows sealed under a key version the
    /// configuration does not name, and reads the database's clock over the
    /// runtime URL. Refuses with a sentence naming the member at fault and
    /// never a value.
    pub(crate) async fn open(
        config: &StoreConfig,
        secrets: &SecretResolver,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<Self, String> {
        let keys = sealing_keys(config, secrets)?;
        let database = &config.database;
        let (runtime, runtime_role) = pool(
            database,
            secrets,
            witness,
            DatabaseMember::RuntimeUrl,
            POOL_SIZE,
        )?;
        let (migration, _) = pool(database, secrets, witness, DatabaseMember::MigrationUrl, 1)?;
        let prepared = {
            let mut client = migration
                .get()
                .await
                .map_err(|error| refused_connection(DatabaseMember::MigrationUrl, &error))?;
            migrations::migrate_and_grant(&mut client, &runtime_role)
                .await
                .map_err(|error| format!("the session store could not be prepared: {error}"))?;
            migrations::warn_unconfigured_key_versions(&**client, &keys)
                .await
                .map_err(|_| unreachable_at(DatabaseMember::MigrationUrl))?;
            current_schema(&**client)
                .await
                .map_err(|_| unreachable_at(DatabaseMember::MigrationUrl))?
        };
        migration.close();
        let read_time = {
            let client = runtime
                .get()
                .await
                .map_err(|error| refused_connection(DatabaseMember::RuntimeUrl, &error))?;
            runtime_resolves(&**client, prepared.as_deref()).await?;
            database_time(&**client)
                .await
                .map_err(|_| unreachable_at(DatabaseMember::RuntimeUrl))?
        };
        Ok(Self::with_pool(runtime, keys, read_time))
    }

    fn with_pool(pool: Pool, keys: SealingKeys, read_time: ReadTime) -> Self {
        Self {
            pool,
            keys,
            renewals: Arc::new(Semaphore::new(RENEWAL_LIMIT)),
            turns: KeyLocks::default(),
            read_time: Mutex::new(read_time),
        }
    }

    /// A connection of the pool.
    pub(crate) async fn client(&self) -> Result<Object, Unavailable> {
        self.pool.get().await.map_err(|_| Unavailable)
    }

    pub(crate) fn keys(&self) -> &SealingKeys {
        &self.keys
    }

    /// The most recent pairing of a process instant with the database's
    /// clock.
    pub(crate) fn read_time(&self) -> ReadTime {
        *self
            .read_time
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep `read` as the pairing later conversions use.
    pub(crate) fn note_read(&self, read: ReadTime) {
        *self
            .read_time
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = read;
    }

    /// Whether the database answers a statement now, within
    /// [`STATEMENT_BOUND`] counted from the call, the wait for a connection
    /// included. A connection that does not answer in time is closed, never
    /// returned to the pool.
    pub(crate) async fn ready(&self) -> bool {
        let deadline = Instant::now() + STATEMENT_BOUND;
        let Ok(Ok(client)) = timeout_at(deadline, self.client()).await else {
            return false;
        };
        match timeout_at(deadline, client.batch_execute("SELECT 1")).await {
            Ok(answer) => answer.is_ok(),
            Err(_) => {
                discard(client);
                false
            }
        }
    }

    /// The renewal lock of `session_key` if it is free now. `None` when
    /// another renewal holds it, or when this replica already holds as many
    /// renewal locks as it may.
    pub(crate) async fn try_renewal(
        &self,
        session_key: &[u8; 32],
    ) -> Result<Option<RenewalLock>, Unavailable> {
        let Ok(turn) = self.turns.of(session_key).try_lock_owned() else {
            return Ok(None);
        };
        let Ok(permit) = self.renewals.clone().try_acquire_owned() else {
            return Ok(None);
        };
        let lock = RenewalLock::begin(self, turn, permit).await?;
        match try_renewal_lock(lock.connection(), session_key).await {
            Ok(()) => Ok(Some(lock)),
            Err(RenewalLockError::Busy) => Ok(None),
            Err(RenewalLockError::Unavailable) => Err(Unavailable),
        }
    }

    /// The renewal lock of `session_key`, waited for until `deadline`.
    /// `None` when the wait ran out.
    pub(crate) async fn wait_renewal(
        &self,
        session_key: &[u8; 32],
        deadline: Instant,
    ) -> Result<Option<RenewalLock>, Unavailable> {
        let Ok(turn) = timeout_at(deadline, self.turns.of(session_key).lock_owned()).await else {
            return Ok(None);
        };
        let Ok(Ok(permit)) = timeout_at(deadline, self.renewals.clone().acquire_owned()).await
        else {
            return Ok(None);
        };
        let lock = match timeout_at(deadline, RenewalLock::begin(self, turn, permit)).await {
            Ok(lock) => lock?,
            Err(_) => return Ok(None),
        };
        match wait_renewal_lock(lock.connection(), session_key, deadline).await {
            Ok(()) => Ok(Some(lock)),
            Err(RenewalLockError::Busy) => Ok(None),
            Err(RenewalLockError::Unavailable) => Err(Unavailable),
        }
    }
}

/// A renewal lock held: the session's turn in this replica, a connection of
/// the pool inside the transaction the lock belongs to, and one of the
/// replica's renewal permits. Dropping it rolls the transaction back, which
/// lets the lock go, before the connection and the permit return. A
/// connection that does not roll back is closed, so no connection goes back
/// to the pool inside a transaction.
pub(crate) struct RenewalLock {
    held: Option<(Object, OwnedSemaphorePermit)>,
    _turn: OwnedMutexGuard<()>,
}

impl RenewalLock {
    async fn begin(
        postgres: &Postgres,
        turn: OwnedMutexGuard<()>,
        permit: OwnedSemaphorePermit,
    ) -> Result<Self, Unavailable> {
        let client = postgres.client().await?;
        let lock = Self {
            held: Some((client, permit)),
            _turn: turn,
        };
        lock.connection()
            .batch_execute("BEGIN")
            .await
            .map_err(|_| Unavailable)?;
        Ok(lock)
    }

    fn connection(&self) -> &tokio_postgres::Client {
        let (client, _) = self
            .held
            .as_ref()
            .expect("a lock holds its connection until dropped");
        client
    }
}

impl Drop for RenewalLock {
    fn drop(&mut self) {
        let Some((client, permit)) = self.held.take() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            drop(Object::take(client));
            return;
        };
        runtime.spawn(async move {
            if client.batch_execute("ROLLBACK").await.is_err() {
                drop(Object::take(client));
            }
            drop(permit);
        });
    }
}

/// Closes `client` instead of returning it to the pool: it may still be
/// inside a statement the database has not answered.
pub(crate) fn discard(client: Object) {
    drop(Object::take(client));
}

/// The answer of `step` when it comes before `deadline`. A late answer, or a
/// failed one, is `None`.
pub(crate) async fn by<T, E>(
    deadline: Instant,
    step: impl std::future::Future<Output = Result<T, E>>,
) -> Option<T> {
    timeout_at(deadline, step).await.ok()?.ok()
}

/// Sets the `statement_timeout` of the rest of `transaction` to the time left
/// until `deadline`, in whole milliseconds rounded up. The database counts it
/// from each statement's own start, so a statement the caller gave up on at
/// `deadline` still ends on the server, shortly after, and lets its locks go.
/// A deadline already past is `None`.
pub(crate) async fn end_statements_by(
    transaction: &impl GenericClient,
    deadline: Instant,
) -> Option<()> {
    let millis = lock_timeout_millis(deadline.saturating_duration_since(Instant::now()))?;
    by(
        deadline,
        transaction.execute(
            "SELECT set_config('statement_timeout', $1, true)",
            &[&format!("{millis}ms")],
        ),
    )
    .await
    .map(drop)
}

/// The keys `config` names, each 32 bytes from its secret file. The bytes
/// are random, so any of them may be zero.
fn sealing_keys(config: &StoreConfig, secrets: &SecretResolver) -> Result<SealingKeys, String> {
    let keys = &config.sealing_keys;
    let key = |field: &str, key: &crate::config::SealingKeyConfig| {
        let secret = secrets
            .resolve_binary_reference(&key.key_ref)
            .map_err(|error| describe_secret_failure(field, key.key_ref.as_str(), &error))?;
        let bytes = <[u8; 32]>::try_from(secret.expose_secret())
            .map_err(|_| format!("{field} must hold exactly 32 bytes"))?;
        let version =
            u32::try_from(key.version.get()).expect("key versions are bounded by u32::MAX");
        Ok::<_, String>(SealingKey::new(version, Zeroizing::new(bytes)))
    };
    let current = key("session.store.sealingKeys.current.keyRef", &keys.current)?;
    let previous = keys
        .previous
        .as_ref()
        .map(|previous| key("session.store.sealingKeys.previous.keyRef", previous))
        .transpose()?;
    SealingKeys::new(current, previous).map_err(|_| {
        "session.store.sealingKeys.previous.version must differ from the current key's".to_owned()
    })
}

/// A pool of at most `size` connections over the URL `member` names, and the
/// role it signs in as.
fn pool(
    config: &DatabaseConfig,
    secrets: &SecretResolver,
    witness: Option<&DevelopmentWitness>,
    member: DatabaseMember,
    size: usize,
) -> Result<(Pool, String), String> {
    let field = format!("session.store.database.{member}");
    let reference = match member {
        DatabaseMember::MigrationUrl => &config.migration_url_ref,
        _ => &config.runtime_url_ref,
    };
    let protected = secrets
        .resolve(reference)
        .map_err(|error| describe_secret_failure(&field, reference, &error))?;
    let url = std::str::from_utf8(protected.expose_secret())
        .map_err(|_| format!("{field} does not hold UTF-8 text"))?;
    let invalid = |error: registry_platform_config::DatabaseTransportError| {
        format!("{}: {} {}", error.code(), error, error.suggested_action())
    };
    let postgres = registry_platform_postgres::parse_runtime_url(url, config, witness)
        .map_err(|error| invalid(error.at_url(member)))?;
    let role = postgres
        .get_user()
        .filter(|_| postgres.get_dbname().is_some())
        .ok_or_else(|| format!("{field} must name a user and a database"))?
        .to_owned();
    let (transport, mut postgres) = registry_platform_postgres::postgres_connection(
        config,
        postgres,
        witness,
        &registry_platform_config::resolve_database_host,
    )
    .map_err(invalid)?;
    registry_platform_postgres::set_socket_defaults(&mut postgres);
    let verified_tls = transport == DatabaseTransport::VerifiedTls;
    postgres.ssl_mode(if verified_tls {
        tokio_postgres::config::SslMode::Require
    } else {
        tokio_postgres::config::SslMode::Disable
    });
    // A check is one statement: a connection taken back is not asked anything.
    let manager_config = ManagerConfig {
        recycling_method: RecyclingMethod::Fast,
    };
    let manager = if verified_tls {
        Manager::from_config(postgres, tls_connector(config, secrets)?, manager_config)
    } else {
        Manager::from_config(postgres, tokio_postgres::NoTls, manager_config)
    };
    let pool = Pool::builder(manager)
        .max_size(size)
        .wait_timeout(Some(CONNECTION_TIMEOUT))
        .create_timeout(Some(CONNECTION_TIMEOUT))
        .recycle_timeout(Some(CONNECTION_TIMEOUT))
        .runtime(Runtime::Tokio1)
        .build()
        .map_err(|_| format!("{field} could not be configured"))?;
    Ok((pool, role))
}

fn tls_connector(
    config: &DatabaseConfig,
    secrets: &SecretResolver,
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, String> {
    let unavailable = || "the database TLS client could not be configured".to_owned();
    registry_platform_crypto::tls::install_default_provider().map_err(|_| unavailable())?;
    if let Some(reference) = &config.ca_bundle_ref {
        let field = "session.store.database.caBundleRef";
        let certificate = secrets
            .resolve_public_document(reference)
            .map_err(|error| describe_secret_failure(field, reference, &error))?;
        let roots = registry_platform_postgres::pem_root_store(certificate.expose_secret())
            .map_err(|_| format!("{field} does not hold a PEM certificate authority"))?;
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(tokio_postgres_rustls::MakeRustlsConnect::new(client))
    } else {
        tokio_postgres_rustls::MakeRustlsConnect::with_native_certs()
            .map(|value| value.0)
            .map_err(|_| unavailable())
    }
}

fn unreachable_at(member: DatabaseMember) -> String {
    format!("the session store database could not be reached over session.store.database.{member}")
}

/// Why a first connection over the URL `member` names failed: a password
/// the server refused, a connection it refused for another reason (a role
/// that may not log in, no `pg_hba.conf` entry for the host, or a TLS
/// setting it does not accept), a database it does not have, or no answer.
/// Names no value.
fn refused_connection(member: DatabaseMember, error: &deadpool_postgres::PoolError) -> String {
    let code = match error {
        deadpool_postgres::PoolError::Backend(error) => error.code(),
        _ => None,
    };
    match code {
        Some(&SqlState::INVALID_PASSWORD) => format!(
            "the session store database refused the credentials in \
             session.store.database.{member}: check the user and password it names"
        ),
        Some(&SqlState::INVALID_AUTHORIZATION_SPECIFICATION) => format!(
            "the session store database refused the connection over \
             session.store.database.{member}: check that the role it names may log in, and that \
             the server's pg_hba.conf admits this host, role and database with the TLS setting \
             the URL uses"
        ),
        Some(&SqlState::INVALID_CATALOG_NAME) => format!(
            "session.store.database.{member} names a database the server does not have: \
             create it, or name the database the migration role prepared"
        ),
        _ => unreachable_at(member),
    }
}

/// The schema `client`'s unqualified names resolve in, if any.
async fn current_schema(client: &impl GenericClient) -> Result<Option<String>, Unavailable> {
    let row = client
        .query_one("SELECT current_schema()", &[])
        .await
        .map_err(|_| Unavailable)?;
    row.try_get::<_, Option<String>>(0).map_err(|_| Unavailable)
}

/// Checks that the runtime connection `client` resolves each of the store's
/// tables in the schema the migration role `prepared`, and may read them,
/// before the replica reports ready. Where an unqualified name resolves is
/// what matters, not the connection's current schema: a search order may
/// name other schemas first as long as none of them holds a table of the
/// same name. Names no schema.
async fn runtime_resolves(
    client: &impl GenericClient,
    prepared: Option<&str>,
) -> Result<(), String> {
    let member = DatabaseMember::RuntimeUrl;
    let rows = client
        .query(
            "SELECT n.nspname FROM (VALUES ('sessions'), ('pending_sign_ins'), \
                 ('review_tokens')) AS t(name) \
             LEFT JOIN pg_class c ON c.oid = to_regclass(t.name) \
             LEFT JOIN pg_namespace n ON n.oid = c.relnamespace",
            &[],
        )
        .await
        .map_err(|_| unreachable_at(member))?;
    let mut resolved = Vec::with_capacity(rows.len());
    for row in &rows {
        resolved.push(
            row.try_get::<_, Option<String>>(0)
                .map_err(|_| unreachable_at(member))?,
        );
    }
    if resolved.iter().any(Option::is_none) {
        return Err(format!(
            "the runtime connection over session.store.database.{member} does not find the \
             session tables on its search_path: give the runtime role USAGE on the schema the \
             migration role prepared and name that schema on its search_path"
        ));
    }
    if resolved.iter().any(|schema| schema.as_deref() != prepared) {
        return Err(
            "the runtime role resolves the session tables in another schema than the one \
             the migration role prepared: give both roles the same search_path, or remove \
             from the runtime role's search_path the schema ahead of the prepared one that \
             holds tables of the same names"
                .to_owned(),
        );
    }
    client
        .batch_execute(
            "SELECT 1 FROM sessions LIMIT 0; SELECT 1 FROM pending_sign_ins LIMIT 0; \
             SELECT 1 FROM review_tokens LIMIT 0",
        )
        .await
        .map_err(|_| {
            format!(
                "the runtime connection over session.store.database.{member} cannot read the \
                 session tables the migration role prepared: grant the role it acts as SELECT, \
                 INSERT, UPDATE and DELETE on sessions, pending_sign_ins and review_tokens, and \
                 check that the URL's options set no other role"
            )
        })
}

/// The pairing of now with the database's `statement_timestamp()`.
async fn database_time(client: &impl GenericClient) -> Result<ReadTime, Unavailable> {
    let row = client
        .query_one("SELECT statement_timestamp()", &[])
        .await
        .map_err(|_| Unavailable)?;
    let arrived = std::time::Instant::now();
    let now = row.try_get::<_, SystemTime>(0).map_err(|_| Unavailable)?;
    ReadTime::new(arrived, now).map_err(|_| Unavailable)
}

/// The plaintext sealed in a taken `row` for the row `row_key` of `table`, or
/// `None` if it does not open. Which check failed is not told. The row holds
/// the key version, nonce and sealed bytes in its columns `first` to
/// `first + 2`.
fn opened_row(
    keys: &SealingKeys,
    table: Table,
    row_key: &[u8; 32],
    row: &Row,
    first: usize,
) -> Option<Zeroizing<Vec<u8>>> {
    let sealed = Sealed {
        key_version: u32::try_from(row.try_get::<_, i64>(first).ok()?).ok()?,
        nonce: row.try_get(first + 1).ok()?,
        sealed: row.try_get(first + 2).ok()?,
    };
    open(keys, table, row_key, &sealed).ok()
}

/// Why a renewal did not take the lock. Neither carries a value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RenewalLockError {
    /// Another renewal of the same session holds the lock, or the deadline
    /// passed before it was released.
    Busy,
    /// The database could not be asked.
    Unavailable,
}

/// Takes the renewal lock of `session_key` for `transaction` if it is free
/// now, for a caller whose token is still valid and need not wait.
/// `transaction` is a connection inside an open transaction.
pub(crate) async fn try_renewal_lock(
    transaction: &impl GenericClient,
    session_key: &[u8; 32],
) -> Result<(), RenewalLockError> {
    keep_idle_transaction(transaction).await?;
    let row = transaction
        .query_one(
            "SELECT pg_try_advisory_xact_lock($1)",
            &[&renewal_lock_key(session_key)],
        )
        .await
        .map_err(|_| RenewalLockError::Unavailable)?;
    if row.get::<_, bool>(0) {
        Ok(())
    } else {
        Err(RenewalLockError::Busy)
    }
}

/// Takes the renewal lock of `session_key` for `transaction`, waiting for it
/// no later than `deadline`, for a caller whose token has expired. A deadline
/// already past gives up at once. The deadline covers the whole call, its
/// setup statements included: a lock taken only after it is `Busy`.
///
/// On any error the caller must end `transaction`. Statements sent before the
/// deadline can still finish on the server afterwards, the lock included, and
/// only the end of the transaction releases it.
pub(crate) async fn wait_renewal_lock(
    transaction: &impl GenericClient,
    session_key: &[u8; 32],
    deadline: Instant,
) -> Result<(), RenewalLockError> {
    let millis = lock_timeout_millis(deadline.saturating_duration_since(Instant::now()))
        .ok_or(RenewalLockError::Busy)?;
    let wait = async {
        keep_idle_transaction(transaction).await?;
        transaction
            .execute(
                "SELECT set_config('lock_timeout', $1, true)",
                &[&format!("{millis}ms")],
            )
            .await
            .map_err(|_| RenewalLockError::Unavailable)?;
        match transaction
            .execute(
                "SELECT pg_advisory_xact_lock($1)",
                &[&renewal_lock_key(session_key)],
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(error) if error.code() == Some(&SqlState::LOCK_NOT_AVAILABLE) => {
                Err(RenewalLockError::Busy)
            }
            Err(_) => Err(RenewalLockError::Unavailable),
        }
    };
    timeout_at(deadline, wait)
        .await
        .unwrap_or(Err(RenewalLockError::Busy))?;
    // The wait can finish on the poll that comes after its deadline.
    if Instant::now() >= deadline {
        return Err(RenewalLockError::Busy);
    }
    Ok(())
}

/// Stops a server default from ending `transaction` while it sits idle with
/// the lock, for this transaction only.
async fn keep_idle_transaction(transaction: &impl GenericClient) -> Result<(), RenewalLockError> {
    transaction
        .execute(
            "SELECT set_config('idle_in_transaction_session_timeout', '0', true)",
            &[],
        )
        .await
        .map(drop)
        .map_err(|_| RenewalLockError::Unavailable)
}

/// The advisory lock key of a session: the first eight bytes of its key, read
/// as one big-endian `bigint`.
fn renewal_lock_key(session_key: &[u8; 32]) -> i64 {
    let mut first = [0_u8; 8];
    first.copy_from_slice(&session_key[..8]);
    i64::from_be_bytes(first)
}

/// The `lock_timeout` or `statement_timeout` for `remaining`, in whole milliseconds rounded up so a
/// wait never ends early, and at most the largest PostgreSQL accepts. `None`
/// when no time remains: `0` would mean waiting without limit.
fn lock_timeout_millis(remaining: Duration) -> Option<u64> {
    if remaining.is_zero() {
        return None;
    }
    let millis = remaining.as_nanos().div_ceil(1_000_000);
    let largest = u128::from(i32::MAX.unsigned_abs());
    Some(u64::try_from(millis.min(largest)).unwrap_or(u64::MAX))
}

/// A time beyond what an absolute time or a process instant can hold. Carries
/// no value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TimeOutOfRange;

/// The process instant of a read and the database's `statement_timestamp()`
/// returned by the same statement.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReadTime {
    instant: std::time::Instant,
    now: OffsetDateTime,
}

impl ReadTime {
    /// Pairs the instant a statement's answer arrived with the
    /// `statement_timestamp()` it returned.
    pub(crate) fn new(
        instant: std::time::Instant,
        now: SystemTime,
    ) -> Result<Self, TimeOutOfRange> {
        Ok(Self {
            instant,
            now: absolute_time(now)?,
        })
    }

    /// The process instant of the read.
    pub(crate) fn at(&self) -> std::time::Instant {
        self.instant
    }

    /// The absolute time of `at`, at its offset from the read.
    pub(crate) fn absolute(
        &self,
        at: std::time::Instant,
    ) -> Result<OffsetDateTime, TimeOutOfRange> {
        match at.checked_duration_since(self.instant) {
            Some(after) => moved(self.now, after, true),
            None => moved(self.now, self.instant.duration_since(at), false),
        }
    }

    /// The process instant of `at`, at its offset from the read.
    pub(crate) fn instant(&self, at: OffsetDateTime) -> Result<std::time::Instant, TimeOutOfRange> {
        let offset = at - self.now;
        let by = offset.unsigned_abs();
        if offset.is_negative() {
            self.instant.checked_sub(by)
        } else {
            self.instant.checked_add(by)
        }
        .ok_or(TimeOutOfRange)
    }
}

/// The absolute time of a `timestamptz` the database returned.
pub(crate) fn absolute_time(at: SystemTime) -> Result<OffsetDateTime, TimeOutOfRange> {
    match at.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(after) => moved(OffsetDateTime::UNIX_EPOCH, after, true),
        Err(before) => moved(OffsetDateTime::UNIX_EPOCH, before.duration(), false),
    }
}

/// `from` moved later or earlier by `by`.
fn moved(
    from: OffsetDateTime,
    by: Duration,
    later: bool,
) -> Result<OffsetDateTime, TimeOutOfRange> {
    let by = time::Duration::try_from(by).map_err(|_| TimeOutOfRange)?;
    if later {
        from.checked_add(by)
    } else {
        from.checked_sub(by)
    }
    .ok_or(TimeOutOfRange)
}

#[cfg(all(test, feature = "postgres-test"))]
mod tests {
    use std::future::Future;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use sha2::{Digest, Sha256};
    use tokio::time::{timeout, Instant};
    use tokio_postgres::{Client, GenericClient, NoTls, Transaction};
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::filter::Targets;
    use tracing_subscriber::prelude::*;

    use super::*;
    use crate::store_seal::SealingKey;

    pub(super) const UNREADABLE_READ_MESSAGE: &str =
        "a stored session could not be opened with a configured sealing key and is treated as absent";
    pub(super) const UNREADABLE_SWEEP_MESSAGE: &str =
        "sessions that were over could not be opened and were removed without revoking their tokens";
    pub(super) const UNREADABLE_SIGN_IN_SWEEP_MESSAGE: &str =
        "sign-ins that were over could not be opened and were removed without revoking their tokens";
    pub(super) const V1_KEY_VERSION: u32 = 7;
    pub(super) const V2_KEY_VERSION: u32 = 8;

    /// How long any one database step of a test may take before the test fails
    /// instead of hanging.
    const GUARD: Duration = Duration::from_secs(10);

    /// Unwraps `result`, naming only `what` on failure, so no database error,
    /// connection string or value reaches the test output.
    pub(super) fn ok<T, E>(result: Result<T, E>, what: &str) -> T {
        result.unwrap_or_else(|_| panic!("{what}"))
    }

    fn v1_key() -> SealingKey {
        SealingKey::new(V1_KEY_VERSION, Zeroizing::new([0x5a; 32]))
    }

    fn v2_key() -> SealingKey {
        SealingKey::new(V2_KEY_VERSION, Zeroizing::new([0x6b; 32]))
    }

    pub(super) fn keys() -> SealingKeys {
        ok(SealingKeys::new(v1_key(), None), "one key")
    }

    pub(super) fn rotating_keys() -> SealingKeys {
        ok(
            SealingKeys::new(v2_key(), Some(v1_key())),
            "current and previous keys",
        )
    }

    pub(super) fn v2_only_keys() -> SealingKeys {
        ok(SealingKeys::new(v2_key(), None), "current key only")
    }

    #[derive(Clone, Default)]
    struct LogSink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            ok(self.0.lock(), "lock log sink").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Runs `future` under a scoped JSON tracing subscriber filtered to the
    /// PostgreSQL store module target so driver and unrelated logs never leak
    /// into assertions.
    pub(super) async fn capture_store_logs<F, T>(future: F) -> (T, String, Vec<serde_json::Value>)
    where
        F: Future<Output = T>,
    {
        capture_logs("registry_session::store_postgres", future).await
    }

    /// Runs `future` under a scoped JSON tracing subscriber filtered to
    /// `target`, a module path and every target it prefixes.
    async fn capture_logs<F, T>(target: &str, future: F) -> (T, String, Vec<serde_json::Value>)
    where
        F: Future<Output = T>,
    {
        let sink = LogSink::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(move || writer.clone()),
            )
            .with(Targets::new().with_target(target, tracing::Level::TRACE));
        let output = future.with_subscriber(subscriber).await;
        let raw = ok(
            String::from_utf8(ok(sink.0.lock(), "read log sink").clone()),
            "captured logs are utf8",
        );
        let events = raw
            .lines()
            .map(|line| ok(serde_json::from_str(line), "parse captured log event"))
            .collect();
        (output, raw, events)
    }

    pub(super) fn assert_unreadable_read_log(events: &[serde_json::Value]) {
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].get("level").and_then(serde_json::Value::as_str),
            Some("ERROR")
        );
        let fields = ok(
            events[0]
                .get("fields")
                .and_then(serde_json::Value::as_object)
                .ok_or(()),
            "captured read error fields",
        );
        assert_eq!(fields.len(), 1);
        assert_eq!(
            fields.get("message").and_then(serde_json::Value::as_str),
            Some(UNREADABLE_READ_MESSAGE)
        );
    }

    pub(super) fn assert_unreadable_sweep_log(events: &[serde_json::Value], expected_count: usize) {
        assert_sweep_log(events, UNREADABLE_SWEEP_MESSAGE, expected_count);
    }

    /// `events` is one error with `message` and `expected_count`, and no
    /// other field.
    pub(super) fn assert_sweep_log(
        events: &[serde_json::Value],
        message: &str,
        expected_count: usize,
    ) {
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].get("level").and_then(serde_json::Value::as_str),
            Some("ERROR")
        );
        let fields = ok(
            events[0]
                .get("fields")
                .and_then(serde_json::Value::as_object)
                .ok_or(()),
            "captured sweep error fields",
        );
        assert_eq!(fields.len(), 2);
        assert_eq!(
            fields.get("message").and_then(serde_json::Value::as_str),
            Some(message)
        );
        assert_eq!(
            fields.get("count").and_then(serde_json::Value::as_u64),
            Some(ok(u64::try_from(expected_count), "sweep count fits u64"))
        );
    }

    pub(super) async fn guarded<T>(future: impl Future<Output = T>, what: &str) -> T {
        ok(timeout(GUARD, future).await, what)
    }

    /// A connection of its own to the disposable test server.
    pub(super) async fn connect() -> Client {
        let url = ok(
            std::env::var("SESSION_TEST_DATABASE_URL"),
            "SESSION_TEST_DATABASE_URL names a disposable local PostgreSQL test server",
        );
        let (client, connection) = ok(
            guarded(tokio_postgres::connect(&url, NoTls), "connect in time").await,
            "connect to the session test database",
        );
        tokio::spawn(async move {
            // A test may end this connection on purpose. What that does to
            // the client is asserted by the test, not here.
            let _ended = connection.await;
        });
        client
    }

    /// A session key no other test uses, since advisory locks are shared by
    /// the whole database.
    pub(super) fn fresh_key() -> [u8; 32] {
        let token = ok(crate::store::random_token(), "a random token");
        Sha256::digest(token.as_bytes()).into()
    }

    /// A schema of its own on the test server, so tests never meet each
    /// other's rows. Every connection it hands out resolves unqualified names
    /// there.
    pub(super) struct Scratch {
        pub(super) name: String,
    }

    impl Scratch {
        /// Creates a schema whose name starts with `prefix` and runs `tables`
        /// in it, naming only `what` on failure.
        pub(super) async fn create(prefix: &str, tables: &str, what: &str) -> Self {
            let name = format!("{prefix}_{:016x}", renewal_lock_key(&fresh_key()));
            let client = connect().await;
            ok(
                guarded(
                    client.batch_execute(&format!(
                        "CREATE SCHEMA {name}; SET search_path TO {name}; {tables}"
                    )),
                    "create the schema in time",
                )
                .await,
                what,
            );
            Self { name }
        }

        /// Creates a scratch schema whose name starts with `prefix` and applies
        /// the baseline store migrations (`STORE_MIGRATIONS`) to it.
        pub(super) async fn migrated(prefix: &str) -> Self {
            let schema = Self::create(prefix, "", "create a scratch store schema").await;
            let mut client = schema.connect().await;
            ok(
                guarded(
                    migrations::migrate(&mut client, migrations::STORE_MIGRATIONS),
                    "apply baseline store migrations in time",
                )
                .await,
                "apply baseline store migrations",
            );
            schema
        }

        /// Drops `constraints` on `table` in this fresh scratch schema so
        /// defense-in-depth tests can exercise rows the baseline schema's
        /// checks refuse.
        pub(super) async fn relax_checks(&self, table: &str, constraints: &[&str]) {
            let drops: Vec<String> = constraints
                .iter()
                .map(|constraint| format!("DROP CONSTRAINT {constraint}"))
                .collect();
            let client = self.connect().await;
            ok(
                guarded(
                    client.batch_execute(&format!(
                        "ALTER TABLE {}.{} {}",
                        self.name,
                        table,
                        drops.join(", ")
                    )),
                    "relax check constraints in time",
                )
                .await,
                "relax check constraints",
            );
        }

        /// A connection of its own whose unqualified names resolve in this
        /// schema.
        pub(super) async fn connect(&self) -> Client {
            let client = connect().await;
            ok(
                guarded(
                    client.batch_execute(&format!("SET search_path TO {}", self.name)),
                    "set the search path in time",
                )
                .await,
                "set the search path",
            );
            client
        }

        pub(super) async fn drop(self) {
            let client = connect().await;
            ok(
                guarded(
                    client.batch_execute(&format!("DROP SCHEMA {} CASCADE", self.name)),
                    "drop the schema in time",
                )
                .await,
                "drop the scratch schema",
            );
        }
    }

    /// Makes every commit that deleted a row of `table` in `schema` fail. A
    /// deferred trigger refuses each delete at commit, after the statement
    /// has returned the rows it deleted.
    pub(super) async fn refuse_commits(client: &Client, schema: &Scratch, table: &str) {
        ok(
            client
                .batch_execute(&format!(
                    "CREATE FUNCTION {name}.refuse_commit() RETURNS trigger \
                     LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic refusal'; END $$; \
                     CREATE CONSTRAINT TRIGGER refuse_commit AFTER DELETE ON {name}.{table} \
                     DEFERRABLE INITIALLY DEFERRED FOR EACH ROW \
                     EXECUTE FUNCTION {name}.refuse_commit()",
                    name = schema.name
                ))
                .await,
            "refuse commits that delete a row",
        );
    }

    /// Keys and digests with the names the assertions use, so a failure
    /// prints names and never bytes.
    pub(super) struct Named(Vec<(&'static str, [u8; 32])>);

    impl Named {
        pub(super) fn new(names: &[&'static str]) -> Self {
            Self(names.iter().map(|name| (*name, fresh_key())).collect())
        }

        pub(super) fn get(&self, name: &str) -> [u8; 32] {
            ok(
                self.0
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map(|(_, value)| *value)
                    .ok_or(()),
                "a named value",
            )
        }

        pub(super) fn name(&self, value: &[u8]) -> &'static str {
            ok(
                self.0
                    .iter()
                    .find(|(_, known)| known.as_slice() == value)
                    .map(|(name, _)| *name)
                    .ok_or(()),
                "a value the test named",
            )
        }

        /// The names of `values`, sorted.
        pub(super) fn names(&self, values: &[[u8; 32]]) -> Vec<&'static str> {
            let mut names: Vec<_> = values.iter().map(|value| self.name(value)).collect();
            names.sort_unstable();
            names
        }
    }

    /// Whether a renewal's key is free now. Outside a transaction the lock is
    /// released again as the statement ends.
    pub(super) async fn is_free(client: &Client, key: &[u8; 32]) -> bool {
        let row = ok(
            guarded(
                client.query_one(
                    "SELECT pg_try_advisory_xact_lock($1)",
                    &[&renewal_lock_key(key)],
                ),
                "try the lock in time",
            )
            .await,
            "try the lock",
        );
        row.get(0)
    }

    /// Opens a transaction on `holder`, takes the renewal advisory lock for
    /// `key`, and checks from `probe` that the lock is held.
    pub(super) async fn hold_renewal_lock<'a>(
        holder: &'a mut Client,
        probe: &Client,
        key: &[u8; 32],
    ) -> Transaction<'a> {
        let held = ok(
            guarded(
                holder.transaction(),
                "open renewal lock transaction in time",
            )
            .await,
            "open renewal lock transaction",
        );
        assert_eq!(
            guarded(try_renewal_lock(&held, key), "take renewal lock in time").await,
            Ok(())
        );
        assert!(!is_free(probe, key).await, "renewal advisory lock is held");
        held
    }

    /// Four bytes of `key` as PostgreSQL shows them in `pg_locks`.
    fn half(key: &[u8; 32], at: usize) -> [u8; 4] {
        ok(key[at..at + 4].try_into(), "four bytes")
    }

    async fn setting(client: &impl GenericClient, name: &str) -> String {
        let row = ok(
            guarded(
                client.query_one("SELECT current_setting($1)", &[&name]),
                "read a setting in time",
            )
            .await,
            "read a setting",
        );
        row.get(0)
    }

    /// `now()` and times at known offsets from it, read by one statement, with
    /// the process instant taken as its answer arrived.
    async fn read_times(client: &Client, query: &str) -> (ReadTime, Vec<SystemTime>) {
        let row = ok(
            guarded(
                client.query_one(query, &[]),
                "read the database's times in time",
            )
            .await,
            "read the database's times",
        );
        let read = ok(
            ReadTime::new(Instant::now().into_std(), row.get(0)),
            "the database's now() is in range",
        );
        let times = (1..row.len()).map(|at| row.get(at)).collect();
        (read, times)
    }

    #[tokio::test]
    async fn capture_store_logs_filters_to_the_store_module_target() {
        let ((), _, events) = capture_store_logs(async {
            tracing::error!(target: "tokio_postgres::connection", "driver noise");
            tracing::warn!(target: "registry_session::check", "other module noise");
            tracing::error!("{UNREADABLE_READ_MESSAGE}");
        })
        .await;
        assert_unreadable_read_log(&events);
    }

    #[test]
    fn an_instant_beyond_the_absolute_range_is_refused() {
        let instant = std::time::Instant::now();
        let read = ok(
            ReadTime::new(instant, SystemTime::UNIX_EPOCH),
            "the epoch is in range",
        );
        // Ten thousand years and more past the epoch, beyond what an absolute
        // time holds.
        let far = Duration::from_secs(400_000 * 365 * 24 * 60 * 60);
        let later = ok(instant.checked_add(far).ok_or(()), "a far later instant");
        assert_eq!(read.absolute(later), Err(TimeOutOfRange));
        if let Some(earlier) = instant.checked_sub(far) {
            assert_eq!(read.absolute(earlier), Err(TimeOutOfRange));
        }
        let beyond = SystemTime::UNIX_EPOCH + far;
        assert_eq!(absolute_time(beyond), Err(TimeOutOfRange));
        assert_eq!(ReadTime::new(instant, beyond).err(), Some(TimeOutOfRange));
    }

    #[tokio::test]
    async fn database_times_read_with_now_convert_to_instants_at_their_offsets() {
        let client = connect().await;
        let (read, times) = read_times(
            &client,
            "SELECT now(), now() - interval '10 minutes', now() - interval '30.25 seconds', \
             now() + interval '1 hour 0.5 seconds', now() + interval '0.000001 seconds'",
        )
        .await;
        let issued = Duration::from_secs(600);
        let expired = Duration::from_millis(30_250);
        let expires = Duration::from_millis(3_600_500);
        let soon = Duration::from_micros(1);
        let expected = [
            read.instant.checked_sub(issued),
            read.instant.checked_sub(expired),
            read.instant.checked_add(expires),
            read.instant.checked_add(soon),
        ];
        for (time, expected) in times.into_iter().zip(expected) {
            let expected = ok(expected.ok_or(()), "an instant at the offset");
            let absolute = ok(absolute_time(time), "the database time is in range");
            assert_eq!(read.instant(absolute), Ok(expected));
            assert_eq!(read.absolute(expected), Ok(absolute));
        }
        assert_eq!(read.instant(read.now), Ok(read.instant));
        assert_eq!(read.absolute(read.instant), Ok(read.now));
    }

    #[tokio::test]
    async fn a_subsecond_sealed_time_round_trips_to_the_same_instant() {
        let client = connect().await;
        let (read, _) = read_times(&client, "SELECT now()").await;
        let expires_at = ok(
            read.instant
                .checked_add(Duration::new(3_600, 123_456_789))
                .ok_or(()),
            "a later instant",
        );
        let issued_at = ok(
            read.instant
                .checked_sub(Duration::new(90, 987_654_321))
                .ok_or(()),
            "an earlier instant",
        );
        let payload = crate::store_payload::SessionPayload {
            kind: "person".to_owned(),
            issuer: "https://issuer.example".to_owned(),
            subject: "subject".to_owned(),
            external: false,
            claims: serde_json::Map::new(),
            grants: vec![crate::store_payload::GrantPayload {
                audience: "registry".to_owned(),
                access_token: "access".to_owned().into(),
                expires_at: ok(read.absolute(expires_at), "the expiry is in range"),
                issued_at: ok(read.absolute(issued_at), "the issue time is in range"),
                refresh_token: None,
            }],
            acting_for: None,
            deadline: ok(read.absolute(expires_at), "the deadline is in range"),
            earlier_review_bearers: Vec::new(),
        };
        let sealed = ok(payload.encode(), "the payload encodes");
        let opened = ok(
            crate::store_payload::SessionPayload::decode(&sealed),
            "the payload decodes",
        );
        let grant = &opened.grants[0];
        assert_eq!(read.instant(grant.expires_at), Ok(expires_at));
        assert_eq!(read.instant(grant.issued_at), Ok(issued_at));
    }

    #[tokio::test]
    async fn a_database_time_beyond_the_absolute_range_is_refused() {
        let client = connect().await;
        let (_, times) = read_times(
            &client,
            "SELECT now(), 'infinity'::timestamptz, '-infinity'::timestamptz, \
             '294276-12-31 23:59:59+00'::timestamptz",
        )
        .await;
        let refused: Vec<_> = times.into_iter().map(absolute_time).collect();
        assert_eq!(refused, vec![Err(TimeOutOfRange); 3]);
    }

    #[test]
    fn the_lock_timeout_is_the_remaining_time_rounded_up() {
        assert_eq!(lock_timeout_millis(Duration::ZERO), None);
        assert_eq!(lock_timeout_millis(Duration::from_nanos(1)), Some(1));
        assert_eq!(lock_timeout_millis(Duration::from_millis(1)), Some(1));
        assert_eq!(lock_timeout_millis(Duration::from_micros(1_001)), Some(2));
        assert_eq!(
            lock_timeout_millis(Duration::from_millis(2_500)),
            Some(2_500)
        );
        assert_eq!(
            lock_timeout_millis(Duration::from_secs(u64::MAX)),
            Some(i32::MAX.unsigned_abs().into())
        );
    }

    #[test]
    fn the_renewal_lock_key_is_the_first_eight_bytes_as_a_bigint() {
        let mut key = [0xee_u8; 32];
        key[..8].copy_from_slice(&[0x80, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(
            renewal_lock_key(&key),
            i64::from_be_bytes([0x80, 1, 2, 3, 4, 5, 6, 7])
        );
    }

    #[tokio::test]
    async fn a_held_renewal_lock_refuses_a_second_try() {
        let (mut holder, mut other) = (connect().await, connect().await);
        let key = fresh_key();
        let held = ok(holder.transaction().await, "open the holder's transaction");
        assert_eq!(try_renewal_lock(&held, &key).await, Ok(()));

        let trying = ok(other.transaction().await, "open the other transaction");
        assert_eq!(
            try_renewal_lock(&trying, &key).await,
            Err(RenewalLockError::Busy)
        );
        ok(trying.rollback().await, "roll back the other transaction");
        ok(held.commit().await, "commit the holder's transaction");
    }

    #[tokio::test]
    async fn another_sessions_renewal_lock_is_independent() {
        let (mut holder, mut other) = (connect().await, connect().await);
        let held = ok(holder.transaction().await, "open the holder's transaction");
        assert_eq!(try_renewal_lock(&held, &fresh_key()).await, Ok(()));

        let trying = ok(other.transaction().await, "open the other transaction");
        assert_eq!(try_renewal_lock(&trying, &fresh_key()).await, Ok(()));
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            wait_renewal_lock(&trying, &fresh_key(), deadline).await,
            Ok(())
        );
        ok(trying.commit().await, "commit the other transaction");
        ok(held.commit().await, "commit the holder's transaction");
    }

    #[tokio::test]
    async fn the_renewal_lock_is_released_on_commit() {
        let (mut holder, other) = (connect().await, connect().await);
        let key = fresh_key();
        let held = ok(holder.transaction().await, "open the holder's transaction");
        assert_eq!(try_renewal_lock(&held, &key).await, Ok(()));
        assert!(!is_free(&other, &key).await);

        ok(held.commit().await, "commit the holder's transaction");
        assert!(is_free(&other, &key).await);
    }

    #[tokio::test]
    async fn the_renewal_lock_is_released_on_rollback() {
        let (mut holder, other) = (connect().await, connect().await);
        let key = fresh_key();
        let held = ok(holder.transaction().await, "open the holder's transaction");
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(wait_renewal_lock(&held, &key, deadline).await, Ok(()));
        assert!(!is_free(&other, &key).await);

        ok(held.rollback().await, "roll back the holder's transaction");
        assert!(is_free(&other, &key).await);
    }

    #[tokio::test]
    async fn the_renewal_lock_sets_its_timeouts_for_its_transaction_only() {
        let mut client = connect().await;
        ok(
            client
                .batch_execute(
                    "SET idle_in_transaction_session_timeout = '5s'; SET lock_timeout = '7s'",
                )
                .await,
            "set the connection's own timeouts",
        );

        let trying = ok(client.transaction().await, "open a trying transaction");
        assert_eq!(try_renewal_lock(&trying, &fresh_key()).await, Ok(()));
        assert_eq!(
            setting(&trying, "idle_in_transaction_session_timeout").await,
            "0"
        );
        ok(trying.commit().await, "commit the trying transaction");
        assert_eq!(
            setting(&client, "idle_in_transaction_session_timeout").await,
            "5s"
        );

        let waiting = ok(client.transaction().await, "open a waiting transaction");
        let deadline = Instant::now() + Duration::from_millis(2_500);
        assert_eq!(
            wait_renewal_lock(&waiting, &fresh_key(), deadline).await,
            Ok(())
        );
        assert_eq!(
            setting(&waiting, "idle_in_transaction_session_timeout").await,
            "0"
        );
        let row = ok(
            waiting
                .query_one(
                    "SELECT setting::bigint FROM pg_settings WHERE name = 'lock_timeout'",
                    &[],
                )
                .await,
            "read the lock timeout",
        );
        let millis: i64 = row.get(0);
        assert!((1..=2_500).contains(&millis), "lock timeout {millis}ms");
        ok(waiting.commit().await, "commit the waiting transaction");
        assert_eq!(
            setting(&client, "idle_in_transaction_session_timeout").await,
            "5s"
        );
        assert_eq!(setting(&client, "lock_timeout").await, "7s");
    }

    #[tokio::test]
    async fn the_renewal_lock_is_the_one_argument_key_of_the_first_eight_bytes() {
        let (mut holder, other) = (connect().await, connect().await);
        let key = fresh_key();
        let pid: i32 = ok(
            holder.query_one("SELECT pg_backend_pid()", &[]).await,
            "a pid",
        )
        .get(0);
        let held = ok(holder.transaction().await, "open the holder's transaction");
        assert_eq!(try_renewal_lock(&held, &key).await, Ok(()));

        let locks = ok(
            other
                .query(
                    "SELECT classid::bigint, objid::bigint, objsubid::int FROM pg_locks \
                     WHERE locktype = 'advisory' AND granted AND pid = $1",
                    &[&pid],
                )
                .await,
            "read the holder's advisory locks",
        );
        // A one-argument key shows its high and low halves with `objsubid` 1.
        let expected = (
            i64::from(u32::from_be_bytes(half(&key, 0))),
            i64::from(u32::from_be_bytes(half(&key, 4))),
            1_i32,
        );
        let found: Vec<(i64, i64, i32)> = locks
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect();
        assert_eq!(found, vec![expected]);

        // The two-argument space, kept for the migration lock, does not
        // meet a renewal's key even with the same bits.
        let two_argument = ok(
            other
                .query_one(
                    "SELECT pg_try_advisory_xact_lock($1, $2)",
                    &[
                        &i32::from_be_bytes(half(&key, 0)),
                        &i32::from_be_bytes(half(&key, 4)),
                    ],
                )
                .await,
            "try the two-argument lock of the same bits",
        );
        assert!(two_argument.get::<_, bool>(0));
        ok(held.commit().await, "commit the holder's transaction");
    }

    #[tokio::test]
    async fn a_sign_out_delete_does_not_wait_for_a_held_renewal_lock() {
        let schema = Scratch::migrated("session_lock").await;
        let (mut holder, mut other) = (schema.connect().await, schema.connect().await);
        let key = fresh_key();
        sessions::tests::add_sealed_session(&other, &key, "target", 3_600, -120).await;

        let held = ok(holder.transaction().await, "open the holder's transaction");
        assert_eq!(try_renewal_lock(&held, &key).await, Ok(()));
        let reread = ok(
            held.query(
                "SELECT session_key FROM sessions WHERE session_key = $1",
                &[&key.as_slice()],
            )
            .await,
            "re-read the row under the lock",
        );
        assert_eq!(reread.len(), 1);

        let deleted = ok(
            guarded(
                other.execute(
                    "DELETE FROM sessions WHERE session_key = $1",
                    &[&key.as_slice()],
                ),
                "the sign-out DELETE answers while the renewal lock is held",
            )
            .await,
            "sign out",
        );
        assert_eq!(deleted, 1);

        let trying = ok(other.transaction().await, "open the other transaction");
        assert_eq!(
            try_renewal_lock(&trying, &key).await,
            Err(RenewalLockError::Busy)
        );
        ok(trying.rollback().await, "roll back the other transaction");
        ok(held.commit().await, "commit the holder's transaction");
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_waiting_renewal_gives_up_at_its_deadline() {
        let (mut holder, mut other) = (connect().await, connect().await);
        let key = fresh_key();
        let held = ok(holder.transaction().await, "open the holder's transaction");
        assert_eq!(try_renewal_lock(&held, &key).await, Ok(()));

        let waiting = ok(other.transaction().await, "open the waiting transaction");
        let started = Instant::now();
        let deadline = started + Duration::from_millis(400);
        assert_eq!(
            guarded(
                wait_renewal_lock(&waiting, &key, deadline),
                "a waiting renewal gives up instead of hanging",
            )
            .await,
            Err(RenewalLockError::Busy)
        );
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(350),
            "gave up after {waited:?}"
        );
        assert!(waited < Duration::from_secs(3), "gave up after {waited:?}");

        ok(
            guarded(
                waiting.rollback(),
                "the database gives up the wait so the rollback answers",
            )
            .await,
            "roll back the waiting transaction",
        );
        assert_eq!(
            ok(
                guarded(
                    other.query_one("SELECT 1", &[]),
                    "the connection answers in time"
                )
                .await,
                "the connection stays usable"
            )
            .get::<_, i32>(0),
            1
        );
        ok(held.commit().await, "commit the holder's transaction");
    }

    #[tokio::test]
    async fn a_waiting_renewal_takes_the_lock_once_it_is_released() {
        let (mut holder, mut other) = (connect().await, connect().await);
        let key = fresh_key();
        let held = ok(holder.transaction().await, "open the holder's transaction");
        assert_eq!(try_renewal_lock(&held, &key).await, Ok(()));

        let waiting = ok(other.transaction().await, "open the waiting transaction");
        let deadline = Instant::now() + Duration::from_secs(5);
        let release = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            ok(held.commit().await, "commit the holder's transaction");
        };
        let (taken, ()) = guarded(
            async { tokio::join!(wait_renewal_lock(&waiting, &key, deadline), release) },
            "the waiting renewal takes the released lock",
        )
        .await;
        assert_eq!(taken, Ok(()));
        ok(waiting.commit().await, "commit the waiting transaction");
    }

    #[tokio::test]
    async fn a_renewal_whose_deadline_has_passed_gives_up_without_waiting() {
        let mut client = connect().await;
        let key = fresh_key();
        let waiting = ok(client.transaction().await, "open the waiting transaction");
        assert_eq!(
            wait_renewal_lock(&waiting, &key, Instant::now()).await,
            Err(RenewalLockError::Busy)
        );
        ok(
            waiting.rollback().await,
            "roll back the waiting transaction",
        );
        assert!(is_free(&client, &key).await);
    }

    #[tokio::test]
    async fn a_free_renewal_lock_reached_after_the_deadline_is_busy() {
        let (mut client, other) = (connect().await, connect().await);
        let key = fresh_key();
        let waiting = ok(client.transaction().await, "open the waiting transaction");
        // A statement queued first on the same connection delays every step
        // of the wait well past its deadline, whatever the timing.
        let deadline = Instant::now() + Duration::from_millis(100);
        let (slept, taken) = guarded(
            async {
                tokio::join!(
                    biased;
                    waiting.execute("SELECT pg_sleep(1)", &[]),
                    wait_renewal_lock(&waiting, &key, deadline),
                )
            },
            "the delayed wait answers",
        )
        .await;
        ok(slept, "the queued sleep");
        assert_eq!(taken, Err(RenewalLockError::Busy));

        ok(
            waiting.rollback().await,
            "roll back the waiting transaction",
        );
        assert_eq!(
            ok(
                client.query_one("SELECT 1", &[]).await,
                "the connection stays usable"
            )
            .get::<_, i32>(0),
            1
        );
        assert!(is_free(&other, &key).await);
    }

    #[tokio::test]
    async fn a_lost_connection_is_unavailable_not_busy() {
        let (mut lost, mut other) = (connect().await, connect().await);
        let key = fresh_key();
        let pid: i32 = ok(
            guarded(
                lost.query_one("SELECT pg_backend_pid()", &[]),
                "read backend pid in time",
            )
            .await,
            "a pid",
        )
        .get(0);
        let held = hold_renewal_lock(&mut lost, &other, &key).await;

        let blocked = ok(
            guarded(other.transaction(), "open blocked transaction in time").await,
            "open blocked transaction",
        );
        assert_eq!(
            guarded(
                try_renewal_lock(&blocked, &key),
                "check renewal lock exclusion in time",
            )
            .await,
            Err(RenewalLockError::Busy)
        );
        ok(
            guarded(blocked.rollback(), "roll back blocked transaction in time").await,
            "roll back blocked transaction",
        );

        let ended = ok(
            guarded(
                other.query_one("SELECT pg_terminate_backend($1, 5000)", &[&pid]),
                "end the other connection in time",
            )
            .await,
            "end the other connection",
        );
        assert!(ended.get::<_, bool>(0));

        // PostgreSQL releases the advisory lock when the holder's connection
        // ends, even while the lost transaction handle stays alive here.
        let reacquired = ok(
            guarded(
                other.transaction(),
                "open reacquisition transaction in time",
            )
            .await,
            "open reacquisition transaction",
        );
        assert_eq!(
            guarded(
                try_renewal_lock(&reacquired, &key),
                "reacquire renewal lock after disconnect in time",
            )
            .await,
            Ok(())
        );

        assert_eq!(
            guarded(
                try_renewal_lock(&held, &key),
                "lost try_renewal_lock answers in time",
            )
            .await,
            Err(RenewalLockError::Unavailable)
        );
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            guarded(
                wait_renewal_lock(&held, &key, deadline),
                "lost wait_renewal_lock answers in time",
            )
            .await,
            Err(RenewalLockError::Unavailable)
        );

        ok(
            guarded(
                reacquired.commit(),
                "commit reacquisition transaction in time",
            )
            .await,
            "commit reacquisition transaction",
        );
        assert!(is_free(&other, &key).await);
    }
    /// The test server's address and credentials, with unqualified names
    /// resolving in `schema` and the connection made to `port` on loopback
    /// when one is given.
    fn backend_config(schema: &Scratch, port: Option<u16>) -> tokio_postgres::Config {
        let url = ok(
            std::env::var("SESSION_TEST_DATABASE_URL"),
            "SESSION_TEST_DATABASE_URL names a disposable local PostgreSQL test server",
        );
        let parsed: tokio_postgres::Config = ok(url.parse(), "parse the test database URL");
        let mut config = tokio_postgres::Config::new();
        config
            .user(ok(parsed.get_user().ok_or(()), "the test URL names a user"))
            .dbname(ok(
                parsed.get_dbname().ok_or(()),
                "the test URL names a database",
            ))
            .options(format!("-c search_path={}", schema.name));
        if let Some(password) = parsed.get_password() {
            config.password(password);
        }
        match port {
            Some(port) => {
                config.host("127.0.0.1").port(port);
            }
            None => {
                for host in parsed.get_hosts() {
                    if let tokio_postgres::config::Host::Tcp(host) = host {
                        config.host(host);
                    }
                }
                for port in parsed.get_ports() {
                    config.port(*port);
                }
            }
        }
        config
    }

    /// The store backend over `schema`, as a replica runs it.
    async fn backend(schema: &Scratch, port: Option<u16>) -> Arc<Postgres> {
        Arc::new(owned_backend(schema, port).await)
    }

    /// A store over `schema` as a replica runs it, on the system clock.
    async fn store_over(schema: &Scratch, port: Option<u16>) -> Arc<crate::store::Store> {
        Arc::new(crate::store::Store::postgres(
            Arc::new(crate::clock::SystemClock),
            owned_backend(schema, port).await,
            100,
            100,
        ))
    }

    async fn owned_backend(schema: &Scratch, port: Option<u16>) -> Postgres {
        let manager = Manager::from_config(
            backend_config(schema, port),
            NoTls,
            ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            },
        );
        let pool = ok(
            Pool::builder(manager)
                .max_size(POOL_SIZE)
                .wait_timeout(Some(CONNECTION_TIMEOUT))
                .create_timeout(Some(CONNECTION_TIMEOUT))
                .recycle_timeout(Some(CONNECTION_TIMEOUT))
                .runtime(Runtime::Tokio1)
                .build(),
            "build the test pool",
        );
        let read_time = {
            let client = ok(
                guarded(pool.get(), "a connection in time").await,
                "a connection",
            );
            ok(
                guarded(database_time(&**client), "read the clock in time").await,
                "read the database clock",
            )
        };
        Postgres::with_pool(pool, keys(), read_time)
    }

    /// The renewals of one session queue inside the replica: while one holds
    /// the lock, any number of waiters for it take neither a renewal permit
    /// nor a connection, a renewal of another session starts at once, and
    /// the waiters then hold the lock one after another.
    #[tokio::test]
    async fn waiters_for_one_session_leave_permits_and_connections_to_other_sessions() {
        let schema = Scratch::migrated("renewal_queue").await;
        let postgres = backend(&schema, None).await;
        let (busy, other) = (fresh_key(), fresh_key());
        let held = ok(
            ok(
                guarded(postgres.try_renewal(&busy), "take the lock in time").await,
                "take the lock",
            )
            .ok_or(()),
            "the lock is free",
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let waiters: Vec<_> = (0..RENEWAL_LIMIT * 2)
            .map(|_| {
                let postgres = postgres.clone();
                tokio::spawn(async move {
                    let lock = postgres.wait_renewal(&busy, deadline).await;
                    // Hold it a moment, as a renewal would.
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    lock.map(|lock| lock.is_some())
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            postgres.renewals.available_permits(),
            RENEWAL_LIMIT - 1,
            "only the holder takes a permit"
        );
        let status = postgres.pool.status();
        assert_eq!(
            status.size - status.available,
            1,
            "only the holder takes a connection"
        );
        let started = Instant::now();
        let unrelated = guarded(
            postgres.try_renewal(&other),
            "renew another session in time",
        )
        .await;
        assert!(
            matches!(unrelated, Ok(Some(_))),
            "another session's renewal starts while the waiters queue"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(unrelated);
        drop(held);
        for waiter in waiters {
            let took = ok(
                guarded(waiter, "a waiter ends in time").await,
                "a waiter task ends",
            );
            assert_eq!(took, Ok(true), "every waiter holds the lock in turn");
        }
        schema.drop().await;
    }

    /// A relay between the backend and the test server that can stop
    /// forwarding, so a connection goes silent while its socket stays open.
    struct Relay {
        port: u16,
        paused: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Relay {
        async fn start() -> Self {
            use std::sync::atomic::{AtomicBool, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let target = {
                let url = ok(std::env::var("SESSION_TEST_DATABASE_URL"), "test URL");
                let parsed: tokio_postgres::Config = ok(url.parse(), "parse the test URL");
                let host = match parsed.get_hosts().first() {
                    Some(tokio_postgres::config::Host::Tcp(host)) => host.clone(),
                    _ => panic!("the test URL names a TCP host"),
                };
                let port = parsed.get_ports().first().copied().unwrap_or(5432);
                format!("{host}:{port}")
            };
            let listener = ok(
                tokio::net::TcpListener::bind("127.0.0.1:0").await,
                "bind the relay",
            );
            let port = ok(listener.local_addr(), "the relay address").port();
            let paused = Arc::new(AtomicBool::new(false));
            let gate = paused.clone();
            tokio::spawn(async move {
                while let Ok((inbound, _)) = listener.accept().await {
                    let Ok(outbound) = tokio::net::TcpStream::connect(&target).await else {
                        continue;
                    };
                    let (in_read, in_write) = inbound.into_split();
                    let (out_read, out_write) = outbound.into_split();
                    let forward = |gate: Arc<AtomicBool>| {
                        move |mut from: tokio::net::tcp::OwnedReadHalf,
                              mut to: tokio::net::tcp::OwnedWriteHalf| async move {
                            let mut buffer = vec![0_u8; 16 * 1024];
                            while let Ok(read) = from.read(&mut buffer).await {
                                if read == 0 {
                                    break;
                                }
                                while gate.load(Ordering::SeqCst) {
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                }
                                if to.write_all(&buffer[..read]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    };
                    tokio::spawn(forward(gate.clone())(in_read, out_write));
                    tokio::spawn(forward(gate.clone())(out_read, in_write));
                }
            });
            Self { port, paused }
        }

        fn pause(&self, paused: bool) {
            self.paused
                .store(paused, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Readiness answers within its bound when the database stops answering
    /// on an open connection, and reports ready again once it answers, with
    /// no restart.
    #[tokio::test]
    async fn readiness_answers_in_time_over_a_silent_connection_and_recovers() {
        let schema = Scratch::migrated("ready_silent").await;
        let relay = Relay::start().await;
        let postgres = backend(&schema, Some(relay.port)).await;
        assert!(guarded(postgres.ready(), "ready in time").await);
        relay.pause(true);
        let started = Instant::now();
        assert!(!guarded(postgres.ready(), "not ready in time").await);
        assert!(started.elapsed() <= STATEMENT_BOUND + Duration::from_secs(1));
        relay.pause(false);
        assert!(guarded(postgres.ready(), "ready again in time").await);
        schema.drop().await;
    }
    /// Readiness answers within one bound in all, its wait for a connection
    /// and its statement together: a connection that frees up late leaves
    /// the statement only the time that remains.
    #[tokio::test]
    async fn readiness_answers_within_one_bound_across_its_connection_wait_and_statement() {
        let schema = Scratch::migrated("ready_whole").await;
        let relay = Relay::start().await;
        let postgres = backend(&schema, Some(relay.port)).await;
        let mut held = Vec::with_capacity(POOL_SIZE);
        for _ in 0..POOL_SIZE {
            held.push(ok(
                guarded(postgres.client(), "a connection in time").await,
                "a connection",
            ));
        }
        relay.pause(true);
        let started = Instant::now();
        let ready = tokio::spawn({
            let postgres = postgres.clone();
            async move { postgres.ready().await }
        });
        tokio::time::sleep(STATEMENT_BOUND - Duration::from_secs(1)).await;
        drop(held.pop());
        let answered = ok(
            guarded(ready, "readiness answers in time").await,
            "readiness ends",
        );
        assert!(!answered);
        assert!(
            started.elapsed() <= STATEMENT_BOUND + Duration::from_secs(1),
            "readiness took {:?}",
            started.elapsed()
        );
        relay.pause(false);
        drop(held);
        assert!(guarded(postgres.ready(), "ready again in time").await);
        schema.drop().await;
    }

    /// A cleanup batch answers within one bound in all, its wait for the
    /// sweep's connection included: a connection that frees up late leaves
    /// the first batch only the time that remains.
    #[tokio::test]
    async fn a_reap_answers_within_one_bound_across_its_connection_wait_and_first_batch() {
        let schema = Scratch::migrated("reap_whole").await;
        let relay = Relay::start().await;
        let store = store_over(&schema, Some(relay.port)).await;
        let postgres = ok(store.postgres_backend().ok_or(()), "a PostgreSQL store");
        let mut held = Vec::with_capacity(POOL_SIZE);
        for _ in 0..POOL_SIZE {
            held.push(ok(
                guarded(postgres.client(), "a connection in time").await,
                "a connection",
            ));
        }
        relay.pause(true);
        let started = Instant::now();
        let reap = tokio::spawn({
            let store = store.clone();
            async move { store.reap().await }
        });
        tokio::time::sleep(STATEMENT_BOUND - Duration::from_secs(1)).await;
        drop(held.pop());
        let ended = ok(
            guarded(reap, "the reap answers in time").await,
            "the reap ends",
        );
        assert_eq!(ended, (0, 0));
        assert!(
            started.elapsed() <= STATEMENT_BOUND + Duration::from_secs(1),
            "the reap took {:?}",
            started.elapsed()
        );
        relay.pause(false);
        drop(held);
        schema.drop().await;
    }

    /// A reap whose connection goes silent gives up by its deadline and
    /// closes that connection instead of returning it to the pool. The next
    /// reap takes a fresh connection and removes what is over, with no
    /// restart.
    #[tokio::test]
    async fn a_reap_over_a_silent_connection_gives_up_discards_it_and_the_next_reap_runs() {
        let schema = Scratch::migrated("reap_silent").await;
        let relay = Relay::start().await;
        let store = store_over(&schema, Some(relay.port)).await;
        let postgres = ok(store.postgres_backend().ok_or(()), "a PostgreSQL store");
        let pooled = postgres.pool.status().size;
        assert_eq!(pooled, 1, "the clock read left one connection in the pool");
        relay.pause(true);
        let started = Instant::now();
        assert_eq!(
            guarded(store.reap(), "the reap answers in time").await,
            (0, 0)
        );
        assert!(
            started.elapsed() <= STATEMENT_BOUND + Duration::from_secs(1),
            "the reap took {:?}",
            started.elapsed()
        );
        assert_eq!(
            postgres.pool.status().size,
            pooled - 1,
            "the silent connection is closed, not returned to the pool"
        );
        relay.pause(false);

        let direct = schema.connect().await;
        let flow_key = fresh_key();
        ok(
            guarded(
                pending::insert_pending_sign_in(
                    &direct,
                    &keys(),
                    &flow_key,
                    &pending::tests::payload("reaped"),
                    Duration::from_secs(600),
                    10,
                ),
                "store a sign-in in time",
            )
            .await,
            "store a sign-in",
        );
        ok(
            guarded(
                direct.execute(
                    "UPDATE pending_sign_ins SET deadline = now() - interval '1 second'",
                    &[],
                ),
                "expire the sign-in in time",
            )
            .await,
            "expire the sign-in",
        );
        assert_eq!(
            guarded(store.reap(), "the next reap answers in time").await,
            (1, 0),
            "the next reap removes the expired sign-in"
        );
        let left: i64 = ok(
            guarded(
                direct.query_one("SELECT count(*) FROM pending_sign_ins", &[]),
                "count the sign-ins in time",
            )
            .await,
            "count the sign-ins",
        )
        .get(0);
        assert_eq!(left, 0);
        schema.drop().await;
    }

    /// A cleanup batch that runs out of time logs that it ran out of time,
    /// once and with no value, and not the general unavailable line.
    #[tokio::test]
    async fn a_cleanup_batch_out_of_time_logs_that_it_ran_out_of_time() {
        let schema = Scratch::migrated("reap_out_of_time").await;
        let store = store_over(&schema, None).await;
        let mut holder = schema.connect().await;
        let held = ok(
            guarded(holder.transaction(), "open the holding transaction in time").await,
            "open the holding transaction",
        );
        ok(
            guarded(
                held.batch_execute("LOCK TABLE sessions IN ACCESS EXCLUSIVE MODE"),
                "hold the table in time",
            )
            .await,
            "hold the table",
        );
        let (ended, raw, events) = capture_logs(
            "registry_session::store",
            guarded(store.reap(), "the reap answers in time"),
        )
        .await;
        assert_eq!(ended, (0, 0));
        let messages: Vec<&str> = events
            .iter()
            .filter(|event| event["target"] == "registry_session::store")
            .map(|event| event["fields"]["message"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(
            messages,
            ["a session store cleanup batch ran out of time"],
            "{raw}"
        );
        assert!(!raw.contains(&schema.name), "{raw}");
        ok(
            guarded(held.rollback(), "free the table in time").await,
            "free the table",
        );
        schema.drop().await;
    }

    /// A sweep behind a statement that holds its table answers by its
    /// deadline, the database lets go of the abandoned statement too, and the
    /// next sweep runs once the table is free, with no restart.
    #[tokio::test]
    async fn a_sweep_behind_a_held_table_gives_up_by_its_deadline_and_the_next_one_runs() {
        let schema = Scratch::migrated("sweep_stalled").await;
        let idle = Duration::from_secs(3600);
        for table in ["sessions", "pending_sign_ins", "review_tokens"] {
            let mut holder = schema.connect().await;
            let held = ok(
                guarded(holder.transaction(), "open the holding transaction in time").await,
                "open the holding transaction",
            );
            ok(
                guarded(
                    held.batch_execute(&format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE")),
                    "hold the table in time",
                )
                .await,
                "hold the table",
            );
            let mut stalled = schema.connect().await;
            let started = Instant::now();
            let deadline = started + Duration::from_millis(300);
            let gave_up = match table {
                "sessions" => guarded(
                    sweep_sessions(&mut stalled, &keys(), idle, 10, deadline),
                    "a stalled session sweep answers in time",
                )
                .await
                .is_err(),
                "pending_sign_ins" => guarded(
                    sweep_pending_sign_ins(&mut stalled, &keys(), 10, deadline),
                    "a stalled sign-in sweep answers in time",
                )
                .await
                .is_err(),
                _ => guarded(
                    sweep_review_bearers(&mut stalled, 10, deadline),
                    "a stalled review sweep answers in time",
                )
                .await
                .is_err(),
            };
            assert!(gave_up, "{table}: a sweep past its deadline is unavailable");
            assert!(started.elapsed() < Duration::from_secs(2), "{table}");
            // The holder keeps the table all the while, so the statement stops
            // waiting only when the database ends it.
            let probe = schema.connect().await;
            guarded(
                async {
                    loop {
                        let waiting: i64 = ok(
                            probe
                                .query_one(
                                    "SELECT count(*) FROM pg_locks WHERE NOT granted \
                                     AND relation = to_regclass($1)",
                                    &[&table],
                                )
                                .await,
                            "count waiting locks",
                        )
                        .get(0);
                        if waiting == 0 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                },
                "the database ends the abandoned statement",
            )
            .await;
            ok(
                guarded(held.rollback(), "free the table in time").await,
                "free the table",
            );
            let mut fresh = schema.connect().await;
            let deadline = Instant::now() + Duration::from_secs(5);
            let ran = match table {
                "sessions" => guarded(
                    sweep_sessions(&mut fresh, &keys(), idle, 10, deadline),
                    "a session sweep runs in time",
                )
                .await
                .is_ok(),
                "pending_sign_ins" => guarded(
                    sweep_pending_sign_ins(&mut fresh, &keys(), 10, deadline),
                    "a sign-in sweep runs in time",
                )
                .await
                .is_ok(),
                _ => guarded(
                    sweep_review_bearers(&mut fresh, 10, deadline),
                    "a review sweep runs in time",
                )
                .await
                .is_ok(),
            };
            assert!(ran, "{table}: the next sweep runs once the table is free");
        }
        schema.drop().await;
    }
}
