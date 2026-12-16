// SPDX-License-Identifier: Apache-2.0
//! PostgreSQL connection migration ledger verification and execution.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    io::{self, Read},
    net::Ipv4Addr,
    path::Path,
    time::Duration,
};

use registry_platform_config::service_compiler::migration_version;
use sha2::{Digest, Sha256};
use tokio_postgres::{config::SslMode, error::SqlState, Client, Config, Row};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_MIGRATION_VERSION: u16 = 9999;
const MAX_LOCK_TIMEOUT_MS: u32 = i32::MAX as u32;
const DEFAULT_LOCK_TIMEOUT_MS: u32 = 60_000;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CREDENTIAL_FILE_BYTES: u64 = 16 * 1024;
const MAX_CA_BUNDLE_BYTES: u64 = registry_platform_postgres::MAX_PEM_ROOTS_BYTES as u64;

const CODE_LOCKED: &str = "migrations.locked";
const CODE_MISSING: &str = "migrations.missing";
const CODE_CHANGED: &str = "migrations.changed";
const CODE_OUT_OF_ORDER: &str = "migrations.out-of-order";
const CODE_FAILED: &str = "migrations.failed";
const CODE_UNREACHABLE: &str = "migrations.unreachable";
const CODE_UNTRUSTED_CERTIFICATE: &str = "migrations.untrusted-certificate";

const ADVISORY_LOCK_DOMAIN: &[u8] = b"registry-functions:migrations";
const SET_LOCK_TIMEOUT_SQL: &str = "SELECT set_config('lock_timeout', $1, false)";
const RESET_LOCK_TIMEOUT_SQL: &str = "RESET lock_timeout";
const ADVISORY_LOCK_SQL: &str = "SELECT pg_advisory_lock($1::integer, $2::integer)";
const ADVISORY_UNLOCK_SQL: &str = "SELECT pg_advisory_unlock($1::integer, $2::integer) AS unlocked";
const CHECK_LEDGER_SQL: &str =
    "SELECT to_regclass('public.registry_migrations') IS NOT NULL AS exists";
const ENSURE_LEDGER_SQL: &str = "\
CREATE TABLE IF NOT EXISTS public.registry_migrations (
  version integer PRIMARY KEY,
  name text NOT NULL,
  sha256 text NOT NULL,
  applied_at timestamptz NOT NULL DEFAULT now()
)";
const READ_LEDGER_SQL: &str =
    "SELECT version, name, sha256 FROM public.registry_migrations ORDER BY version ASC";
const INSERT_LEDGER_SQL: &str =
    "INSERT INTO public.registry_migrations (version, name, sha256, applied_at) VALUES ($1, $2, $3, now())";

#[cfg_attr(test, derive(serde::Deserialize))]
struct LedgerRow {
    version: u16,
    name: String,
    sha256: String,
}

struct MigrationFile {
    name: String,
    bytes: Vec<u8>,
}

struct PendingMigration<'a> {
    version: u16,
    name: &'a str,
    sha256: String,
    bytes: &'a [u8],
}

struct MigrationPlan<'a> {
    pending: Vec<PendingMigration<'a>>,
    #[cfg(test)]
    skipped: Vec<&'a str>,
    highest_version: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MigrationSummary {
    highest_version: Option<u16>,
    applied_now: usize,
}

impl MigrationSummary {
    pub(super) fn log_line(&self, connection: &str) -> String {
        match self.highest_version {
            Some(version) => format!(
                "Connection {connection}: migrations at version {version:04}, {} applied now.",
                self.applied_now
            ),
            None => format!(
                "Connection {connection}: migrations at version none, {} applied now.",
                self.applied_now
            ),
        }
    }

    #[cfg(test)]
    pub(super) fn test_summary(highest_version: Option<u16>, applied_now: usize) -> Self {
        Self {
            highest_version,
            applied_now,
        }
    }
}

pub(super) fn no_migrations_log_line(connection: &str) -> String {
    format!("Connection {connection}: no migrations declared.")
}

#[derive(Debug)]
pub(super) struct MigrationError {
    code: &'static str,
    message: String,
    #[cfg(test)]
    file: Option<String>,
    #[cfg(test)]
    version: Option<u16>,
    cleanup_failures: Vec<&'static str>,
}

impl MigrationError {
    fn new(
        code: &'static str,
        message: String,
        file: Option<String>,
        version: Option<u16>,
    ) -> Self {
        #[cfg(not(test))]
        let _ = (file, version);
        Self {
            code,
            message,
            #[cfg(test)]
            file,
            #[cfg(test)]
            version,
            cleanup_failures: Vec::new(),
        }
    }

    fn untrusted_certificate(connection: &str) -> Self {
        Self::new(
            CODE_UNTRUSTED_CERTIFICATE,
            format!(
                "Connection {connection}: the development database certificate did not verify against this run's own certificate authority. This is a fault in the run, not in the project. Run rstack dev start again."
            ),
            None,
            None,
        )
    }

    fn unreachable(connection: &str) -> Self {
        Self::new(
            CODE_UNREACHABLE,
            format!(
                "Connection {connection}: rstack dev could not reach the development database for this connection. Check that Docker is running and that the run's database container has not stopped, then run rstack dev start again."
            ),
            None,
            None,
        )
    }

    pub(super) fn into_supervisor_error(self) -> anyhow::Error {
        let error = anyhow::anyhow!("{} ({})", self.message, self.code);
        match self.code {
            CODE_LOCKED | CODE_UNREACHABLE | CODE_UNTRUSTED_CERTIFICATE => {
                crate::operational(error)
            }
            _ => error,
        }
    }

    #[cfg(test)]
    pub(super) fn test_error(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, message.into(), None, None)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn invalid_ledger_entry(connection: &str, version: Option<u16>) -> MigrationError {
    let message = match version.filter(|&v| v <= MAX_MIGRATION_VERSION) {
        Some(version) => format!(
            "The migration ledger for connection {connection} contains an invalid entry at version {version:04}."
        ),
        None => format!(
            "The migration ledger for connection {connection} contains an invalid entry."
        ),
    };
    MigrationError::new(CODE_FAILED, message, None, None)
}

fn index_ledger<'a>(
    connection: &str,
    ledger: &'a [LedgerRow],
) -> Result<BTreeMap<u16, &'a LedgerRow>, MigrationError> {
    let mut by_version = BTreeMap::new();
    for row in ledger {
        if row.version > MAX_MIGRATION_VERSION
            || migration_version(&row.name) != Some(row.version)
            || !is_valid_sha256_hex(&row.sha256)
            || by_version.insert(row.version, row).is_some()
        {
            return Err(invalid_ledger_entry(connection, Some(row.version)));
        }
    }
    Ok(by_version)
}

fn next_unused_version(
    highest_applied: u16,
    by_version: &BTreeMap<u16, &MigrationFile>,
) -> Option<u16> {
    (highest_applied.saturating_add(1)..=MAX_MIGRATION_VERSION)
        .find(|candidate| !by_version.contains_key(candidate))
}

fn index_files<'a>(
    connection: &str,
    files: &'a [MigrationFile],
) -> Result<BTreeMap<u16, &'a MigrationFile>, MigrationError> {
    let mut by_version = BTreeMap::new();
    for file in files {
        let Some(version) = migration_version(&file.name) else {
            return Err(MigrationError::new(
                CODE_FAILED,
                format!(
                    "Connection {connection}: migration inventory contains an invalid file name."
                ),
                None,
                None,
            ));
        };
        if by_version.insert(version, file).is_some() {
            return Err(MigrationError::new(
                CODE_FAILED,
                format!(
                    "Connection {connection}: migration inventory lists duplicate version {version:04}."
                ),
                None,
                Some(version),
            ));
        }
    }
    Ok(by_version)
}

/// Validate and index applied ledger rows, then compare them against the
/// already-indexed declared migration files in ascending version order. Any
/// invalid ledger entry refuses before comparison; otherwise the lowest version
/// with a problem decides the refusal and nothing is returned for execution
/// when any problem exists.
fn plan_indexed_migrations<'a>(
    connection: &str,
    ledger: &[LedgerRow],
    by_version: &BTreeMap<u16, &'a MigrationFile>,
) -> Result<MigrationPlan<'a>, MigrationError> {
    let ledger_by_version = index_ledger(connection, ledger)?;
    let highest_applied = ledger_by_version.keys().next_back().copied();
    let all_versions: BTreeSet<u16> = ledger_by_version
        .keys()
        .copied()
        .chain(by_version.keys().copied())
        .collect();

    let mut pending = Vec::new();
    #[cfg(test)]
    let mut skipped = Vec::new();

    for version in all_versions {
        match (
            ledger_by_version.get(&version).copied(),
            by_version.get(&version).copied(),
        ) {
            (Some(row), None) => {
                return Err(MigrationError::new(
                    CODE_MISSING,
                    format!(
                        "Connection {connection}: migration {} was applied to the database but is not in the bundle. Restore the file exactly as applied.",
                        row.name
                    ),
                    Some(row.name.clone()),
                    Some(version),
                ));
            }
            (Some(row), Some(current)) => {
                if current.name != row.name {
                    return Err(MigrationError::new(
                        CODE_CHANGED,
                        format!(
                            "Connection {connection}: version {version:04} was applied as {} but the bundle names it {}. Restore the applied name.",
                            row.name, current.name
                        ),
                        Some(row.name.clone()),
                        Some(version),
                    ));
                }
                if sha256_hex(&current.bytes) != row.sha256 {
                    let highest = highest_applied.unwrap_or(version);
                    let recovery = if highest < MAX_MIGRATION_VERSION {
                        format!(
                            "Restore the applied content and put the change in a new file numbered above {highest:04}."
                        )
                    } else {
                        format!(
                            "Restore the applied content. Version {highest:04} is already the maximum four-digit migration version, so no new file can be numbered above it."
                        )
                    };
                    return Err(MigrationError::new(
                        CODE_CHANGED,
                        format!(
                            "Connection {connection}: migration {} differs from the copy applied to the database. {recovery}",
                            current.name
                        ),
                        Some(current.name.clone()),
                        Some(version),
                    ));
                }
                #[cfg(test)]
                skipped.push(current.name.as_str());
            }
            (None, Some(current)) => {
                if let Some(highest) = highest_applied.filter(|&highest| version < highest) {
                    let recovery = if highest >= MAX_MIGRATION_VERSION {
                        format!(
                            "Version {highest:04} is already the maximum four-digit migration version, so no file can be numbered above it."
                        )
                    } else if let Some(next) = next_unused_version(highest, by_version) {
                        let suffix = &current.name[5..];
                        format!("Renumber it above {highest:04}, for example {next:04}_{suffix}.")
                    } else {
                        format!("Renumber it above {highest:04}.")
                    };
                    return Err(MigrationError::new(
                        CODE_OUT_OF_ORDER,
                        format!(
                            "Connection {connection}: migration {} is not applied, but version {highest:04} already is. {recovery}",
                            current.name
                        ),
                        Some(current.name.clone()),
                        Some(version),
                    ));
                }
                pending.push(PendingMigration {
                    version,
                    name: current.name.as_str(),
                    sha256: sha256_hex(&current.bytes),
                    bytes: current.bytes.as_slice(),
                });
            }
            (None, None) => unreachable!("version came from ledger or bundle map"),
        }
    }

    let highest_version = by_version.keys().next_back().copied();
    Ok(MigrationPlan {
        pending,
        #[cfg(test)]
        skipped,
        highest_version,
    })
}

#[cfg(test)]
fn plan_migrations<'a>(
    connection: &str,
    ledger: &[LedgerRow],
    files: &'a [MigrationFile],
) -> Result<MigrationPlan<'a>, MigrationError> {
    let by_version = index_files(connection, files)?;
    plan_indexed_migrations(connection, ledger, &by_version)
}

fn migration_lock_key() -> (i32, i32) {
    let digest = Sha256::digest(ADVISORY_LOCK_DOMAIN);
    (
        i32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]),
        i32::from_be_bytes([digest[4], digest[5], digest[6], digest[7]]),
    )
}

fn format_timeout(timeout_ms: u32) -> String {
    if timeout_ms.is_multiple_of(1000) {
        format!("{}s", timeout_ms / 1000)
    } else {
        format!("{timeout_ms}ms")
    }
}

fn classify_lock_error(
    connection: &str,
    lock_timeout_ms: u32,
    is_lock_not_available: bool,
) -> MigrationError {
    if is_lock_not_available {
        MigrationError::new(
            CODE_LOCKED,
            format!(
                "Could not acquire the migration lock for connection {connection} within {}.",
                format_timeout(lock_timeout_ms)
            ),
            None,
            None,
        )
    } else {
        MigrationError::new(
            CODE_FAILED,
            format!("Could not acquire the migration lock for connection {connection}."),
            None,
            None,
        )
    }
}

fn decode_ledger_row(connection: &str, row: &Row) -> Result<LedgerRow, MigrationError> {
    let raw_version: i32 = row
        .try_get(0)
        .map_err(|_| invalid_ledger_entry(connection, None))?;
    let version = u16::try_from(raw_version).map_err(|_| invalid_ledger_entry(connection, None))?;
    let name: String = row
        .try_get(1)
        .map_err(|_| invalid_ledger_entry(connection, Some(version)))?;
    let sha256: String = row
        .try_get(2)
        .map_err(|_| invalid_ledger_entry(connection, Some(version)))?;
    Ok(LedgerRow {
        version,
        name,
        sha256,
    })
}

fn decode_migration_sql<'a>(
    connection: &str,
    pending: &PendingMigration<'a>,
) -> Result<&'a str, MigrationError> {
    let sql = std::str::from_utf8(pending.bytes).map_err(|_| {
        MigrationError::new(
            CODE_FAILED,
            format!(
                "Migration {} for connection {connection} is not valid UTF-8.",
                pending.name
            ),
            Some(pending.name.to_owned()),
            Some(pending.version),
        )
    })?;
    if sql.contains('\0') {
        return Err(MigrationError::new(
            CODE_FAILED,
            format!(
                "Migration {} for connection {connection} contains a NUL byte.",
                pending.name
            ),
            Some(pending.name.to_owned()),
            Some(pending.version),
        ));
    }
    // Match WHATWG TextDecoder('utf-8', { fatal: true }): the ledger records the
    // raw-byte SHA-256 including any BOM, while PostgreSQL rejects a leading U+FEFF.
    Ok(sql.strip_prefix('\u{feff}').unwrap_or(sql))
}

fn migration_failed(connection: &str, pending: &PendingMigration<'_>) -> MigrationError {
    MigrationError::new(
        CODE_FAILED,
        format!(
            "Migration {} for connection {connection} failed.",
            pending.name
        ),
        Some(pending.name.to_owned()),
        Some(pending.version),
    )
}

fn finalize_execution(
    connection: &str,
    outcome: Result<MigrationSummary, MigrationError>,
    cleanup_failures: Vec<&'static str>,
) -> Result<MigrationSummary, MigrationError> {
    match outcome {
        Err(mut error) => {
            error.cleanup_failures.extend(cleanup_failures);
            Err(error)
        }
        Ok(summary) if cleanup_failures.is_empty() => Ok(summary),
        Ok(_) => {
            let message = format!(
                "Migration cleanup failed for connection {connection} ({}).",
                cleanup_failures.join(", ")
            );
            let mut error = MigrationError::new(CODE_FAILED, message, None, None);
            error.cleanup_failures = cleanup_failures;
            Err(error)
        }
    }
}

async fn acquire_lock(
    client: &Client,
    connection: &str,
    (lock_key_1, lock_key_2): (i32, i32),
    lock_timeout_ms: u32,
) -> Result<(), MigrationError> {
    let timeout_arg = format!("{lock_timeout_ms}ms");
    client
        .execute(SET_LOCK_TIMEOUT_SQL, &[&timeout_arg])
        .await
        .map_err(|_| {
            MigrationError::new(
                CODE_FAILED,
                format!("Could not acquire the migration lock for connection {connection}."),
                None,
                None,
            )
        })?;

    if let Err(error) = client
        .execute(ADVISORY_LOCK_SQL, &[&lock_key_1, &lock_key_2])
        .await
    {
        let mut lock_error = classify_lock_error(
            connection,
            lock_timeout_ms,
            error.code() == Some(&SqlState::LOCK_NOT_AVAILABLE),
        );
        if client.batch_execute(RESET_LOCK_TIMEOUT_SQL).await.is_err() {
            lock_error.cleanup_failures.push("reset-lock-timeout");
        }
        return Err(lock_error);
    }

    Ok(())
}

async fn release_lock(client: &Client, (lock_key_1, lock_key_2): (i32, i32)) -> bool {
    match client
        .query(ADVISORY_UNLOCK_SQL, &[&lock_key_1, &lock_key_2])
        .await
    {
        Ok(rows) if rows.len() == 1 => matches!(rows[0].try_get::<_, bool>(0), Ok(true)),
        _ => false,
    }
}

async fn check_ledger_exists(client: &Client, connection: &str) -> Result<bool, MigrationError> {
    let rows = client.query(CHECK_LEDGER_SQL, &[]).await.map_err(|_| {
        MigrationError::new(
            CODE_FAILED,
            format!("Could not check the migration ledger for connection {connection}."),
            None,
            None,
        )
    })?;
    let invalid_result = || {
        MigrationError::new(
            CODE_FAILED,
            format!(
                "The migration ledger check for connection {connection} returned an invalid result."
            ),
            None,
            None,
        )
    };
    let [row] = rows.as_slice() else {
        return Err(invalid_result());
    };
    row.try_get::<_, bool>(0).map_err(|_| invalid_result())
}

async fn read_ledger(client: &Client, connection: &str) -> Result<Vec<LedgerRow>, MigrationError> {
    let rows = client.query(READ_LEDGER_SQL, &[]).await.map_err(|_| {
        MigrationError::new(
            CODE_FAILED,
            format!("Could not read the migration ledger for connection {connection}."),
            None,
            None,
        )
    })?;
    rows.iter()
        .map(|row| decode_ledger_row(connection, row))
        .collect()
}

async fn apply_file(
    client: &mut Client,
    connection: &str,
    pending: &PendingMigration<'_>,
    ensure_ledger: bool,
    cleanup_failures: &mut Vec<&'static str>,
) -> Result<(), MigrationError> {
    let sql = decode_migration_sql(connection, pending)?;
    let tx = client
        .transaction()
        .await
        .map_err(|_| migration_failed(connection, pending))?;

    let body_result: Result<(), tokio_postgres::Error> = async {
        if ensure_ledger {
            tx.batch_execute(ENSURE_LEDGER_SQL).await?;
        }
        tx.batch_execute(sql).await?;
        tx.execute(
            INSERT_LEDGER_SQL,
            &[&i32::from(pending.version), &pending.name, &pending.sha256],
        )
        .await?;
        Ok(())
    }
    .await;

    match body_result {
        Ok(()) => tx
            .commit()
            .await
            .map_err(|_| migration_failed(connection, pending)),
        Err(_) => {
            if tx.rollback().await.is_err() {
                cleanup_failures.push("rollback");
            }
            Err(migration_failed(connection, pending))
        }
    }
}

async fn run_locked_migrations(
    client: &mut Client,
    connection: &str,
    by_version: &BTreeMap<u16, &MigrationFile>,
    cleanup_failures: &mut Vec<&'static str>,
) -> Result<MigrationSummary, MigrationError> {
    client
        .batch_execute(RESET_LOCK_TIMEOUT_SQL)
        .await
        .map_err(|_| {
            MigrationError::new(
                CODE_FAILED,
                format!("Could not reset the migration lock timeout for connection {connection}."),
                None,
                None,
            )
        })?;

    let mut ledger_exists = check_ledger_exists(client, connection).await?;
    let ledger_rows = if ledger_exists {
        read_ledger(client, connection).await?
    } else {
        Vec::new()
    };

    let plan = plan_indexed_migrations(connection, &ledger_rows, by_version)?;
    let mut applied_now = 0usize;

    for pending in &plan.pending {
        apply_file(
            client,
            connection,
            pending,
            !ledger_exists,
            cleanup_failures,
        )
        .await?;
        ledger_exists = true;
        applied_now += 1;
    }

    Ok(MigrationSummary {
        highest_version: plan.highest_version,
        applied_now,
    })
}

/// Apply declared SQL migrations on a dedicated single-session PostgreSQL
/// client under the database-scoped session advisory lock, matching the
/// deployed function host protocol.
async fn execute_migrations(
    client: &mut Client,
    connection: &str,
    by_version: &BTreeMap<u16, &MigrationFile>,
    lock_timeout_ms: u32,
) -> Result<MigrationSummary, MigrationError> {
    if lock_timeout_ms == 0 || lock_timeout_ms > MAX_LOCK_TIMEOUT_MS {
        return Err(MigrationError::new(
            CODE_FAILED,
            format!("Could not acquire the migration lock for connection {connection}."),
            None,
            None,
        ));
    }

    let lock_key = migration_lock_key();
    acquire_lock(client, connection, lock_key, lock_timeout_ms).await?;

    let mut cleanup_failures = Vec::new();
    let outcome =
        run_locked_migrations(client, connection, by_version, &mut cleanup_failures).await;

    if !release_lock(client, lock_key).await {
        cleanup_failures.push("unlock");
    }

    finalize_execution(connection, outcome, cleanup_failures)
}

#[derive(serde::Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct ConnectionCredential {
    user: String,
    password: String,
}

fn read_bounded_file(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, ()> {
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| ())?;
    let file = std::fs::File::from(fd);
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(());
    }
    let capacity = usize::try_from(metadata.len())
        .ok()
        .and_then(|len| len.checked_add(1))
        .ok_or(())?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > limit {
        return Err(());
    }
    Ok(bytes)
}

fn read_connection_credential(path: &Path) -> Result<ConnectionCredential, ()> {
    let raw = read_bounded_file(path, MAX_CREDENTIAL_FILE_BYTES)?;
    let credential: ConnectionCredential = serde_json::from_slice(&raw).map_err(|_| ())?;
    if credential.user.is_empty() || credential.password.is_empty() {
        return Err(());
    }
    Ok(credential)
}

/// Inspect an error's typed cause chain, including errors boxed inside
/// `std::io::Error` (whose `Error::source` delegates to the inner error's
/// `source` and skips the inner error itself).
fn find_source<'a, E: std::error::Error + 'static>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a E> {
    let mut current = Some(error);
    while let Some(source) = current {
        if let Some(found) = source.downcast_ref::<E>() {
            return Some(found);
        }
        if let Some(io_error) = source.downcast_ref::<io::Error>() {
            if let Some(inner) = io_error.get_ref() {
                if let Some(found) = find_source::<E>(inner) {
                    return Some(found);
                }
            }
        }
        current = source.source();
    }
    None
}

fn is_untrusted_tls_error(error: &rustls::Error) -> bool {
    matches!(
        error,
        rustls::Error::InvalidCertificate(_)
            | rustls::Error::NoCertificatesPresented
            | rustls::Error::InvalidCertRevocationList(_)
    )
}

fn is_unreachable_io_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::TimedOut
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::AddrNotAvailable
    )
}

fn classify_connect_error(connection: &str, error: &tokio_postgres::Error) -> MigrationError {
    if let Some(tls_error) = find_source::<rustls::Error>(error) {
        if is_untrusted_tls_error(tls_error) {
            return MigrationError::untrusted_certificate(connection);
        }
    } else if error.as_db_error().is_none()
        && (error.is_closed()
            || find_source::<io::Error>(error).is_some_and(is_unreachable_io_error))
    {
        return MigrationError::unreachable(connection);
    }
    MigrationError::new(
        CODE_FAILED,
        format!("Could not connect to connection {connection} for migrations."),
        None,
        None,
    )
}

struct DriverTask {
    handle: tokio::task::JoinHandle<Result<(), tokio_postgres::Error>>,
}

impl DriverTask {
    fn spawn<F>(connection: F) -> Self
    where
        F: Future<Output = Result<(), tokio_postgres::Error>> + Send + 'static,
    {
        Self {
            handle: tokio::spawn(connection),
        }
    }

    async fn close(mut self, timeout: Duration) -> bool {
        match tokio::time::timeout(timeout, &mut self.handle).await {
            Ok(Ok(Ok(()))) => true,
            Ok(Ok(Err(_)) | Err(_)) => false,
            Err(_) => {
                self.handle.abort();
                let _ = (&mut self.handle).await;
                false
            }
        }
    }
}

impl Drop for DriverTask {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn connect_dev_database(
    connection: &str,
    input: &crate::connections::HostInput,
    timeout: Duration,
) -> Result<(Client, DriverTask), MigrationError> {
    let crate::connections::HostInput::Postgres {
        port,
        database,
        ca_file,
        credential_file,
    } = input
    else {
        return Err(MigrationError::new(
            CODE_FAILED,
            format!("Connection {connection}: migration runner requires a PostgreSQL connection."),
            None,
            None,
        ));
    };
    if *port == 0 || database.is_empty() {
        return Err(MigrationError::new(
            CODE_FAILED,
            format!("Connection {connection}: migration database input is incomplete."),
            None,
            None,
        ));
    }

    let ca_pem = read_bounded_file(ca_file, MAX_CA_BUNDLE_BYTES).map_err(|()| {
        MigrationError::new(
            CODE_FAILED,
            format!(
                "Connection {connection}: could not read the development database certificate authority."
            ),
            None,
            None,
        )
    })?;
    let tls = crate::database::tls_connector(Some(&ca_pem)).map_err(|_| {
        MigrationError::new(
            CODE_FAILED,
            format!(
                "Connection {connection}: could not load the development database certificate authority."
            ),
            None,
            None,
        )
    })?;
    drop(ca_pem);

    let credential = read_connection_credential(credential_file).map_err(|()| {
        MigrationError::new(
            CODE_FAILED,
            format!(
                "Connection {connection}: could not read the development database credentials."
            ),
            None,
            None,
        )
    })?;

    let mut config = Config::new();
    config
        .host(Ipv4Addr::LOCALHOST.to_string())
        .port(*port)
        .dbname(database)
        .user(&credential.user)
        .password(&credential.password)
        .ssl_mode(SslMode::Require)
        .connect_timeout(timeout);
    drop(credential);

    let connected = tokio::time::timeout(timeout, config.connect(tls)).await;
    drop(config);

    match connected {
        Ok(Ok((client, driver))) => Ok((client, DriverTask::spawn(driver))),
        Ok(Err(error)) => Err(classify_connect_error(connection, &error)),
        Err(_) => Err(MigrationError::unreachable(connection)),
    }
}

/// Connect to one disposable development PostgreSQL connection over verified
/// TLS as its non-admin role, apply staged migrations under the session
/// advisory lock, and close and join the connection driver cleanly.
pub(super) async fn run_connection_migrations(
    connection: &str,
    input: &crate::connections::HostInput,
    staged_files: Vec<(String, Vec<u8>)>,
) -> Result<MigrationSummary, MigrationError> {
    let files: Vec<MigrationFile> = staged_files
        .into_iter()
        .map(|(name, bytes)| MigrationFile { name, bytes })
        .collect();
    let by_version = index_files(connection, &files)?;

    let (mut client, driver) = connect_dev_database(connection, input, CONNECT_TIMEOUT).await?;
    let outcome = execute_migrations(
        &mut client,
        connection,
        &by_version,
        DEFAULT_LOCK_TIMEOUT_MS,
    )
    .await;
    drop(client);

    let close_failures = if driver.close(CLOSE_TIMEOUT).await {
        Vec::new()
    } else {
        vec!["close"]
    };
    finalize_execution(connection, outcome, close_failures)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        io::{Read as _, Write as _},
        net::{Ipv4Addr, TcpListener},
        os::unix::fs::symlink,
        path::Path,
        sync::Arc,
        thread,
        time::{Duration, Instant},
    };

    use serde::Deserialize;

    use super::{
        classify_lock_error, connect_dev_database, decode_migration_sql, finalize_execution,
        format_timeout, migration_lock_key, plan_migrations, run_connection_migrations, sha256_hex,
        DriverTask, LedgerRow, MigrationError, MigrationFile, MigrationSummary, PendingMigration,
        CODE_CHANGED, CODE_FAILED, CODE_LOCKED, CODE_MISSING, CODE_OUT_OF_ORDER, CODE_UNREACHABLE,
        CODE_UNTRUSTED_CERTIFICATE, MAX_CA_BUNDLE_BYTES, MAX_CREDENTIAL_FILE_BYTES,
    };

    const SHARED_VECTORS_JSON: &str = include_str!(
        "../../../deploy/examples/business-registration/tests/connection-migrations.json"
    );

    pub(super) const FAULT_VECTOR_IDS: &[&str] = &[
        "first-file-failure-rolls-back-create-table",
        "later-file-failure-keeps-earlier-commit",
        "lock-timeout",
    ];
    const HOST_VECTOR_IDS: &[&str] = &["declaration-removed-with-ledger-rows"];
    const REQUIRED_RUNNER_IDS: &[&str] = &[
        "mixed-changed-beats-out-of-order",
        "mixed-missing-beats-out-of-order",
        "mixed-out-of-order-beats-changed",
        "mixed-out-of-order-beats-missing",
        "lower-gap-below-9999-no-impossible-filename",
        "lower-gap-with-9999-pending-suggests-unused-0004",
        "lower-gap-no-unused-version-through-9999-pending",
        "applied-file-byte-drift-at-9999",
    ];
    const INVALID_LEDGER_VECTOR_IDS: &[&str] = &[
        "invalid-ledger-malformed-name",
        "invalid-ledger-unusable-version",
        "invalid-ledger-duplicate-version",
    ];

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Fixture {
        ledger_vectors: Vec<LedgerVector>,
        invalid_ledger_vectors: Vec<InvalidLedgerVector>,
    }

    #[derive(Deserialize)]
    struct InvalidLedgerVector {
        id: String,
        connection: String,
        ledger: Vec<LedgerRow>,
        files: Vec<VectorFile>,
        expected: InvalidLedgerExpected,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct InvalidLedgerExpected {
        code: String,
        message: String,
        message_excludes: Vec<String>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct LedgerVector {
        pub(super) id: String,
        scope: String,
        pub(super) connection: String,
        declared_migrations: bool,
        initial_state: InitialState,
        files: Vec<VectorFile>,
        pub(super) fault: Option<VectorFault>,
        pub(super) expected: VectorExpected,
    }

    #[derive(Deserialize)]
    struct InitialState {
        ledger: Vec<LedgerRow>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct VectorFile {
        name: String,
        content_utf8: Option<String>,
        bytes_hex: Option<String>,
    }

    #[derive(Deserialize)]
    pub(super) struct VectorFault {
        pub(super) kind: String,
        pub(super) file: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(super) struct VectorExpected {
        outcome: String,
        #[serde(default)]
        applied: Vec<String>,
        #[serde(default)]
        skipped: Vec<String>,
        code: Option<String>,
        file: Option<String>,
        version: Option<u16>,
        #[serde(default)]
        message_includes: Vec<String>,
        #[serde(default)]
        message_excludes: Vec<String>,
        #[cfg(feature = "postgres-test")]
        pub(super) table_exists: bool,
        pub(super) final_ledger: Vec<LedgerRow>,
    }

    fn decode_vector_files(id: &str, files: &[VectorFile]) -> Vec<MigrationFile> {
        files
            .iter()
            .map(|file| {
                let bytes = match (&file.content_utf8, &file.bytes_hex) {
                    (Some(text), None) => text.as_bytes().to_vec(),
                    (None, Some(hex)) => decode_hex(hex, id),
                    _ => panic!("vector {id}: file must set contentUtf8 or bytesHex"),
                };
                MigrationFile {
                    name: file.name.clone(),
                    bytes,
                }
            })
            .collect()
    }

    impl LedgerVector {
        pub(super) fn migration_files(&self) -> Vec<MigrationFile> {
            decode_vector_files(&self.id, &self.files)
        }
    }

    fn decode_hex(encoded: &str, id: &str) -> Vec<u8> {
        let chunks = encoded.as_bytes().chunks_exact(2);
        assert!(
            chunks.remainder().is_empty() && encoded.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "vector {id}: invalid bytesHex"
        );
        chunks
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn shared_fixture() -> Fixture {
        serde_json::from_str::<Fixture>(SHARED_VECTORS_JSON)
            .unwrap_or_else(|_| panic!("shared connection-migrations fixture failed to parse"))
    }

    pub(super) fn shared_ledger_vectors() -> Vec<LedgerVector> {
        shared_fixture().ledger_vectors
    }

    fn assert_runner_success(vector: &LedgerVector) {
        let files = vector.migration_files();
        let plan = plan_migrations(&vector.connection, &vector.initial_state.ledger, &files)
            .unwrap_or_else(|_| panic!("vector {}: expected ledger check to succeed", vector.id));

        assert!(
            plan.pending.iter().map(|entry| entry.name).eq(vector
                .expected
                .applied
                .iter()
                .map(String::as_str))
                && plan.skipped == vector.expected.skipped,
            "vector {}: applied/skipped migration order mismatch",
            vector.id
        );

        let actual_final = vector
            .initial_state
            .ledger
            .iter()
            .map(|row| (row.version, row.name.as_str(), row.sha256.as_str()))
            .chain(
                plan.pending
                    .iter()
                    .map(|entry| (entry.version, entry.name, entry.sha256.as_str())),
            );
        let expected_final = vector
            .expected
            .final_ledger
            .iter()
            .map(|row| (row.version, row.name.as_str(), row.sha256.as_str()));
        assert!(
            actual_final.eq(expected_final),
            "vector {}: final ledger version/name/sha256 mismatch",
            vector.id
        );
    }

    fn expect_refusal(
        connection: &str,
        ledger: &[LedgerRow],
        files: &[MigrationFile],
        context: &str,
    ) -> MigrationError {
        match plan_migrations(connection, ledger, files) {
            Ok(_) => panic!("{context}: expected ledger check refusal"),
            Err(error) => error,
        }
    }

    pub(super) fn assert_error_matches_vector(vector: &LedgerVector, error: &MigrationError) {
        let expected_code = vector
            .expected
            .code
            .as_deref()
            .unwrap_or_else(|| panic!("vector {}: missing expected refusal code", vector.id));
        assert!(
            (error.code, error.version, error.file.as_deref())
                == (
                    expected_code,
                    vector.expected.version,
                    vector.expected.file.as_deref()
                ),
            "vector {}: refusal code/version/file mismatch",
            vector.id
        );
        assert!(
            !vector.expected.message_includes.is_empty()
                && !vector.expected.message_excludes.is_empty(),
            "vector {}: refusal vector missing message assertions",
            vector.id
        );

        for (index, snippet) in vector.expected.message_includes.iter().enumerate() {
            assert!(
                error.message.contains(snippet.as_str()),
                "vector {}: refusal message missing expected fragment #{index}",
                vector.id
            );
        }
        for (index, forbidden) in vector.expected.message_excludes.iter().enumerate() {
            assert!(
                !error.message.contains(forbidden.as_str())
                    && !error.code.contains(forbidden.as_str())
                    && error
                        .file
                        .as_deref()
                        .is_none_or(|file| !file.contains(forbidden.as_str())),
                "vector {}: refusal contained excluded fragment #{index}",
                vector.id
            );
        }
    }

    fn assert_runner_refusal(vector: &LedgerVector) {
        let files = vector.migration_files();
        let error = expect_refusal(
            &vector.connection,
            &vector.initial_state.ledger,
            &files,
            &format!("vector {}", vector.id),
        );
        assert_error_matches_vector(vector, &error);
    }

    #[test]
    fn shared_ledger_vectors_cover_all_runner_cases_without_omissions() {
        let vectors = shared_ledger_vectors();
        let mut seen_ids = BTreeSet::new();
        let mut executed_ids = BTreeSet::new();
        let mut fault_ids = BTreeSet::new();
        let mut host_ids = BTreeSet::new();
        let (mut ok_count, mut refusal_count, mut raw_hex_ok_count) = (0usize, 0usize, 0usize);

        for vector in &vectors {
            assert!(
                seen_ids.insert(vector.id.as_str()) && !vector.connection.is_empty(),
                "vector {}: duplicate id or empty connection",
                vector.id
            );
            match (vector.scope.as_str(), &vector.fault) {
                ("runner", None) => {
                    assert!(
                        vector.declared_migrations,
                        "vector {}: runner vector must declare migrations",
                        vector.id
                    );
                    match vector.expected.outcome.as_str() {
                        "ok" => {
                            assert_runner_success(vector);
                            ok_count += 1;
                            if vector.files.iter().any(|file| file.bytes_hex.is_some()) {
                                raw_hex_ok_count += 1;
                            }
                        }
                        "error" => {
                            assert_runner_refusal(vector);
                            refusal_count += 1;
                        }
                        _ => panic!("vector {}: unexpected runner outcome", vector.id),
                    }
                    executed_ids.insert(vector.id.as_str());
                }
                ("runner", Some(fault)) => {
                    let valid_fault = match fault.kind.as_str() {
                        "sql-error" => fault
                            .file
                            .as_deref()
                            .is_some_and(|target| vector.files.iter().any(|f| f.name == target)),
                        "lock-timeout" => fault.file.is_none(),
                        _ => false,
                    };
                    assert!(
                        vector.declared_migrations
                            && vector.expected.outcome == "error"
                            && vector.expected.code.is_some()
                            && valid_fault,
                        "vector {}: invalid fault vector shape",
                        vector.id
                    );
                    let _ = vector.migration_files();
                    fault_ids.insert(vector.id.as_str());
                }
                ("host", None) => {
                    assert!(
                        !vector.declared_migrations && vector.expected.outcome == "host-skip",
                        "vector {}: invalid host-skip vector shape",
                        vector.id
                    );
                    host_ids.insert(vector.id.as_str());
                }
                _ => panic!("vector {}: unexpected vector scope or fault", vector.id),
            }
        }

        assert!(
            ok_count >= 8
                && refusal_count >= 16
                && raw_hex_ok_count >= 2
                && REQUIRED_RUNNER_IDS
                    .iter()
                    .all(|id| executed_ids.contains(id)),
            "shared ledgerVectors missing required runner coverage"
        );
        assert!(
            fault_ids == FAULT_VECTOR_IDS.iter().copied().collect::<BTreeSet<_>>()
                && host_ids == HOST_VECTOR_IDS.iter().copied().collect::<BTreeSet<_>>()
                && executed_ids.len() + fault_ids.len() + host_ids.len() == vectors.len(),
            "shared ledgerVectors accounting mismatch"
        );
    }

    fn migration_file(name: &str, bytes: &[u8]) -> MigrationFile {
        MigrationFile {
            name: name.to_owned(),
            bytes: bytes.to_vec(),
        }
    }

    fn ledger_row(version: u16, name: &str, sha256: String) -> LedgerRow {
        LedgerRow {
            version,
            name: name.to_owned(),
            sha256,
        }
    }

    #[test]
    fn pending_migrations_borrow_exact_raw_bytes_without_copy() {
        let raw_bom_crlf = b"\xef\xbb\xbfCREATE TABLE raw_items (id int primary key);\r\n";
        let files = vec![migration_file("0001_raw.sql", raw_bom_crlf)];

        let plan = plan_migrations("ledger", &[], &files).unwrap_or_else(|_| panic!("plan failed"));
        assert_eq!(plan.pending.len(), 1);
        assert!(plan.skipped.is_empty());
        assert_eq!(plan.pending[0].bytes, raw_bom_crlf);
        assert!(std::ptr::eq(
            plan.pending[0].bytes.as_ptr(),
            files[0].bytes.as_ptr()
        ));
        assert_eq!(
            plan.pending[0].sha256,
            "5eb919ba633e5eec2333a879e85d891e897253aeb15836788a9a2c1e260ad9c5"
        );
    }

    fn assert_invalid_ledger_refusal<S: AsRef<str>>(
        connection: &str,
        ledger: &[LedgerRow],
        files: &[MigrationFile],
        expected_message: &str,
        forbidden: &[S],
        context: &str,
    ) {
        let error = expect_refusal(connection, ledger, files, context);
        assert!(
            error.code == "migrations.failed" && error.file.is_none() && error.version.is_none(),
            "{context}: expected migrations.failed without file or version metadata"
        );
        assert!(
            error.message == expected_message,
            "{context}: invalid-ledger refusal message mismatch"
        );
        assert!(
            !forbidden.is_empty(),
            "{context}: invalid ledger case must assert forbidden substrings"
        );
        for (index, item) in forbidden.iter().enumerate() {
            let needle = item.as_ref();
            assert!(
                !needle.is_empty()
                    && !error.message.contains(needle)
                    && !error.code.contains(needle),
                "{context}: refusal contained forbidden fragment #{index}"
            );
        }
        for (index, row) in ledger.iter().enumerate() {
            assert!(
                (row.name.is_empty() || !error.message.contains(row.name.as_str()))
                    && (row.sha256.is_empty() || !error.message.contains(row.sha256.as_str())),
                "{context}: refusal message leaked ledger row #{index} value"
            );
        }
    }

    #[test]
    fn shared_invalid_ledger_vectors_refuse_before_comparison() {
        let vectors = shared_fixture().invalid_ledger_vectors;
        let mut seen_ids = BTreeSet::new();

        for vector in &vectors {
            assert!(
                seen_ids.insert(vector.id.as_str())
                    && !vector.connection.is_empty()
                    && !vector.ledger.is_empty()
                    && vector.expected.code == "migrations.failed",
                "invalid vector {}: duplicate id or invalid vector shape",
                vector.id
            );
            let files = decode_vector_files(&vector.id, &vector.files);
            assert_invalid_ledger_refusal(
                &vector.connection,
                &vector.ledger,
                &files,
                &vector.expected.message,
                vector.expected.message_excludes.as_slice(),
                &format!("invalid vector {}", vector.id),
            );
        }

        assert!(
            seen_ids
                == INVALID_LEDGER_VECTOR_IDS
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>(),
            "shared invalidLedgerVectors accounting mismatch"
        );
    }

    #[test]
    fn invalid_ledger_rows_refuse_before_comparison() {
        let people_sql: &[u8] = b"CREATE TABLE people (id int primary key);\n";
        let fees_sql: &[u8] = b"CREATE TABLE fees (id int primary key);\n";
        let audit_sql: &[u8] = b"CREATE TABLE audit_entries (id int primary key);\n";
        let people_digest = sha256_hex(people_sql);
        let people_digest_upper = people_digest.to_ascii_uppercase();
        let audit_digest = sha256_hex(audit_sql);
        let audit_digest_upper = audit_digest.to_ascii_uppercase();
        let short_hex_digest = "a".repeat(63);
        let non_hex_digest = format!("{short_hex_digest}g");
        assert!(
            non_hex_digest.len() == 64,
            "invalid ledger case malformed-digest-non-hex: expected 64-byte digest"
        );

        type RowInput<'a> = (u16, &'a str, &'a str);
        type FileInput<'a> = (&'a str, &'a [u8]);
        type InvalidCase<'a> = (
            &'a str,
            &'a [RowInput<'a>],
            &'a [FileInput<'a>],
            u16,
            &'a [&'a str],
        );

        let cases: &[InvalidCase<'_>] = &[
            (
                "malformed-digest-uppercase",
                &[(1, "0001_people.sql", people_digest_upper.as_str())],
                &[("0001_people.sql", people_sql)],
                1,
                &["0001_people.sql", people_digest_upper.as_str(), "differs"],
            ),
            (
                "malformed-digest-non-hex",
                &[(2, "0002_fees.sql", non_hex_digest.as_str())],
                &[("0002_fees.sql", fees_sql)],
                2,
                &["0002_fees.sql", non_hex_digest.as_str(), "differs"],
            ),
            (
                "malformed-digest-wrong-length-version-zero",
                &[(0, "0000_bootstrap.sql", short_hex_digest.as_str())],
                &[("0000_bootstrap.sql", people_sql)],
                0,
                &["0000_bootstrap.sql", short_hex_digest.as_str(), "differs"],
            ),
            (
                "mismatched-name-and-version",
                &[(2, "0003_audit.sql", audit_digest.as_str())],
                &[("0002_fees.sql", fees_sql), ("0003_audit.sql", audit_sql)],
                2,
                &[
                    "0003_audit.sql",
                    "0002_fees.sql",
                    audit_digest.as_str(),
                    "0003",
                ],
            ),
            (
                "malformed-higher-name-beats-lower-missing",
                &[
                    (1, "0001_people.sql", people_digest.as_str()),
                    (3, "bad-higher-row-canary", audit_digest.as_str()),
                ],
                &[("0002_fees.sql", fees_sql)],
                3,
                &[
                    "0001_people.sql",
                    "0002_fees.sql",
                    "bad-higher-row-canary",
                    "0001",
                    "not in the bundle",
                ],
            ),
            (
                "malformed-higher-digest-beats-lower-missing",
                &[
                    (1, "0001_people.sql", people_digest.as_str()),
                    (3, "0003_audit.sql", audit_digest_upper.as_str()),
                ],
                &[("0002_fees.sql", fees_sql)],
                3,
                &[
                    "0001_people.sql",
                    "0002_fees.sql",
                    "0003_audit.sql",
                    audit_digest_upper.as_str(),
                    "0001",
                    "not in the bundle",
                ],
            ),
        ];

        for &(id, rows, files, version, forbidden) in cases {
            let ledger: Vec<LedgerRow> = rows
                .iter()
                .map(|&(v, name, digest)| ledger_row(v, name, digest.to_owned()))
                .collect();
            let files: Vec<MigrationFile> = files
                .iter()
                .map(|&(name, bytes)| migration_file(name, bytes))
                .collect();
            let expected_message = format!(
                "The migration ledger for connection ledger contains an invalid entry at version {version:04}."
            );
            assert_invalid_ledger_refusal(
                "ledger",
                &ledger,
                &files,
                &expected_message,
                forbidden,
                &format!("invalid ledger case {id}"),
            );
        }
    }

    #[test]
    fn unvalidated_ledger_filename_is_never_reported_in_missing_or_rename() {
        let files = vec![migration_file(
            "0002_fees.sql",
            b"CREATE TABLE fees (id int);\n",
        )];
        let zero_digest = "0".repeat(64);
        assert_invalid_ledger_refusal(
            "ledger",
            &[ledger_row(
                1,
                "SELECT secret_token FROM credentials;",
                zero_digest.clone(),
            )],
            &files,
            "The migration ledger for connection ledger contains an invalid entry at version 0001.",
            &["secret_token", "0002_fees.sql"],
            "missing with unsafe ledger name",
        );
        assert_invalid_ledger_refusal(
            "ledger",
            &[ledger_row(2, "0099_other.sql", zero_digest)],
            &files,
            "The migration ledger for connection ledger contains an invalid entry at version 0002.",
            &["0099_other.sql", "0002_fees.sql"],
            "rename with mismatched version prefix",
        );
    }

    #[test]
    fn version_zero_ledger_row_is_accepted_as_applied() {
        let boot_sql = b"CREATE TABLE boot (id int primary key);\n";
        let people_sql = b"CREATE TABLE people (id int primary key);\n";
        let ledger = vec![ledger_row(0, "0000_bootstrap.sql", sha256_hex(boot_sql))];
        let files = vec![
            migration_file("0000_bootstrap.sql", boot_sql),
            migration_file("0001_people.sql", people_sql),
        ];

        let plan = plan_migrations("ledger", &ledger, &files)
            .unwrap_or_else(|_| panic!("valid version 0000 ledger row should succeed"));
        assert_eq!(plan.skipped, vec!["0000_bootstrap.sql"]);
        assert_eq!(plan.pending.len(), 1);
        assert_eq!(plan.pending[0].version, 1);
        assert_eq!(plan.pending[0].name, "0001_people.sql");
    }

    #[test]
    fn out_of_order_skips_multiple_pending_versions_and_supports_version_zero() {
        let ledger = vec![ledger_row(3, "0003_old.sql", sha256_hex(b"SELECT 3;\n"))];
        let files = vec![
            migration_file("0000_early.sql", b"SELECT 0;\n"),
            migration_file("0003_old.sql", b"SELECT 3;\n"),
            migration_file("0004_other.sql", b"SELECT 4;\n"),
            migration_file("0005_extra.sql", b"SELECT 5;\n"),
        ];

        let error = expect_refusal(
            "ledger",
            &ledger,
            &files,
            "out-of-order with multiple collisions",
        );
        assert_eq!(error.code, "migrations.out-of-order");
        assert_eq!(error.version, Some(0));
        assert_eq!(error.file.as_deref(), Some("0000_early.sql"));
        assert!(error
            .message
            .contains("Renumber it above 0003, for example 0006_early.sql."));
        assert!(!error.message.contains("0004"));
        assert!(!error.message.contains("0005"));
    }

    #[test]
    fn invalid_or_duplicate_inventory_fails_without_echoing_unsafe_name() {
        let invalid = expect_refusal(
            "ledger",
            &[],
            &[migration_file("../escape.sql", b"SELECT 1;\n")],
            "invalid inventory name",
        );
        assert_eq!(invalid.code, "migrations.failed");
        assert_eq!(invalid.file, None);
        assert_eq!(invalid.version, None);
        assert!(!invalid.message.contains("escape.sql"));

        let duplicate = expect_refusal(
            "ledger",
            &[],
            &[
                migration_file("0001_first.sql", b"SELECT 1;\n"),
                migration_file("0001_second.sql", b"SELECT 2;\n"),
            ],
            "duplicate inventory version",
        );
        assert_eq!(duplicate.code, "migrations.failed");
        assert_eq!(duplicate.file, None);
        assert_eq!(duplicate.version, Some(1));
        assert!(duplicate.message.contains("duplicate version 0001"));
    }

    #[test]
    fn advisory_lock_key_matches_deployed_domain_hash() {
        use sha2::{Digest, Sha256};

        let digest = Sha256::digest(b"registry-functions:migrations");
        let expected = (
            i32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]),
            i32::from_be_bytes([digest[4], digest[5], digest[6], digest[7]]),
        );
        assert_eq!(migration_lock_key(), expected);
    }

    #[test]
    fn lock_timeout_formatting_and_error_classification_match_protocol() {
        assert_eq!(format_timeout(60_000), "60s");
        assert_eq!(format_timeout(5_000), "5s");
        assert_eq!(format_timeout(50), "50ms");
        assert_eq!(format_timeout(1_500), "1500ms");

        let locked = classify_lock_error("ledger", 60_000, true);
        assert_eq!(locked.code, CODE_LOCKED);
        assert_eq!(locked.file, None);
        assert_eq!(locked.version, None);
        assert_eq!(
            locked.message,
            "Could not acquire the migration lock for connection ledger within 60s."
        );

        let other = classify_lock_error("ledger", 60_000, false);
        assert_eq!(other.code, CODE_FAILED);
        assert_eq!(other.file, None);
        assert_eq!(other.version, None);
        assert_eq!(
            other.message,
            "Could not acquire the migration lock for connection ledger."
        );
    }

    #[test]
    fn decode_migration_sql_strips_leading_bom_and_refuses_invalid_utf8_or_nul() {
        let bom_crlf = b"\xef\xbb\xbfCREATE TABLE raw_items (id int primary key);\r\n";
        let pending_bom = PendingMigration {
            version: 1,
            name: "0001_raw.sql",
            sha256: sha256_hex(bom_crlf),
            bytes: bom_crlf,
        };
        assert_eq!(
            decode_migration_sql("ledger", &pending_bom).unwrap(),
            "CREATE TABLE raw_items (id int primary key);\r\n"
        );

        let bad_utf8 = PendingMigration {
            version: 2,
            name: "0002_bad_utf8.sql",
            sha256: sha256_hex(&[0xff, 0xfe, 0x00]),
            bytes: &[0xff, 0xfe, 0x00],
        };
        let utf8_err = decode_migration_sql("ledger", &bad_utf8).unwrap_err();
        assert_eq!(utf8_err.code, CODE_FAILED);
        assert_eq!(utf8_err.file.as_deref(), Some("0002_bad_utf8.sql"));
        assert_eq!(utf8_err.version, Some(2));
        assert_eq!(
            utf8_err.message,
            "Migration 0002_bad_utf8.sql for connection ledger is not valid UTF-8."
        );

        let nul_bytes = b"SELECT 1;\0DROP TABLE users;";
        let with_nul = PendingMigration {
            version: 3,
            name: "0003_nul.sql",
            sha256: sha256_hex(nul_bytes),
            bytes: nul_bytes,
        };
        let nul_err = decode_migration_sql("ledger", &with_nul).unwrap_err();
        assert_eq!(nul_err.code, CODE_FAILED);
        assert_eq!(nul_err.file.as_deref(), Some("0003_nul.sql"));
        assert_eq!(nul_err.version, Some(3));
        assert_eq!(
            nul_err.message,
            "Migration 0003_nul.sql for connection ledger contains a NUL byte."
        );
        assert!(!nul_err.message.contains("SELECT 1") && !nul_err.message.contains("DROP TABLE"));
    }

    #[test]
    fn finalize_execution_preserves_primary_error_and_fails_visibly_on_cleanup_error() {
        let summary = MigrationSummary {
            highest_version: Some(4),
            applied_now: 1,
        };
        assert_eq!(
            finalize_execution("ledger", Ok(summary.clone()), Vec::new()).unwrap(),
            summary
        );
        assert_eq!(
            summary.log_line("ledger"),
            "Connection ledger: migrations at version 0004, 1 applied now."
        );
        assert_eq!(
            MigrationSummary {
                highest_version: None,
                applied_now: 0,
            }
            .log_line("ledger"),
            "Connection ledger: migrations at version none, 0 applied now."
        );

        let cleanup_err = finalize_execution("ledger", Ok(summary), vec!["unlock"]).unwrap_err();
        assert_eq!(cleanup_err.code, CODE_FAILED);
        assert_eq!(cleanup_err.file, None);
        assert_eq!(cleanup_err.version, None);
        assert_eq!(cleanup_err.cleanup_failures, vec!["unlock"]);
        assert_eq!(
            cleanup_err.message,
            "Migration cleanup failed for connection ledger (unlock)."
        );

        let primary = MigrationError::new(
            CODE_CHANGED,
            "Connection ledger: migration 0001_people.sql differs.".to_owned(),
            Some("0001_people.sql".to_owned()),
            Some(1),
        );
        let preserved =
            finalize_execution("ledger", Err(primary), vec!["rollback", "unlock"]).unwrap_err();
        assert_eq!(preserved.code, CODE_CHANGED);
        assert_eq!(preserved.file.as_deref(), Some("0001_people.sql"));
        assert_eq!(preserved.version, Some(1));
        assert_eq!(preserved.cleanup_failures, vec!["rollback", "unlock"]);
        assert_eq!(
            preserved.message,
            "Connection ledger: migration 0001_people.sql differs."
        );
    }

    #[test]
    fn plan_highest_version_tracks_declared_inventory() {
        let empty = plan_migrations("ledger", &[], &[]).unwrap();
        assert_eq!(empty.highest_version, None);

        let boot = b"SELECT 0;\n";
        let people = b"SELECT 1;\n";
        let ledger = vec![ledger_row(0, "0000_bootstrap.sql", sha256_hex(boot))];
        let files = vec![
            migration_file("0000_bootstrap.sql", boot),
            migration_file("0004_people.sql", people),
        ];
        let plan = plan_migrations("ledger", &ledger, &files).unwrap();
        assert_eq!(plan.highest_version, Some(4));
        assert_eq!(plan.pending.len(), 1);
    }

    fn assert_supervisor_envelope(
        error: MigrationError,
        code: &str,
        plain_message: &str,
        class: &str,
        exit: u8,
        kept_logs: Option<&Path>,
    ) -> String {
        assert_eq!(error.code, code);
        assert_eq!(error.message, plain_message);
        let migration_message = format!("{plain_message} ({code})");
        let supervisor_report = serde_json::json!({
            "schema_version": "registry.rstack.error.v1",
            "status": "refused",
            "error": {"class": class, "message": migration_message},
        });
        let supervisor = error.into_supervisor_error();
        assert_eq!(
            crate::error_report(&supervisor),
            (supervisor_report.clone(), exit)
        );

        let mut wire = Vec::new();
        crate::reply(&mut wire, &crate::WorkerReply::failed(&supervisor)).unwrap();
        let crate::WorkerReply::Failed { error, operational } =
            serde_json::from_slice(&wire).unwrap()
        else {
            panic!("migration failure must serialize as WorkerReply::Failed");
        };
        assert_eq!(operational, class == "operational");
        let restored = crate::restore_failure(error, operational);
        let noted = crate::note_kept_logs(restored, kept_logs.map(Path::to_path_buf));
        let (report, wire_exit) = crate::error_report(&noted);
        assert_eq!(wire_exit, exit);

        let expected_suffix = kept_logs.map(|path| format!("; logs kept at {}", path.display()));
        let expected_report = match &expected_suffix {
            Some(suffix) => serde_json::json!({
                "schema_version": "registry.rstack.error.v1",
                "status": "refused",
                "error": {"class": class, "message": format!("{migration_message}{suffix}")},
            }),
            None => supervisor_report,
        };
        assert_eq!(report, expected_report);

        let message = report["error"]["message"].as_str().unwrap();
        let through_code = match &expected_suffix {
            Some(suffix) => {
                assert_eq!(message.matches("; logs kept at ").count(), 1);
                message
                    .strip_suffix(suffix.as_str())
                    .expect("migration error must carry only the exact kept-logs suffix")
            }
            None => {
                assert!(!message.contains("; logs kept at "));
                message
            }
        };
        let token = format!("({code})");
        assert!(
            through_code.ends_with(&format!(" {token}"))
                && through_code.matches(&token).count() == 1
                && message.matches(&token).count() == 1
        );
        through_code.to_owned()
    }

    fn assert_dev_connection_failure_with_logs(
        error: MigrationError,
        connection: &str,
        code: &str,
        plain_message: &str,
        kept_logs: Option<&Path>,
    ) {
        assert!(
            error.file.is_none() && error.version.is_none() && error.cleanup_failures.is_empty()
        );
        let through_code =
            assert_supervisor_envelope(error, code, plain_message, "operational", 3, kept_logs);
        let lower = through_code.to_ascii_lowercase();
        assert!(
            through_code.contains(connection)
                && !["cabundleref", "cabundlekey", "relay"]
                    .iter()
                    .any(|&word| lower.contains(word))
                && !through_code.contains('/')
                && !through_code.contains('\\')
                && !through_code.bytes().any(|b| b.is_ascii_digit())
        );
    }

    fn assert_dev_connection_failure(
        error: MigrationError,
        connection: &str,
        code: &str,
        plain_message: &str,
    ) {
        assert_dev_connection_failure_with_logs(error, connection, code, plain_message, None);
    }

    #[test]
    fn development_untrusted_certificate_maps_to_operational_envelope() {
        assert_dev_connection_failure(
            MigrationError::untrusted_certificate("ledger"),
            "ledger",
            "migrations.untrusted-certificate",
            "Connection ledger: the development database certificate did not verify against this run's own certificate authority. This is a fault in the run, not in the project. Run rstack dev start again.",
        );
    }

    #[test]
    fn development_unreachable_maps_to_operational_envelope() {
        assert_dev_connection_failure(
            MigrationError::unreachable("billing"),
            "billing",
            "migrations.unreachable",
            "Connection billing: rstack dev could not reach the development database for this connection. Check that Docker is running and that the run's database container has not stopped, then run rstack dev start again.",
        );
    }

    #[test]
    fn migration_failure_with_kept_logs_keeps_code_suffix_and_operational_class() {
        let kept_logs = crate::failed_logs_dir(Path::new("/kept"), "run-5432");
        assert_dev_connection_failure_with_logs(
            MigrationError::untrusted_certificate("ledger"),
            "ledger",
            CODE_UNTRUSTED_CERTIFICATE,
            "Connection ledger: the development database certificate did not verify against this run's own certificate authority. This is a fault in the run, not in the project. Run rstack dev start again.",
            Some(&kept_logs),
        );
    }

    #[test]
    fn migration_errors_map_domain_and_locked_codes_to_supervisor_envelope() {
        for (code, class, exit) in [
            (CODE_OUT_OF_ORDER, "domain", 1),
            (CODE_MISSING, "domain", 1),
            (CODE_CHANGED, "domain", 1),
            (CODE_FAILED, "domain", 1),
            (CODE_LOCKED, "operational", 3),
        ] {
            let plain = "Connection ledger: migration refusal.";
            let error = MigrationError::new(code, plain.to_owned(), None, None);
            assert_supervisor_envelope(error, code, plain, class, exit, None);
        }
    }

    struct TestCertChain {
        ca_pem: Vec<u8>,
        server_config: Arc<rustls::ServerConfig>,
    }

    fn test_tls_server_cert(sans: Vec<String>) -> TestCertChain {
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "rstack dev test CA");
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            ca.der().as_ref(),
        );
        let mut ca_pem = Vec::from(&b"-----BEGIN CERTIFICATE-----\n"[..]);
        for chunk in encoded.as_bytes().chunks(64) {
            ca_pem.extend_from_slice(chunk);
            ca_pem.push(b'\n');
        }
        ca_pem.extend_from_slice(b"-----END CERTIFICATE-----\n");

        let server_key = rcgen::KeyPair::generate().unwrap();
        let mut server_params = rcgen::CertificateParams::new(sans).unwrap();
        server_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "rstack dev test server");
        server_params.use_authority_key_identifier_extension = true;
        server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let server_cert = server_params
            .signed_by(
                &server_key,
                &rcgen::Issuer::from_params(&ca_params, &ca_key),
            )
            .unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(
                    server_cert.der().to_vec(),
                )],
                rustls::pki_types::PrivateKeyDer::try_from(server_key.serialize_der()).unwrap(),
            )
            .unwrap();

        TestCertChain {
            ca_pem,
            server_config: Arc::new(server_config),
        }
    }

    fn write_dev_host_input(
        dir: &Path,
        port: u16,
        ca_pem: &[u8],
        credential_bytes: &[u8],
    ) -> crate::connections::HostInput {
        let ca_file = dir.join("postgres-ca.crt");
        let credential_file = dir.join("connection-ledger");
        crate::write_private(&ca_file, ca_pem).unwrap();
        crate::write_private(&credential_file, credential_bytes).unwrap();
        crate::connections::HostInput::Postgres {
            port,
            database: "db_canary_migrations".to_owned(),
            ca_file,
            credential_file,
        }
    }

    fn spawn_pg_tls_probe_server(
        server_config: Arc<rustls::ServerConfig>,
    ) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let mut ssl_request = [0_u8; 8];
            if stream.read_exact(&mut ssl_request).is_err() {
                return;
            }
            if stream.write_all(b"S").is_err() {
                return;
            }
            let mut conn = rustls::ServerConnection::new(server_config).unwrap();
            let _ = conn.complete_io(&mut stream);
        });
        (port, handle)
    }

    fn runtime_block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn dev_entry_classifies_untrusted_ca_and_wrong_san_via_typed_tls_errors() {
        let dir = tempfile::tempdir().unwrap();
        let cred = br#"{"user":"rw_canary_user","password":"super_secret_canary_pw"}"#;
        let server_chain = test_tls_server_cert(vec![Ipv4Addr::LOCALHOST.to_string()]);
        let other_ca = test_tls_server_cert(vec![Ipv4Addr::LOCALHOST.to_string()]).ca_pem;

        let (port, handle) = spawn_pg_tls_probe_server(server_chain.server_config);
        let input = write_dev_host_input(dir.path(), port, &other_ca, cred);
        let err = runtime_block_on(run_connection_migrations("ledger", &input, Vec::new()))
            .expect_err("untrusted CA must be refused");
        handle.join().unwrap();
        assert_dev_connection_failure(
            err,
            "ledger",
            CODE_UNTRUSTED_CERTIFICATE,
            "Connection ledger: the development database certificate did not verify against this run's own certificate authority. This is a fault in the run, not in the project. Run rstack dev start again.",
        );

        let wrong_san_chain = test_tls_server_cert(vec!["wrong.example".to_owned()]);
        let (port, handle) = spawn_pg_tls_probe_server(wrong_san_chain.server_config);
        let input = write_dev_host_input(dir.path(), port, &wrong_san_chain.ca_pem, cred);
        let err = runtime_block_on(run_connection_migrations("ledger", &input, Vec::new()))
            .expect_err("wrong IP SAN must be refused");
        handle.join().unwrap();
        assert_dev_connection_failure(
            err,
            "ledger",
            CODE_UNTRUSTED_CERTIFICATE,
            "Connection ledger: the development database certificate did not verify against this run's own certificate authority. This is a fault in the run, not in the project. Run rstack dev start again.",
        );
    }

    #[test]
    fn dev_entry_refuses_plaintext_ssl_rejection_as_failed_not_untrusted_or_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let chain = test_tls_server_cert(vec![Ipv4Addr::LOCALHOST.to_string()]);
        let cred = br#"{"user":"rw_canary_user","password":"super_secret_canary_pw"}"#;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut ssl_request = [0_u8; 8];
            let _ = stream.read_exact(&mut ssl_request);
            let _ = stream.write_all(b"N");
        });

        let input = write_dev_host_input(dir.path(), port, &chain.ca_pem, cred);
        let err = runtime_block_on(run_connection_migrations("ledger", &input, Vec::new()))
            .expect_err("server refusing TLS must fail");
        handle.join().unwrap();

        assert_eq!(err.code, CODE_FAILED);
        assert!(err.file.is_none() && err.version.is_none() && err.cleanup_failures.is_empty());
        assert_eq!(
            err.message,
            "Could not connect to connection ledger for migrations."
        );
        for forbidden in [
            "rw_canary_user",
            "super_secret_canary_pw",
            "db_canary_migrations",
            "server does not support TLS",
            &port.to_string(),
        ] {
            assert!(!err.message.contains(forbidden));
        }
    }

    #[test]
    fn dev_entry_classifies_closed_stalled_and_dropped_endpoints_as_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let chain = test_tls_server_cert(vec![Ipv4Addr::LOCALHOST.to_string()]);
        let cred = br#"{"user":"rw_canary_user","password":"super_secret_canary_pw"}"#;

        // 1. Closed loopback port returns unreachable promptly.
        let closed_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let input = write_dev_host_input(dir.path(), closed_port, &chain.ca_pem, cred);
        let started = Instant::now();
        let err = runtime_block_on(run_connection_migrations("billing", &input, Vec::new()))
            .expect_err("closed port must be unreachable");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_dev_connection_failure(
            err,
            "billing",
            CODE_UNREACHABLE,
            "Connection billing: rstack dev could not reach the development database for this connection. Check that Docker is running and that the run's database container has not stopped, then run rstack dev start again.",
        );

        // 2. Stalled server fails within the connect deadline.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stalled_port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let stalled_handle = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            let _ = done_rx.recv_timeout(Duration::from_secs(5));
        });
        let input = write_dev_host_input(dir.path(), stalled_port, &chain.ca_pem, cred);
        let started = Instant::now();
        let err = runtime_block_on(connect_dev_database(
            "billing",
            &input,
            Duration::from_millis(100),
        ))
        .err()
        .expect("stalled server must time out as unreachable");
        let elapsed = started.elapsed();
        let _ = done_tx.send(());
        stalled_handle.join().unwrap();
        assert!(elapsed < Duration::from_secs(2));
        assert_dev_connection_failure(
            err,
            "billing",
            CODE_UNREACHABLE,
            "Connection billing: rstack dev could not reach the development database for this connection. Check that Docker is running and that the run's database container has not stopped, then run rstack dev start again.",
        );

        // 3. Peer drops connection before answering SSLRequest.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let drop_port = listener.local_addr().unwrap().port();
        let drop_handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            drop(stream);
        });
        let input = write_dev_host_input(dir.path(), drop_port, &chain.ca_pem, cred);
        let err = runtime_block_on(run_connection_migrations("billing", &input, Vec::new()))
            .expect_err("dropped connection must be unreachable");
        drop_handle.join().unwrap();
        assert_dev_connection_failure(
            err,
            "billing",
            CODE_UNREACHABLE,
            "Connection billing: rstack dev could not reach the development database for this connection. Check that Docker is running and that the run's database container has not stopped, then run rstack dev start again.",
        );
    }

    #[test]
    fn dev_entry_validates_inputs_bounds_files_and_staged_inventory_without_leaks() {
        let dir = tempfile::tempdir().unwrap();
        let chain = test_tls_server_cert(vec![Ipv4Addr::LOCALHOST.to_string()]);
        let good_cred = br#"{"user":"rw_canary_user","password":"super_secret_canary_pw"}"#;
        let good_ca_path = dir.path().join("good-ca.crt");
        let good_cred_path = dir.path().join("good-cred");
        crate::write_private(&good_ca_path, &chain.ca_pem).unwrap();
        crate::write_private(&good_cred_path, good_cred).unwrap();

        let assert_clean_failed = |err: MigrationError, forbidden: &[&str]| {
            assert_eq!(err.code, CODE_FAILED);
            assert!(err.file.is_none() && err.cleanup_failures.is_empty());
            let dir_str = dir.path().to_string_lossy();
            for needle in forbidden.iter().copied().chain([
                "rw_canary_user",
                "super_secret_canary_pw",
                dir_str.as_ref(),
            ]) {
                assert!(!needle.is_empty() && !err.message.contains(needle));
            }
        };

        // Staged file validation runs before touching missing files or network.
        let missing_input = crate::connections::HostInput::Postgres {
            port: 1,
            database: "db_canary".to_owned(),
            ca_file: dir.path().join("absent-ca.crt"),
            credential_file: dir.path().join("absent-cred"),
        };
        let bad_name = runtime_block_on(run_connection_migrations(
            "ledger",
            &missing_input,
            vec![("../escape.sql".to_owned(), b"SELECT 1;\n".to_vec())],
        ))
        .expect_err("invalid staged filename must fail before file I/O");
        assert!(bad_name.message.contains("invalid file name"));
        assert_clean_failed(bad_name, &["escape.sql", "absent-ca", "absent-cred"]);

        // Non-Postgres HostInput::Tcp is refused without leaking address.
        let tcp_address: crate::connections::TcpAddress =
            serde_json::from_value(serde_json::json!({"host": "secret.internal", "port": 3270}))
                .unwrap();
        let tcp_err = runtime_block_on(run_connection_migrations(
            "ledger",
            &crate::connections::HostInput::Tcp(tcp_address),
            Vec::new(),
        ))
        .expect_err("TCP host input must be refused");
        assert_clean_failed(tcp_err, &["secret.internal", "3270"]);

        // Port 0 and empty database are refused.
        for (port, database) in [(0, "db_canary"), (5432, "")] {
            let input = crate::connections::HostInput::Postgres {
                port,
                database: database.to_owned(),
                ca_file: good_ca_path.clone(),
                credential_file: good_cred_path.clone(),
            };
            let err = runtime_block_on(run_connection_migrations("ledger", &input, Vec::new()))
                .expect_err("incomplete postgres input must be refused");
            assert_clean_failed(err, &["db_canary"]);
        }

        // CA file failures: missing, symlink, directory, oversized, invalid PEM.
        let ca_symlink = dir.path().join("ca-symlink.crt");
        symlink(&good_ca_path, &ca_symlink).unwrap();
        let ca_oversized = dir.path().join("ca-oversized.crt");
        std::fs::write(&ca_oversized, vec![b'A'; MAX_CA_BUNDLE_BYTES as usize + 1]).unwrap();
        let ca_invalid = dir.path().join("ca-invalid.crt");
        crate::write_private(&ca_invalid, b"not-a-pem-canary").unwrap();
        for ca_file in [
            dir.path().join("missing-ca.crt"),
            ca_symlink,
            dir.path().to_path_buf(),
            ca_oversized,
            ca_invalid,
        ] {
            let input = crate::connections::HostInput::Postgres {
                port: 5432,
                database: "db_canary".to_owned(),
                ca_file,
                credential_file: good_cred_path.clone(),
            };
            let err = runtime_block_on(run_connection_migrations("ledger", &input, Vec::new()))
                .expect_err("invalid CA file must be refused");
            assert_clean_failed(err, &["not-a-pem-canary", "missing-ca", "ca-symlink"]);
        }

        // Credential file failures: missing, symlink, directory, oversized, malformed, unknown field, empty fields.
        let cred_symlink = dir.path().join("cred-symlink");
        symlink(&good_cred_path, &cred_symlink).unwrap();
        let cred_oversized = dir.path().join("cred-oversized");
        std::fs::write(
            &cred_oversized,
            vec![b' '; MAX_CREDENTIAL_FILE_BYTES as usize + 1],
        )
        .unwrap();
        let cred_extra = dir.path().join("cred-extra");
        crate::write_private(
            &cred_extra,
            br#"{"user":"rw_canary_user","password":"super_secret_canary_pw","extra_canary":"x"}"#,
        )
        .unwrap();
        let cred_empty_pw = dir.path().join("cred-empty-pw");
        crate::write_private(
            &cred_empty_pw,
            br#"{"user":"rw_canary_user","password":""}"#,
        )
        .unwrap();
        let cred_empty_user = dir.path().join("cred-empty-user");
        crate::write_private(
            &cred_empty_user,
            br#"{"user":"","password":"super_secret_canary_pw"}"#,
        )
        .unwrap();
        let cred_malformed = dir.path().join("cred-malformed");
        crate::write_private(&cred_malformed, b"{malformed_canary").unwrap();
        for credential_file in [
            dir.path().join("missing-cred"),
            cred_symlink,
            dir.path().to_path_buf(),
            cred_oversized,
            cred_extra,
            cred_empty_pw,
            cred_empty_user,
            cred_malformed,
        ] {
            let input = crate::connections::HostInput::Postgres {
                port: 5432,
                database: "db_canary".to_owned(),
                ca_file: good_ca_path.clone(),
                credential_file,
            };
            let err = runtime_block_on(run_connection_migrations("ledger", &input, Vec::new()))
                .expect_err("invalid credential file must be refused");
            assert_clean_failed(
                err,
                &[
                    "extra_canary",
                    "malformed_canary",
                    "missing-cred",
                    "cred-symlink",
                ],
            );
        }
    }

    #[test]
    fn driver_close_handles_clean_error_cancel_timeout_and_preserves_primary_failure() {
        let chain = test_tls_server_cert(vec![Ipv4Addr::LOCALHOST.to_string()]);
        runtime_block_on(async {
            // 1. Clean exit returns true.
            let ok_driver = DriverTask::spawn(async { Ok(()) });
            assert!(ok_driver.close(Duration::from_secs(1)).await);

            // 2. Driver error returns false without leaking driver error details.
            let closed_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let mut config = tokio_postgres::Config::new();
            config
                .host(Ipv4Addr::LOCALHOST.to_string())
                .port(closed_port)
                .ssl_mode(tokio_postgres::config::SslMode::Require);
            let tls = crate::database::tls_connector(Some(&chain.ca_pem)).unwrap();
            let Err(pg_err) = config.connect(tls).await else {
                panic!("expected closed port connect error");
            };
            let err_driver = DriverTask::spawn(async move { Err(pg_err) });
            assert!(!err_driver.close(Duration::from_secs(1)).await);

            // 3. Aborted/failed driver join returns false without noisy panic output.
            let handle = tokio::spawn(std::future::pending());
            handle.abort();
            let cancelled_driver = DriverTask { handle };
            assert!(!cancelled_driver.close(Duration::from_secs(1)).await);

            // 4. Hung driver is aborted within the close timeout and returns false.
            let started = Instant::now();
            let hung_driver = DriverTask::spawn(std::future::pending());
            assert!(!hung_driver.close(Duration::from_millis(50)).await);
            assert!(started.elapsed() < Duration::from_secs(1));
        });

        // 5. Close failure fails visibly on Ok summary and extends cleanup_failures on Err without hiding primary error.
        let summary = MigrationSummary {
            highest_version: Some(2),
            applied_now: 2,
        };
        let close_only = finalize_execution("ledger", Ok(summary), vec!["close"]).unwrap_err();
        assert_eq!(close_only.code, CODE_FAILED);
        assert_eq!(close_only.cleanup_failures, vec!["close"]);
        assert_eq!(
            close_only.message,
            "Migration cleanup failed for connection ledger (close)."
        );

        let mut primary = MigrationError::new(
            CODE_CHANGED,
            "Connection ledger: migration 0001_people.sql differs.".to_owned(),
            Some("0001_people.sql".to_owned()),
            Some(1),
        );
        primary.cleanup_failures = vec!["rollback", "unlock"];
        let combined = finalize_execution("ledger", Err(primary), vec!["close"]).unwrap_err();
        assert_eq!(combined.code, CODE_CHANGED);
        assert_eq!(combined.file.as_deref(), Some("0001_people.sql"));
        assert_eq!(combined.version, Some(1));
        assert_eq!(
            combined.cleanup_failures,
            vec!["rollback", "unlock", "close"]
        );
        assert_eq!(
            combined.message,
            "Connection ledger: migration 0001_people.sql differs."
        );
    }

    #[test]
    fn driver_close_cancellation_aborts_pending_driver_task() {
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);

        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        runtime_block_on(async {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
            let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();
            let driver = DriverTask::spawn(async move {
                let signal = DropSignal(Some(dropped_tx));
                let _ = started_tx.send(());
                std::future::pending::<()>().await;
                drop(signal);
                Ok(())
            });

            tokio::time::timeout(Duration::from_secs(1), started_rx)
                .await
                .expect("synthetic driver task must start")
                .expect("synthetic driver start signal must send");

            {
                let mut close = std::pin::pin!(driver.close(Duration::from_secs(30)));
                let poll = std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(std::future::Future::poll(close.as_mut(), cx))
                })
                .await;
                assert!(
                    poll.is_pending(),
                    "close future must stay pending while synthetic driver is parked"
                );
            }

            tokio::time::timeout(Duration::from_secs(1), dropped_rx)
                .await
                .expect("cancelling DriverTask::close must abort the pending driver task")
                .expect("aborted driver task must run its drop guard");
        });
    }
}

#[cfg(all(test, feature = "postgres-test"))]
mod postgres_tests {
    use std::{
        collections::BTreeSet,
        net::{Ipv4Addr, TcpListener},
        time::{Duration, Instant},
    };

    use sha2::{Digest, Sha256};
    use tokio_postgres::{Client, Row};

    use crate::database::postgres_tests::{MigrationDb, MigrationHostInput, Server};

    use super::{
        execute_migrations, index_files, run_connection_migrations, sha256_hex,
        tests::{
            assert_error_matches_vector, shared_ledger_vectors, LedgerVector, FAULT_VECTOR_IDS,
        },
        MigrationError, MigrationFile, MigrationSummary,
    };

    const TEST_LOCK_TIMEOUT_MS: u32 = 5_000;
    const SHORT_LOCK_TIMEOUT_MS: u32 = 50;
    const UNREACHABLE_WAIT_BOUND: Duration = Duration::from_secs(5);
    const SQL_ERROR_CANARY: &str = "driver_internal_canary_missing_relation";
    const TRY_LOCK_SQL: &str = "SELECT pg_try_advisory_lock($1::integer, $2::integer)";
    const UNLOCK_SQL: &str = "SELECT pg_advisory_unlock($1::integer, $2::integer)";

    fn js_lock_key() -> (i32, i32) {
        let d = Sha256::digest(b"registry-functions:migrations");
        (
            i32::from_be_bytes([d[0], d[1], d[2], d[3]]),
            i32::from_be_bytes([d[4], d[5], d[6], d[7]]),
        )
    }

    async fn table_exists(client: &Client, regclass: &str) -> bool {
        let sql = "SELECT to_regclass($1::text) IS NOT NULL";
        client.query_one(sql, &[&regclass]).await.unwrap().get(0)
    }

    async fn advisory_bool(client: &Client, sql: &str, (k1, k2): (i32, i32)) -> bool {
        client.query_one(sql, &[&k1, &k2]).await.unwrap().get(0)
    }

    /// Assert ledger presence, exact ledger rows (returning `applied_at` values),
    /// and expected present/absent migration tables.
    async fn assert_db_state(
        client: &Client,
        vector: &LedgerVector,
        present: &[&str],
        absent: &[&str],
        ctx: &str,
    ) -> Vec<String> {
        let has_ledger = table_exists(client, "public.registry_migrations").await;
        assert_eq!(
            has_ledger, vector.expected.table_exists,
            "{ctx}: ledger presence"
        );
        let applied_at = if vector.expected.table_exists {
            let sql = "SELECT version, name, sha256, applied_at::text \
                       FROM public.registry_migrations ORDER BY version ASC";
            let rows = client.query(sql, &[]).await.unwrap();
            let actual: Vec<(i32, &str, &str)> = rows
                .iter()
                .map(|r| (r.get(0), r.get(1), r.get(2)))
                .collect();
            let expected: Vec<(i32, &str, &str)> = vector
                .expected
                .final_ledger
                .iter()
                .map(|r| (i32::from(r.version), r.name.as_str(), r.sha256.as_str()))
                .collect();
            assert!(actual == expected, "{ctx}: ledger rows mismatch");
            let timestamps: Vec<String> = rows.iter().map(|r| r.get(3)).collect();
            assert!(
                timestamps.iter().all(|ts| !ts.is_empty()),
                "{ctx}: empty applied_at"
            );
            timestamps
        } else {
            assert!(vector.expected.final_ledger.is_empty());
            Vec::new()
        };
        for t in present {
            assert!(table_exists(client, t).await, "{ctx}: expected {t}");
        }
        for t in absent {
            assert!(!table_exists(client, t).await, "{ctx}: unexpected {t}");
        }
        applied_at
    }

    async fn assert_lock_released(server: &Server, db: &MigrationDb, ctx: &str) {
        let key = js_lock_key();
        let mut probe = server.connect_migration_db(db).await;
        assert!(
            advisory_bool(probe.client_mut(), TRY_LOCK_SQL, key).await,
            "{ctx}: lock held"
        );
        assert!(
            advisory_bool(probe.client_mut(), UNLOCK_SQL, key).await,
            "{ctx}: unlock failed"
        );
        probe.close().await;
    }

    async fn exec_checked(
        client: &mut Client,
        connection: &str,
        files: &[MigrationFile],
        timeout_ms: u32,
        ctx: &str,
    ) -> Result<(), MigrationError> {
        let get_timeout = "SELECT current_setting('lock_timeout')";
        let before: String = client.query_one(get_timeout, &[]).await.unwrap().get(0);
        let outcome = match index_files(connection, files) {
            Ok(by_version) => execute_migrations(client, connection, &by_version, timeout_ms)
                .await
                .map(|_| ()),
            Err(error) => Err(error),
        };
        let after: String = client.query_one(get_timeout, &[]).await.unwrap().get(0);
        assert_eq!(after, before, "{ctx}: lock_timeout not reset");
        let ready: i32 = client.query_one("SELECT 1", &[]).await.unwrap().get(0);
        assert_eq!(ready, 1, "{ctx}: session left in aborted transaction");
        outcome
    }

    async fn run_ok_step(
        server: &Server,
        db: &MigrationDb,
        client: &mut Client,
        vector: &LedgerVector,
        files: &[MigrationFile],
        present: &[&str],
        ctx: &str,
    ) -> Vec<String> {
        exec_checked(client, &vector.connection, files, TEST_LOCK_TIMEOUT_MS, ctx)
            .await
            .unwrap_or_else(|e| panic!("{ctx}: expected success, got {}", e.code));
        let applied_at = assert_db_state(client, vector, present, &[], ctx).await;
        assert_lock_released(server, db, ctx).await;
        applied_at
    }

    async fn exercise_sql_error_fault(server: &Server, db: &MigrationDb, vector: &LedgerVector) {
        let fault = vector.fault.as_ref().expect("sql-error fault");
        assert_eq!(fault.kind, "sql-error");
        let target_file = fault.file.as_deref().expect("sql-error fault file");
        let mut files = vector.migration_files();
        let target = files
            .iter_mut()
            .find(|f| f.name == target_file)
            .unwrap_or_else(|| panic!("vector {}: missing {target_file}", vector.id));
        target
            .bytes
            .extend_from_slice(format!("SELECT * FROM public.{SQL_ERROR_CANARY};\n").as_bytes());

        let mut session = server.connect_migration_db(db).await;
        let error = exec_checked(
            session.client_mut(),
            &vector.connection,
            &files,
            TEST_LOCK_TIMEOUT_MS,
            &vector.id,
        )
        .await
        .expect_err("expected sql-error failure");
        assert_error_matches_vector(vector, &error);
        assert!(
            !error.message.contains(SQL_ERROR_CANARY) && !error.message.contains("does not exist"),
            "vector {}: raw PostgreSQL error leaked",
            vector.id
        );
        let (present, absent): (&[&str], &[&str]) =
            if vector.id == "first-file-failure-rolls-back-create-table" {
                (&[], &["public.people", "public.fees"])
            } else {
                (&["public.people"], &["public.fees", "public.audit_entries"])
            };
        assert_db_state(session.client_mut(), vector, present, absent, &vector.id).await;
        assert_lock_released(server, db, &vector.id).await;
        session.close().await;
    }

    async fn exercise_lock_timeout_fault(server: &Server, db: &MigrationDb, vector: &LedgerVector) {
        let fault = vector.fault.as_ref().expect("lock-timeout fault");
        assert!(fault.kind == "lock-timeout" && fault.file.is_none());
        let files = vector.migration_files();
        let key = js_lock_key();

        let mut holder = server.connect_migration_db(db).await;
        let lock_sql = "SELECT pg_advisory_lock($1::integer, $2::integer)";
        holder
            .client_mut()
            .execute(lock_sql, &[&key.0, &key.1])
            .await
            .unwrap();

        let mut session = server.connect_migration_db(db).await;
        let error = exec_checked(
            session.client_mut(),
            &vector.connection,
            &files,
            SHORT_LOCK_TIMEOUT_MS,
            &vector.id,
        )
        .await
        .expect_err("expected lock-timeout refusal");
        assert_error_matches_vector(vector, &error);
        assert!(
            !error.message.contains("canceling statement"),
            "vector {}: raw lock-timeout text leaked",
            vector.id
        );
        assert_db_state(
            session.client_mut(),
            vector,
            &[],
            &["public.people"],
            &vector.id,
        )
        .await;
        assert!(
            advisory_bool(holder.client_mut(), UNLOCK_SQL, key).await,
            "vector {}: holder must still hold advisory lock",
            vector.id
        );
        session.close().await;
        holder.close().await;
    }

    #[test]
    fn shared_fault_vectors_roll_back_and_enforce_lock_timeout() {
        let server = Server::start();
        let vectors = shared_ledger_vectors();
        let mut executed = BTreeSet::new();

        for vector in vectors.iter().filter(|v| v.fault.is_some()) {
            let db = server.create_migration_db();
            server.block_on(async {
                match vector.id.as_str() {
                    "first-file-failure-rolls-back-create-table"
                    | "later-file-failure-keeps-earlier-commit" => {
                        exercise_sql_error_fault(&server, &db, vector).await;
                    }
                    "lock-timeout" => exercise_lock_timeout_fault(&server, &db, vector).await,
                    other => panic!("unexpected shared fault vector: {other}"),
                }
            });
            executed.insert(vector.id.as_str());
        }
        assert_eq!(
            executed,
            FAULT_VECTOR_IDS.iter().copied().collect::<BTreeSet<_>>()
        );
    }

    #[test]
    fn success_and_repeat_noop_record_exact_ledger_rows() {
        let server = Server::start();
        let vectors = shared_ledger_vectors();
        let vector = vectors
            .iter()
            .find(|v| v.id == "no-table-applies-all")
            .expect("missing no-table-applies-all");
        let files = vector.migration_files();
        let tables = ["public.people", "public.fees", "public.audit_entries"];
        let db = server.create_migration_db();

        server.block_on(async {
            let mut session = server.connect_migration_db(&db).await;
            let first = run_ok_step(
                &server,
                &db,
                session.client_mut(),
                vector,
                &files,
                &tables,
                "initial apply",
            )
            .await;
            let repeated = run_ok_step(
                &server,
                &db,
                session.client_mut(),
                vector,
                &files,
                &tables,
                "repeat no-op",
            )
            .await;
            assert_eq!(repeated, first, "repeat no-op must not rewrite ledger rows");
            session.close().await;
        });
    }

    #[test]
    fn empty_declared_folder_creates_no_ledger_table() {
        let server = Server::start();
        let vectors = shared_ledger_vectors();
        let vector = vectors
            .iter()
            .find(|v| v.id == "no-table-declared-empty")
            .expect("missing no-table-declared-empty");
        let files = vector.migration_files();
        assert!(files.is_empty());
        let db = server.create_migration_db();

        server.block_on(async {
            let mut session = server.connect_migration_db(&db).await;
            run_ok_step(
                &server,
                &db,
                session.client_mut(),
                vector,
                &files,
                &[],
                &vector.id,
            )
            .await;
            session.close().await;
        });
    }

    #[test]
    fn malformed_database_ledger_rows_refuse_before_execution() {
        let people_sql: &[u8] = b"CREATE TABLE public.people (id int primary key);\n";
        let fees_sql: &[u8] = b"CREATE TABLE public.fees (id int primary key);\n";
        let (people, fees, boot) = ("0001_people.sql", "0002_fees.sql", "0000_bootstrap.sql");
        let people_digest = sha256_hex(people_sql);
        let d = people_digest.as_str();
        let files = [(people, people_sql), (fees, fees_sql)].map(|(name, bytes)| MigrationFile {
            name: name.to_owned(),
            bytes: bytes.to_vec(),
        });
        let cases = [
            ("negative-version", Some(-1), Some(people), Some(d), None),
            ("version-65536", Some(65_536), Some(boot), Some(d), None),
            ("null-version", None, Some(people), Some(d), None),
            ("null-name", Some(1_i32), None, Some(d), Some(1_u16)),
            ("null-digest", Some(2), Some(fees), None, Some(2)),
        ];
        let create_sql = "CREATE TABLE public.registry_migrations (\
                          version integer, name text, sha256 text, \
                          applied_at timestamptz NOT NULL DEFAULT now())";
        let insert_sql = "INSERT INTO public.registry_migrations (version, name, sha256) \
                          VALUES ($1::integer, $2::text, $3::text)";
        let read_sql =
            "SELECT version, name, sha256, applied_at::text FROM public.registry_migrations";
        type RawLedgerRow = (Option<i32>, Option<String>, Option<String>, String);
        let snapshot = |rows: &[Row]| -> Vec<RawLedgerRow> {
            rows.iter()
                .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
                .collect()
        };

        let server = Server::start();
        for &(label, version, name, sha256, expected_version) in &cases {
            let db = server.create_migration_db();
            let suffix =
                expected_version.map_or_else(String::new, |v| format!(" at version {v:04}"));
            let expected_message = format!(
                "The migration ledger for connection ledger contains an invalid entry{suffix}."
            );
            server.block_on(async {
                let mut session = server.connect_migration_db(&db).await;
                let client = session.client_mut();
                client.batch_execute(create_sql).await.unwrap();
                client
                    .execute(insert_sql, &[&version, &name, &sha256])
                    .await
                    .unwrap();
                let before = snapshot(&client.query(read_sql, &[]).await.unwrap());
                assert!(before.len() == 1, "{label}: expected one seed row");
                let Err(error) =
                    exec_checked(client, "ledger", &files, TEST_LOCK_TIMEOUT_MS, label).await
                else {
                    panic!("{label}: expected invalid-ledger refusal");
                };
                assert!(
                    error.code == "migrations.failed"
                        && error.file.is_none()
                        && error.version.is_none(),
                    "{label}: expected migrations.failed without error metadata"
                );
                assert!(error.message == expected_message, "{label}: message");
                assert!(
                    !table_exists(client, "public.people").await
                        && !table_exists(client, "public.fees").await,
                    "{label}: migration SQL executed"
                );
                let after = snapshot(&client.query(read_sql, &[]).await.unwrap());
                assert!(after == before, "{label}: ledger rows changed");
                assert_lock_released(&server, &db, label).await;
                session.close().await;
            });
        }
    }

    async fn assert_connect_refusal(
        server: &Server,
        db: &MigrationDb,
        fixture: &MigrationHostInput,
        actual: MigrationError,
        expected: MigrationError,
    ) {
        fixture.assert_no_secret_leak(db, &actual.message, expected.code);
        assert!(
            actual.code == expected.code
                && actual.message == expected.message
                && actual.file.is_none()
                && actual.version.is_none()
                && actual.cleanup_failures.is_empty(),
            "refusal did not match expected {}",
            expected.code
        );
        let mut session = server.connect_migration_db(db).await;
        assert!(
            !table_exists(session.client_mut(), "public.registry_migrations").await
                && !table_exists(session.client_mut(), "public.refusal_canary").await,
            "{}: refusal must apply no DDL",
            expected.code
        );
        assert_lock_released(server, db, expected.code).await;
        session.close().await;
    }

    #[test]
    fn dev_entry_applies_staged_migrations_over_verified_tls_and_restarts_idempotently() {
        let probe_sql = b"\
CREATE TABLE public.session_probe (\
  role_name text NOT NULL, is_super boolean NOT NULL, is_createdb boolean NOT NULL, \
  is_createrole boolean NOT NULL, is_bypassrls boolean NOT NULL, \
  tls_active boolean NOT NULL, statement_timeout text NOT NULL\
);\n\
INSERT INTO public.session_probe \
SELECT CAST(current_user AS text), r.rolsuper, r.rolcreatedb, r.rolcreaterole, \
       r.rolbypassrls, \
       COALESCE((SELECT s.ssl FROM pg_catalog.pg_stat_ssl s WHERE s.pid = pg_backend_pid()), false), \
       current_setting('statement_timeout') \
FROM pg_catalog.pg_roles r WHERE r.rolname = current_user;\n";
        let items_sql = b"\xef\xbb\xbfCREATE TABLE public.items (id integer PRIMARY KEY);\r\n";
        let staged = vec![
            ("0001_session_probe.sql".to_owned(), probe_sql.to_vec()),
            ("0002_items.sql".to_owned(), items_sql.to_vec()),
        ];

        let server = Server::start();
        let db = server.create_migration_db();
        let fixture = server.migration_host_input(&db, "ledger", None, None);

        server.block_on(async {
            let first = run_connection_migrations("ledger", fixture.host_input(), staged.clone())
                .await
                .unwrap_or_else(|e| panic!("initial apply failed with {}", e.code));
            assert_eq!(
                first,
                MigrationSummary {
                    highest_version: Some(2),
                    applied_now: 2,
                }
            );
            assert_eq!(
                first.log_line("ledger"),
                "Connection ledger: migrations at version 0002, 2 applied now."
            );

            let mut session = server.connect_migration_db(&db).await;
            let client = session.client_mut();
            let probe = client
                .query_one(
                    "SELECT role_name, is_super, is_createdb, is_createrole, is_bypassrls, \
                            tls_active, statement_timeout FROM public.session_probe",
                    &[],
                )
                .await
                .unwrap();
            assert!(
                db.is_role(probe.get(0))
                    && !probe.get::<_, bool>(1)
                    && !probe.get::<_, bool>(2)
                    && !probe.get::<_, bool>(3)
                    && !probe.get::<_, bool>(4)
                    && probe.get::<_, bool>(5)
                    && probe.get::<_, &str>(6) == "0",
                "migration session must run as non-admin over TLS without statement_timeout"
            );
            assert!(table_exists(client, "public.items").await);
            let ledger_sql = "SELECT version, name, sha256, applied_at::text \
                              FROM public.registry_migrations ORDER BY version ASC";
            let ledger = |rows: &[Row]| -> Vec<(i32, String, String, String)> {
                rows.iter()
                    .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
                    .collect()
            };
            let first_ledger = ledger(&client.query(ledger_sql, &[]).await.unwrap());
            assert!(
                first_ledger.len() == 2
                    && first_ledger[0].0 == 1
                    && first_ledger[0].1 == "0001_session_probe.sql"
                    && first_ledger[0].2 == sha256_hex(probe_sql)
                    && !first_ledger[0].3.is_empty()
                    && first_ledger[1].0 == 2
                    && first_ledger[1].1 == "0002_items.sql"
                    && first_ledger[1].2 == sha256_hex(items_sql)
                    && !first_ledger[1].3.is_empty(),
                "ledger rows mismatch after initial apply"
            );
            assert_lock_released(&server, &db, "dev entry initial apply").await;

            let restarted = run_connection_migrations("ledger", fixture.host_input(), staged)
                .await
                .unwrap_or_else(|e| panic!("restart failed with {}", e.code));
            assert_eq!(
                restarted,
                MigrationSummary {
                    highest_version: Some(2),
                    applied_now: 0,
                }
            );
            assert_eq!(
                restarted.log_line("ledger"),
                "Connection ledger: migrations at version 0002, 0 applied now."
            );
            let restarted_ledger = ledger(&client.query(ledger_sql, &[]).await.unwrap());
            assert!(
                restarted_ledger == first_ledger,
                "idempotent restart must not rewrite ledger rows"
            );
            let count: i64 = client
                .query_one("SELECT COUNT(*) FROM public.session_probe", &[])
                .await
                .unwrap()
                .get(0);
            assert_eq!(count, 1, "idempotent restart must not re-run migrations");
            assert_lock_released(&server, &db, "dev entry idempotent restart").await;
            session.close().await;
        });
    }

    #[test]
    fn dev_entry_refuses_untrusted_ca_without_leaking_or_applying_ddl() {
        let server = Server::start();
        let db = server.create_migration_db();
        let untrusted_ca = crate::docker::test_ca_pem();
        let fixture = server.migration_host_input(&db, "ledger", Some(&untrusted_ca), None);
        let staged = vec![(
            "0001_refusal_canary.sql".to_owned(),
            b"CREATE TABLE public.refusal_canary (id integer PRIMARY KEY);\n".to_vec(),
        )];

        server.block_on(async {
            let Err(error) =
                run_connection_migrations("ledger", fixture.host_input(), staged).await
            else {
                panic!("untrusted CA: expected migration refusal");
            };
            assert_connect_refusal(
                &server,
                &db,
                &fixture,
                error,
                MigrationError::untrusted_certificate("ledger"),
            )
            .await;
        });
    }

    #[test]
    fn dev_entry_refuses_unreachable_database_with_bounded_wait() {
        let server = Server::start();
        let db = server.create_migration_db();
        let closed_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let fixture = server.migration_host_input(&db, "billing", None, Some(closed_port));
        let staged = vec![(
            "0001_refusal_canary.sql".to_owned(),
            b"CREATE TABLE public.refusal_canary (id integer PRIMARY KEY);\n".to_vec(),
        )];

        server.block_on(async {
            let started = Instant::now();
            let outcome = tokio::time::timeout(
                UNREACHABLE_WAIT_BOUND,
                run_connection_migrations("billing", fixture.host_input(), staged),
            )
            .await
            .expect("unreachable database must fail within bounded wait");
            assert!(
                started.elapsed() < UNREACHABLE_WAIT_BOUND,
                "unreachable wait exceeded bound"
            );
            let Err(error) = outcome else {
                panic!("unreachable database: expected migration refusal");
            };
            assert_connect_refusal(
                &server,
                &db,
                &fixture,
                error,
                MigrationError::unreachable("billing"),
            )
            .await;
        });
    }
}
