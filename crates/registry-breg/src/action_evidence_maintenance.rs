// SPDX-License-Identifier: Apache-2.0
//! Operator-only erasure of expired protected action and request Evidence material.

use std::{path::Path, time::Duration};

use registry_platform_audit::AuditEntry;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::audit::RegistryAudit;
use crate::history_maintenance::{lock_registry, HistoryMaintenanceError};
use crate::mutation::{erase_expired_action_evidence, MutationError};
use crate::package::PackageError;
use crate::postgres::{
    verify_catalog_identity_for_catalog, verify_migration_role, ConnectionConfig,
    ExpectedManagedCatalog, ExpectedRegistryIdentity, RegistryLockKey, SqlIdentifier,
};
use crate::runtime_config::load_runtime_config;

/// Schema of the request and response entries of one expired-Evidence
/// erasure.
pub use crate::action_evidence_retention::EVIDENCE_RETENTION_AUDIT_SCHEMA;

/// Package-bound authority for inspecting or erasing expired protected Evidence
/// material. The migration identity and actual target catalog are verified in
/// the same transaction that counts or deletes the retained material.
struct RetentionOperatorAuthority {
    expected: ExpectedRegistryIdentity,
    expected_catalog: ExpectedManagedCatalog,
    lock_key: RegistryLockKey,
    migration_connection: ConnectionConfig,
    migration_role: SqlIdentifier,
    runtime_role: SqlIdentifier,
    lock_timeout: Duration,
    statement_timeout: Duration,
}

impl RetentionOperatorAuthority {
    async fn from_runtime_config(
        path: &Path,
        posture: registry_platform_config::DeclaredPosture,
    ) -> Result<(Self, crate::runtime_config::RuntimeConfig), MutationError> {
        if !path.is_absolute() {
            return Err(MutationError::InvalidRequest);
        }
        let config = load_runtime_config(path, posture).map_err(|_| MutationError::Unavailable)?;
        let package = config.load_active_package().map_err(|error| match error {
            PackageError::ExpectedDigestMismatch(mismatch) => {
                MutationError::PackagePinMismatch(mismatch)
            }
            _ => MutationError::Unavailable,
        })?;
        let pool = config
            .runtime_database_connection_config()
            .map_err(|_| MutationError::Unavailable)?
            .build_pool()
            .map_err(|_| MutationError::Unavailable)?;
        let mut client = pool.get().await.map_err(|_| MutationError::Unavailable)?;
        let startup = crate::startup::prepare_loaded_startup(
            package,
            config.identity().database_id(),
            &mut client,
            config.database().roles().migration(),
            config.database().roles().runtime(),
        )
        .await
        .map_err(|error| match error {
            crate::startup::StartupError::PostureMismatch { recorded, declared } => {
                MutationError::PostureMismatch { recorded, declared }
            }
            _ => MutationError::Unavailable,
        })?;
        let authority = Self {
            expected: startup.expected_identity().clone(),
            expected_catalog: startup.expected_catalog().clone(),
            lock_key: startup.lock_key(),
            migration_connection: config
                .migration_database_connection_config()
                .map_err(|_| MutationError::Unavailable)?,
            migration_role: config.database().roles().migration().clone(),
            runtime_role: config.database().roles().runtime().clone(),
            lock_timeout: config.operational_timeouts().migration_lock,
            statement_timeout: config.operational_timeouts().migration_statement,
        };
        Ok((authority, config))
    }

    async fn connect_verified_migration_client(
        &self,
    ) -> Result<deadpool_postgres::Object, MutationError> {
        let pool = self
            .migration_connection
            .build_pool()
            .map_err(|_| MutationError::Unavailable)?;
        let client = pool.get().await.map_err(|_| MutationError::Unavailable)?;
        let pg_client: &tokio_postgres::Client = &client;
        verify_migration_role(pg_client, &self.migration_role)
            .await
            .map_err(|_| MutationError::Unavailable)?;
        Ok(client)
    }

    async fn apply_transaction_timeouts(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
    ) -> Result<(), MutationError> {
        transaction
            .query_one(
                "SELECT set_config('lock_timeout', $1, true), set_config('statement_timeout', $2, true)",
                &[
                    &format!("{}ms", self.lock_timeout.as_millis()),
                    &format!("{}ms", self.statement_timeout.as_millis()),
                ],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        Ok(())
    }

    async fn verify_catalog_and_readiness(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
    ) -> Result<(), MutationError> {
        verify_catalog_identity_for_catalog(
            transaction,
            &self.expected,
            &self.expected_catalog,
            &self.migration_role,
            &self.runtime_role,
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
        let ready: bool = transaction
            .query_one(
                "SELECT maintenance_status = 'ready' FROM registry_internal.registry_state WHERE singleton",
                &[],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?
            .get(0);
        if !ready {
            return Err(MutationError::Unavailable);
        }
        Ok(())
    }

    /// Count retained Evidence rows expiring at or before `before` across both
    /// action and Proposal tables in one read-only repeatable-read snapshot.
    /// Takes no migration write lock and writes no audit entries.
    async fn preview_expired(
        &self,
        before: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, MutationError> {
        if before > chrono::Utc::now() {
            return Err(MutationError::InvalidRequest);
        }
        let mut client = self.connect_verified_migration_client().await?;
        let client: &mut tokio_postgres::Client = &mut client;
        let transaction = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        self.apply_transaction_timeouts(&transaction).await?;
        self.verify_catalog_and_readiness(&transaction).await?;
        let count = count_expired_action_evidence(&transaction, before).await?;
        transaction
            .rollback()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        Ok(count)
    }

    /// How the erasure transaction `transaction_id` ended, read on a fresh
    /// connection after its COMMIT returned an error. The read first waits,
    /// under the lock timeout, on every row expiring at or before `cutoff`, so
    /// an erasure still committing holds it until it ends. It answers
    /// committed only when that transaction's own status is committed and no
    /// row expiring at or before `cutoff` remains: the status tells this
    /// erasure from another one, and the rows tell that its effect is really
    /// there, which the status alone does not after a failover to a standby
    /// that never received the COMMIT.
    async fn read_back_erasure(
        &self,
        transaction_id: &str,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> CommitReadBack {
        let Ok(mut client) = self.connect_verified_migration_client().await else {
            return CommitReadBack::Unknown;
        };
        let client: &mut tokio_postgres::Client = &mut client;
        let Ok(transaction) = client.transaction().await else {
            return CommitReadBack::Unknown;
        };
        if self.apply_transaction_timeouts(&transaction).await.is_err() {
            return CommitReadBack::Unknown;
        }
        let mut expired_remain = false;
        for statement in [
            "SELECT 1 FROM registry_internal.registry_action_evidence_uses
              WHERE expires_at <= $1 FOR UPDATE",
            "SELECT 1 FROM registry_internal.registry_proposal_evidence_uses
              WHERE expires_at <= $1 FOR UPDATE",
        ] {
            match transaction.query(statement, &[&cutoff]).await {
                Ok(rows) => expired_remain |= !rows.is_empty(),
                Err(_) => return CommitReadBack::Unknown,
            }
        }
        let status = transaction
            .query_one("SELECT pg_xact_status($1::text::xid8)", &[&transaction_id])
            .await
            .map(|row| row.get::<_, Option<String>>(0));
        // The read writes nothing; dropping the transaction rolls it back and
        // releases the row locks.
        match status.as_ref().map(|status| status.as_deref()) {
            Ok(Some("committed")) if !expired_remain => CommitReadBack::Committed,
            Ok(Some("aborted")) => CommitReadBack::RolledBack,
            // Committed without its effect, still in progress, too old to
            // report, or unreadable.
            _ => CommitReadBack::Unknown,
        }
    }

    /// Erase the expired material in one transaction. A commit that returned
    /// an error, which does not prove the transaction rolled back, is
    /// reported with the count it would have erased and the cutoff it erased
    /// through; every earlier error is returned as one.
    async fn erase_in_transaction(
        &self,
        before: chrono::DateTime<chrono::Utc>,
    ) -> Result<Erasure, MutationError> {
        let mut client = self.connect_verified_migration_client().await?;
        let client: &mut tokio_postgres::Client = &mut client;
        let transaction = client
            .transaction()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        self.apply_transaction_timeouts(&transaction).await?;
        lock_registry(&transaction, self.lock_key)
            .await
            .map_err(|error| match error {
                HistoryMaintenanceError::MigrationLockHeld => MutationError::MigrationLockHeld,
                _ => MutationError::Unavailable,
            })?;
        self.verify_catalog_and_readiness(&transaction).await?;
        // The cutoff the deletion applies, fixed by the transaction's start.
        let cutoff: chrono::DateTime<chrono::Utc> = transaction
            .query_one("SELECT LEAST($1, CURRENT_TIMESTAMP)", &[&before])
            .await
            .map_err(|_| MutationError::Unavailable)?
            .get(0);
        let erased = erase_expired_action_evidence(&transaction, before).await?;
        let transaction_id: String = transaction
            .query_one("SELECT pg_current_xact_id()::text", &[])
            .await
            .map_err(|_| MutationError::Unavailable)?
            .get(0);
        match transaction.commit().await {
            Ok(()) => Ok(Erasure::Committed(erased)),
            // PostgreSQL refused the COMMIT itself, so the transaction rolled
            // back.
            Err(error) if commit_refused(&error) => Err(MutationError::Unavailable),
            Err(_) => Ok(Erasure::Unacknowledged {
                erased,
                cutoff,
                transaction_id,
            }),
        }
    }
}

/// Package-bound authority for erasing expired protected Evidence material.
/// The migration identity, actual target catalog and registry interlock are
/// checked again in the same transaction that deletes the retained material.
pub struct ActionEvidenceRetentionOperatorService {
    authority: RetentionOperatorAuthority,
    audit: RegistryAudit,
}

impl ActionEvidenceRetentionOperatorService {
    pub async fn from_runtime_config(
        path: &Path,
        posture: registry_platform_config::DeclaredPosture,
    ) -> Result<Self, MutationError> {
        let (authority, config) =
            RetentionOperatorAuthority::from_runtime_config(path, posture).await?;
        Ok(Self {
            authority,
            audit: RegistryAudit::open_companion(&config)
                .await
                .map_err(|_| MutationError::Unavailable)?,
        })
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub fn new_for_test(
        expected: ExpectedRegistryIdentity,
        expected_catalog: ExpectedManagedCatalog,
        lock_key: RegistryLockKey,
        migration_connection: ConnectionConfig,
        migration_role: SqlIdentifier,
        runtime_role: SqlIdentifier,
        audit: RegistryAudit,
    ) -> Self {
        Self {
            authority: RetentionOperatorAuthority {
                expected,
                expected_catalog,
                lock_key,
                migration_connection,
                migration_role,
                runtime_role,
                lock_timeout: Duration::from_secs(5),
                statement_timeout: Duration::from_secs(10),
            },
            audit,
        }
    }

    /// Read back how the erasure transaction `transaction_id` ended, as an
    /// erasure whose COMMIT returned an error does, and return the audit
    /// outcome it would record.
    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub async fn read_back_erasure_for_test(
        &self,
        transaction_id: &str,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> &'static str {
        self.authority
            .read_back_erasure(transaction_id, cutoff)
            .await
            .outcome()
    }

    /// Count the retained Evidence material whose expiry is at or before
    /// `before`, without taking the migration write lock, modifying database
    /// state, or writing audit entries.
    pub async fn preview_expired(
        &self,
        before: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, MutationError> {
        self.authority.preview_expired(before).await
    }

    /// Erase the retained Evidence material whose expiry is before `before`.
    ///
    /// The request entry, naming the threshold, is accepted before the
    /// erasure transaction opens, so an audit outage erases nothing. Its
    /// response records the erased count once the transaction commits, or
    /// the failure when it does not.
    pub async fn erase_expired(
        &self,
        before: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, MutationError> {
        if before > chrono::Utc::now() {
            return Err(MutationError::InvalidRequest);
        }
        let correlation = Uuid::new_v4().to_string();
        let record = |phase: &str, outcome: &str| -> Value {
            json!({
                "kind": "evidenceRetention",
                "phase": phase,
                "outcome": outcome,
                "activationId": self.authority.expected.activation_id,
                "actor": "breg:evidence-retention-operator",
                "before": before.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                "correlation": correlation,
            })
        };
        let mut attempt = self
            .audit
            .begin(
                AuditEntry::request(
                    EVIDENCE_RETENTION_AUDIT_SCHEMA,
                    correlation.clone(),
                    record("attempt", "started"),
                ),
                record("terminal", "unfinished"),
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let erased = match self.authority.erase_in_transaction(before).await {
            Ok(Erasure::Committed(erased)) => Ok(erased),
            // A commit that returned an error may still have committed, so
            // the outcome recorded for this destructive operation is the one
            // the database holds, read on a fresh connection.
            Ok(Erasure::Unacknowledged {
                erased,
                cutoff,
                transaction_id,
            }) => {
                match self
                    .authority
                    .read_back_erasure(&transaction_id, cutoff)
                    .await
                {
                    CommitReadBack::Committed => Ok(erased),
                    read_back => {
                        let outcome = read_back.outcome();
                        if attempt.respond(record("terminal", outcome)).await.is_err() {
                            tracing::error!(
                                "the unacknowledged Evidence retention's response audit entry was not recorded"
                            );
                        }
                        return Err(MutationError::Unavailable);
                    }
                }
            }
            Err(error) => Err(error),
        };
        match erased {
            Ok(erased) => {
                let mut response = record("terminal", "erased");
                response["erased"] = json!(erased);
                // The erasure committed; a refused entry reports the command
                // unavailable, and the writer then refuses every later entry.
                attempt
                    .respond(response)
                    .await
                    .map_err(|_| MutationError::Unavailable)?;
                Ok(erased)
            }
            Err(error) => {
                if attempt.respond(record("terminal", "failed")).await.is_err() {
                    tracing::error!(
                        "the failed Evidence retention's response audit entry was not recorded"
                    );
                }
                Err(error)
            }
        }
    }
}

/// Count expired retained Evidence rows across both action and Proposal tables
/// using the same DB-clock-clamped cutoff predicate as erasure.
async fn count_expired_action_evidence(
    transaction: &tokio_postgres::Transaction<'_>,
    before: chrono::DateTime<chrono::Utc>,
) -> Result<u64, MutationError> {
    let row = transaction
        .query_one(
            "SELECT
                 (SELECT count(*) FROM registry_internal.registry_action_evidence_uses
                   WHERE expires_at <= LEAST($1, CURRENT_TIMESTAMP)),
                 (SELECT count(*) FROM registry_internal.registry_proposal_evidence_uses
                   WHERE expires_at <= LEAST($1, CURRENT_TIMESTAMP))",
            &[&before],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let action_uses =
        u64::try_from(row.get::<_, i64>(0)).map_err(|_| MutationError::Unavailable)?;
    let proposal_uses =
        u64::try_from(row.get::<_, i64>(1)).map_err(|_| MutationError::Unavailable)?;
    action_uses
        .checked_add(proposal_uses)
        .ok_or(MutationError::Unavailable)
}

/// How an erasure transaction ended once every statement in it succeeded.
enum Erasure {
    Committed(u64),
    Unacknowledged {
        erased: u64,
        cutoff: chrono::DateTime<chrono::Utc>,
        transaction_id: String,
    },
}

/// What reading back an unacknowledged erasure found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CommitReadBack {
    Committed,
    RolledBack,
    Unknown,
}

impl CommitReadBack {
    /// The audit outcome this read-back records.
    const fn outcome(self) -> &'static str {
        match self {
            Self::Committed => "erased",
            Self::RolledBack => "failed",
            Self::Unknown => "unfinished",
        }
    }
}

/// Whether PostgreSQL answered the COMMIT itself with an error, which
/// means the transaction rolled back. Any other failure, such as a lost
/// connection, leaves the outcome unknown.
fn commit_refused(error: &tokio_postgres::Error) -> bool {
    error.as_db_error().is_some_and(|database| {
        database.parsed_severity() == Some(tokio_postgres::error::Severity::Error)
    })
}

fn parse_retention_request(
    path: &Path,
    before: &str,
) -> Result<chrono::DateTime<chrono::Utc>, MutationError> {
    if !path.is_absolute() {
        return Err(MutationError::InvalidRequest);
    }
    let before = chrono::DateTime::parse_from_rfc3339(before)
        .map_err(|_| MutationError::InvalidRequest)?
        .with_timezone(&chrono::Utc);
    if before > chrono::Utc::now() {
        return Err(MutationError::InvalidRequest);
    }
    Ok(before)
}

/// Count only material whose declared expiry has passed, without taking the
/// migration write lock, opening or creating a companion audit journal, or
/// modifying database state. Diagnostics contain no connection, selector,
/// assertion or provider values.
pub async fn preview_expired(
    path: &Path,
    before: &str,
    posture: registry_platform_config::DeclaredPosture,
) -> Result<u64, MutationError> {
    let before = parse_retention_request(path, before)?;
    let (authority, _config) =
        RetentionOperatorAuthority::from_runtime_config(path, posture).await?;
    authority.preview_expired(before).await
}

/// Erase only material whose declared expiry has passed. Diagnostics contain
/// no connection, selector, assertion or provider values.
pub async fn erase_expired(
    path: &Path,
    before: &str,
    posture: registry_platform_config::DeclaredPosture,
) -> Result<u64, MutationError> {
    let before = parse_retention_request(path, before)?;
    ActionEvidenceRetentionOperatorService::from_runtime_config(path, posture)
        .await?
        .erase_expired(before)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn malformed_or_future_boundaries_fail_before_configuration_io() {
        let posture = registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        };
        for (path, boundary) in [
            ("relative.yaml", "2020-01-01T00:00:00Z"),
            ("/nonexistent/config.yaml", "private-invalid-boundary"),
            ("/nonexistent/config.yaml", "9999-01-01T00:00:00Z"),
        ] {
            assert!(matches!(
                erase_expired(Path::new(path), boundary, posture).await,
                Err(MutationError::InvalidRequest)
            ));
            assert!(matches!(
                preview_expired(Path::new(path), boundary, posture).await,
                Err(MutationError::InvalidRequest)
            ));
        }
    }
}
