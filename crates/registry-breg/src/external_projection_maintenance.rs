// SPDX-License-Identifier: Apache-2.0
//! Operator-only inspection and purge of one indexed external projection's
//! cache scope.
//!
//! Deployment configuration is the only cutoff for acquisition. Purge ends the
//! scope and deletes its cached rows; the projection stays unavailable until
//! each replica restarts and binds again. Purge runs under the configured
//! migration authority, the exclusive registry lock and a catalog identity
//! check in one transaction, and is audited. Inspection reads the scope and
//! fixed counters only.

use std::collections::BTreeSet;
use std::{path::Path, time::Duration};

use registry_platform_audit::AuditEntry;
use serde_json::{json, Value};
use thiserror::Error;
use uuid::Uuid;

use crate::audit::RegistryAudit;
use crate::external_views::ExternalProjectionMode;
use crate::history_maintenance::{lock_registry, HistoryMaintenanceError};
use crate::model::CompiledRegistry;
use crate::package::PackageError;
use crate::postgres::{
    lock_wait_ended, verify_catalog_identity_for_catalog, verify_migration_role, ConnectionConfig,
    ExpectedManagedCatalog, ExpectedRegistryIdentity, PostgresKernelError, RegistryLockKey,
    SqlIdentifier,
};
use crate::runtime_config::{load_runtime_config, RuntimeConfigError};
use crate::startup::StartupError;

/// Schema of the request and response entries of one external projection
/// purge.
pub const EXTERNAL_PROJECTION_AUDIT_SCHEMA: &str = "breg-external-projection-audit/v1";

const MAINTENANCE: &str =
    "SELECT registry_internal.maintain_external_projection_scope($1,$2,$3,$4,$5)";

/// Value-free failures. Projection IDs come from the reviewed package and a
/// binding reason names the failed check, never a configured value. Each
/// prerequisite failure has its own variant so the command reports it with
/// the code other operator commands use for the same failure.
#[derive(Debug, Error)]
pub enum ExternalProjectionMaintenanceError {
    #[error("{}", crate::migration::posture_mismatch_message(*.recorded))]
    PostureMismatch {
        recorded: registry_platform_config::Posture,
        declared: registry_platform_config::Posture,
    },
    #[error("the runtime configuration path must be absolute")]
    RuntimeConfigPath,
    #[error("the runtime configuration was refused")]
    RuntimeConfig(RuntimeConfigError),
    #[error("the active package was refused")]
    PackageRefused(PackageError),
    #[error("the database connection configuration was refused")]
    DatabaseConfiguration,
    #[error("the registry database is unavailable")]
    DatabaseUnavailable,
    #[error("the migration connection does not hold the configured migration authority")]
    MigrationAuthority,
    #[error("the registry database is not ready for the active package")]
    NotReady,
    #[error("the external projection audit record is unavailable")]
    AuditUnavailable,
    #[error("external projection `{0}` is not an indexed projection of the active package")]
    UnknownProjection(String),
    #[error("external projection `{0}` has no bound scope to purge")]
    NotBound(String),
    #[error("another session held the exclusive migration lock past the lock timeout")]
    MigrationLockHeld,
    #[error("the active package does not match its configured pin")]
    PackagePinMismatch(registry_platform_config::blocks::PackageDigestMismatch),
}

type Result<T> = std::result::Result<T, ExternalProjectionMaintenanceError>;
use ExternalProjectionMaintenanceError as Error;

fn indexed_projections(registry: &CompiledRegistry) -> BTreeSet<String> {
    registry
        .external_views()
        .projections
        .values()
        .filter(|projection| projection.mode == ExternalProjectionMode::Indexed)
        .map(|projection| projection.id.to_string())
        .collect()
}

/// The stored scope row, read to tell a committed change from a rolled-back
/// one. Every purge moves the generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ScopeMark {
    epoch: Uuid,
    generation: i64,
}

async fn scope_mark(
    client: &impl tokio_postgres::GenericClient,
    projection: &str,
) -> Result<Option<ScopeMark>> {
    Ok(client
        .query_opt(
            "SELECT epoch, generation FROM registry_internal.registry_external_projection_scopes
             WHERE projection_id=$1",
            &[&projection],
        )
        .await
        .map_err(|_| Error::DatabaseUnavailable)?
        .map(|row| ScopeMark {
            epoch: row.get(0),
            generation: row.get(1),
        }))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Purge,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Purge => "purge",
        }
    }

    fn outcome(self) -> &'static str {
        match self {
            Self::Purge => "purged",
        }
    }
}

/// How a maintenance transaction ended once every statement in it succeeded.
enum Change {
    Committed(Value),
    Unacknowledged {
        scope: Value,
        before: Option<ScopeMark>,
        after: Option<ScopeMark>,
    },
}

/// Whether operator construction opens the companion audit writer or only
/// checks the configured audit profile for read-only inspection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CompanionAuditMode {
    ValidateProfileOnly,
    OpenWriter,
}

async fn prepare_companion_audit(
    config: &crate::runtime_config::RuntimeConfig,
    mode: CompanionAuditMode,
) -> Result<Option<RegistryAudit>> {
    match mode {
        CompanionAuditMode::ValidateProfileOnly => {
            config
                .audit_profile()
                .map_err(|_| Error::AuditUnavailable)?;
            Ok(None)
        }
        CompanionAuditMode::OpenWriter => RegistryAudit::open_companion(config)
            .await
            .map(Some)
            .map_err(|_| Error::AuditUnavailable),
    }
}

/// Package-bound authority over the indexed external projection scopes. The
/// migration identity, actual target catalog and registry interlock are checked
/// again in the same transaction that changes a scope.
pub struct ExternalProjectionOperatorService {
    indexed: BTreeSet<String>,
    expected: ExpectedRegistryIdentity,
    expected_catalog: ExpectedManagedCatalog,
    lock_key: RegistryLockKey,
    migration_connection: ConnectionConfig,
    migration_role: SqlIdentifier,
    runtime_role: SqlIdentifier,
    lock_timeout: Duration,
    statement_timeout: Duration,
    audit: Option<RegistryAudit>,
}

impl ExternalProjectionOperatorService {
    pub async fn from_runtime_config(
        path: &Path,
        posture: registry_platform_config::DeclaredPosture,
    ) -> Result<Self> {
        Self::from_runtime_config_with_audit(path, posture, CompanionAuditMode::OpenWriter).await
    }

    async fn from_runtime_config_with_audit(
        path: &Path,
        posture: registry_platform_config::DeclaredPosture,
        audit_mode: CompanionAuditMode,
    ) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::RuntimeConfigPath);
        }
        let config = load_runtime_config(path, posture).map_err(Error::RuntimeConfig)?;
        let package = config.load_active_package().map_err(|error| match error {
            PackageError::ExpectedDigestMismatch(mismatch) => Error::PackagePinMismatch(mismatch),
            error => Error::PackageRefused(error),
        })?;
        let pool = config
            .runtime_database_connection_config()
            .map_err(|_| Error::DatabaseConfiguration)?
            .build_pool()
            .map_err(|_| Error::DatabaseUnavailable)?;
        let mut client = pool.get().await.map_err(|_| Error::DatabaseUnavailable)?;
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
                Error::PostureMismatch { recorded, declared }
            }
            StartupError::RuntimeConfig(error) => Error::RuntimeConfig(error),
            StartupError::PackageRefused(error) => Error::PackageRefused(error),
            StartupError::PackageEnvelopeRefused(_) => {
                Error::PackageRefused(PackageError::Envelope)
            }
            StartupError::DatabaseConnection(_) => Error::DatabaseUnavailable,
            _ => Error::NotReady,
        })?;
        let registry = startup.package().registry().clone();
        let migration_connection = config
            .migration_database_connection_config()
            .map_err(|_| Error::DatabaseConfiguration)?;
        let audit = prepare_companion_audit(&config, audit_mode).await?;
        let service = Self {
            indexed: indexed_projections(&registry),
            expected: startup.expected_identity().clone(),
            expected_catalog: startup.expected_catalog().clone(),
            lock_key: startup.lock_key(),
            migration_connection,
            migration_role: config.database().roles().migration().clone(),
            runtime_role: config.database().roles().runtime().clone(),
            lock_timeout: config.operational_timeouts().migration_lock,
            statement_timeout: config.operational_timeouts().migration_statement,
            audit,
        };
        Ok(service)
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub fn new_for_test(
        registry: &CompiledRegistry,
        expected: ExpectedRegistryIdentity,
        migration_connection: ConnectionConfig,
        migration_role: SqlIdentifier,
        runtime_role: SqlIdentifier,
        audit: RegistryAudit,
    ) -> Self {
        Self {
            indexed: indexed_projections(registry),
            expected,
            expected_catalog: ExpectedManagedCatalog::compiled(registry),
            lock_key: RegistryLockKey::derive(registry.registry_id())
                .expect("the registry lock key derives"),
            migration_connection,
            migration_role,
            runtime_role,
            lock_timeout: Duration::from_secs(5),
            statement_timeout: Duration::from_secs(10),
            audit: Some(audit),
        }
    }

    fn require_indexed(&self, projection: &str) -> Result<()> {
        if self.indexed.contains(projection) {
            Ok(())
        } else {
            Err(Error::UnknownProjection(projection.to_owned()))
        }
    }

    /// The projection's scope, its fixed refresh outcome counts and its
    /// snapshot counts. Nothing is changed and no source value is read.
    pub async fn inspect(&self, projection: &str) -> Result<Value> {
        self.require_indexed(projection)?;
        let pool = self
            .migration_connection
            .build_pool()
            .map_err(|_| Error::DatabaseUnavailable)?;
        let mut client = pool.get().await.map_err(|_| Error::DatabaseUnavailable)?;
        let client: &mut tokio_postgres::Client = &mut client;
        let transaction = self.open_transaction(client).await?;
        transaction
            .execute(
                "SELECT pg_catalog.pg_advisory_xact_lock_shared($1)",
                &[&self.lock_key.get()],
            )
            .await
            .map_err(lock_failure)?;
        self.verify_catalog(&transaction).await?;
        let scope = self.call(&transaction, "inspect", projection, None).await?;
        transaction
            .rollback()
            .await
            .map_err(|_| Error::DatabaseUnavailable)?;
        Ok(scope)
    }

    /// End the projection's scope under its current epoch and delete its
    /// cached rows. The projection stays unavailable until each replica
    /// restarts and binds again.
    pub async fn purge(&self, projection: &str) -> Result<Value> {
        self.require_indexed(projection)?;
        self.audited(Action::Purge, projection).await
    }

    /// The request entry is accepted before the transaction opens, so an
    /// audit outage changes nothing. Its response records the outcome the
    /// database holds.
    async fn audited(&self, action: Action, projection: &str) -> Result<Value> {
        let audit = self.audit.as_ref().ok_or(Error::AuditUnavailable)?;
        let correlation = Uuid::new_v4().to_string();
        let record = |phase: &str, outcome: &str| -> Value {
            json!({
                "kind": "externalProjectionMaintenance",
                "action": action.name(),
                "projection": projection,
                "phase": phase,
                "outcome": outcome,
                "activationId": self.expected.activation_id,
                "actor": "breg:external-projection-operator",
                "correlation": correlation,
            })
        };
        let mut attempt = audit
            .begin(
                AuditEntry::request(
                    EXTERNAL_PROJECTION_AUDIT_SCHEMA,
                    correlation.clone(),
                    record("attempt", "started"),
                ),
                record("terminal", "unfinished"),
            )
            .await
            .map_err(|_| Error::AuditUnavailable)?;
        let changed = match self.change_in_transaction(action, projection).await {
            Ok(Change::Committed(scope)) => Ok(scope),
            // A commit that returned an error may still have committed, so the
            // outcome recorded is the one the database holds, read on a fresh
            // connection.
            Ok(Change::Unacknowledged {
                scope,
                before,
                after,
            }) => match self.stored_mark(projection).await {
                Some(stored) if stored == after => Ok(scope),
                resolved => {
                    let outcome = if resolved == Some(before) {
                        "failed"
                    } else {
                        "unfinished"
                    };
                    if attempt.respond(record("terminal", outcome)).await.is_err() {
                        tracing::error!(
                            "the unacknowledged external projection maintenance's response audit entry was not recorded"
                        );
                    }
                    return Err(Error::DatabaseUnavailable);
                }
            },
            Err(error) => Err(error),
        };
        match changed {
            Ok(scope) => {
                let mut response = record("terminal", action.outcome());
                response["epoch"] = scope["epoch"].clone();
                // The change committed; a refused entry reports the audit
                // unavailable, and the writer then refuses every later entry.
                attempt
                    .respond(response)
                    .await
                    .map_err(|_| Error::AuditUnavailable)?;
                Ok(scope)
            }
            Err(error) => {
                if attempt.respond(record("terminal", "failed")).await.is_err() {
                    tracing::error!(
                        "the failed external projection maintenance's response audit entry was not recorded"
                    );
                }
                Err(error)
            }
        }
    }

    /// The stored scope row read on a fresh connection, `None` inside when no
    /// row exists, and `None` outside when it cannot be read.
    async fn stored_mark(&self, projection: &str) -> Option<Option<ScopeMark>> {
        let pool = self.migration_connection.build_pool().ok()?;
        let client = pool.get().await.ok()?;
        let client: &tokio_postgres::Client = &client;
        scope_mark(client, projection).await.ok()
    }

    async fn change_in_transaction(&self, action: Action, projection: &str) -> Result<Change> {
        let pool = self
            .migration_connection
            .build_pool()
            .map_err(|_| Error::DatabaseUnavailable)?;
        let mut client = pool.get().await.map_err(|_| Error::DatabaseUnavailable)?;
        let client: &mut tokio_postgres::Client = &mut client;
        let transaction = self.open_transaction(client).await?;
        lock_registry(&transaction, self.lock_key)
            .await
            .map_err(|error| match error {
                HistoryMaintenanceError::MigrationLockHeld => Error::MigrationLockHeld,
                HistoryMaintenanceError::MigrationAuthority => Error::MigrationAuthority,
                _ => Error::DatabaseUnavailable,
            })?;
        self.verify_catalog(&transaction).await?;
        let before = scope_mark(&transaction, projection).await?;
        if before.is_none() {
            return Err(Error::NotBound(projection.to_owned()));
        }
        let scope = self
            .call(
                &transaction,
                action.name(),
                projection,
                before.map(|mark| mark.epoch),
            )
            .await?;
        let after = scope_mark(&transaction, projection).await?;
        if transaction.commit().await.is_err() {
            return Ok(Change::Unacknowledged {
                scope,
                before,
                after,
            });
        }
        Ok(Change::Committed(scope))
    }

    async fn open_transaction<'a>(
        &self,
        client: &'a mut tokio_postgres::Client,
    ) -> Result<tokio_postgres::Transaction<'a>> {
        verify_migration_role(client, &self.migration_role)
            .await
            .map_err(|error| match error {
                PostgresKernelError::RoleInvariant(_) => Error::MigrationAuthority,
                _ => Error::DatabaseUnavailable,
            })?;
        let transaction = client
            .transaction()
            .await
            .map_err(|_| Error::DatabaseUnavailable)?;
        transaction
            .query_one(
                "SELECT set_config('lock_timeout', $1, true), set_config('statement_timeout', $2, true)",
                &[
                    &format!("{}ms", self.lock_timeout.as_millis()),
                    &format!("{}ms", self.statement_timeout.as_millis()),
                ],
            )
            .await
            .map_err(|_| Error::DatabaseUnavailable)?;
        Ok(transaction)
    }

    async fn verify_catalog(&self, transaction: &tokio_postgres::Transaction<'_>) -> Result<()> {
        verify_catalog_identity_for_catalog(
            transaction,
            &self.expected,
            &self.expected_catalog,
            &self.migration_role,
            &self.runtime_role,
        )
        .await
        .map(|_| ())
        .map_err(catalog_failure)
    }

    /// One call to the migration-only maintenance function, bound to the
    /// expected package and activation. The function refuses a change when
    /// either, or the epoch, moved.
    async fn call(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
        action: &str,
        projection: &str,
        epoch: Option<Uuid>,
    ) -> Result<Value> {
        let activation =
            Uuid::parse_str(&self.expected.activation_id).map_err(|_| Error::NotReady)?;
        Ok(transaction
            .query_one(
                MAINTENANCE,
                &[
                    &action,
                    &projection,
                    &epoch,
                    &self.expected.package_digest,
                    &activation,
                ],
            )
            .await
            .map_err(lock_failure)?
            .get(0))
    }
}

fn lock_failure(error: tokio_postgres::Error) -> Error {
    if lock_wait_ended(&error) {
        Error::MigrationLockHeld
    } else {
        Error::DatabaseUnavailable
    }
}

/// A catalog that no longer records the package and activation this command
/// opened against, or whose managed objects drifted, is not ready for it; only
/// a connection or statement failure is a database outage.
fn catalog_failure(error: PostgresKernelError) -> Error {
    match error {
        PostgresKernelError::MigrationLockHeld => Error::MigrationLockHeld,
        PostgresKernelError::Configuration(_)
        | PostgresKernelError::RoleInvariant(_)
        | PostgresKernelError::PolicyRole { .. }
        | PostgresKernelError::CatalogInvariant(_)
        | PostgresKernelError::SchemaFingerprintMismatch { .. }
        | PostgresKernelError::RegistryUnavailable => Error::NotReady,
        _ => Error::DatabaseUnavailable,
    }
}

/// Inspect one indexed projection's scope. Diagnostics contain no connection
/// or configured values.
pub async fn inspect(
    path: &Path,
    projection: &str,
    posture: registry_platform_config::DeclaredPosture,
) -> Result<Value> {
    ExternalProjectionOperatorService::from_runtime_config_with_audit(
        path,
        posture,
        CompanionAuditMode::ValidateProfileOnly,
    )
    .await?
    .inspect(projection)
    .await
}

/// Purge one indexed projection's scope and delete its cached rows.
pub async fn purge(
    path: &Path,
    projection: &str,
    posture: registry_platform_config::DeclaredPosture,
) -> Result<Value> {
    ExternalProjectionOperatorService::from_runtime_config(path, posture)
        .await?
        .purge(projection)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_config::test_support::{directory_entries, SyntheticConfigFixture};

    #[tokio::test]
    async fn preview_audit_preparation_validates_profile_without_creating_companion_files_or_lock()
    {
        let fixture = SyntheticConfigFixture::new();
        fixture.write_secret("audit-key", &[0x5a; 32]);

        let writable_audit_dir = fixture.dir("writable-audit");
        let writable_config = fixture.runtime_config(&writable_audit_dir);
        let companion_journal = writable_audit_dir.join("audit.bregctl.jsonl");
        let companion_lock = writable_audit_dir.join("audit.bregctl.jsonl.lock");

        let prepared =
            prepare_companion_audit(&writable_config, CompanionAuditMode::ValidateProfileOnly)
                .await
                .expect("preview validates audit profile without opening writer");
        assert!(prepared.is_none());
        assert!(!companion_journal.exists());
        assert!(!companion_lock.exists());
        assert!(
            directory_entries(&writable_audit_dir).is_empty(),
            "preview must create no companion files or locks"
        );

        let absent_audit_dir = fixture.absent_dir("absent-audit");
        let absent_config = fixture.runtime_config(&absent_audit_dir);
        let absent_prepared =
            prepare_companion_audit(&absent_config, CompanionAuditMode::ValidateProfileOnly)
                .await
                .expect("preview succeeds when audit directory does not exist");
        assert!(absent_prepared.is_none());
        assert!(
            !absent_audit_dir.exists(),
            "preview must not create a missing audit directory"
        );
        let created_by_apply =
            prepare_companion_audit(&absent_config, CompanionAuditMode::OpenWriter)
                .await
                .expect("apply path creates the missing audit directory and companion writer")
                .expect("apply path returns an open audit writer");
        assert!(absent_audit_dir.exists());
        assert!(absent_audit_dir.join("audit.bregctl.jsonl").exists());
        assert!(absent_audit_dir.join("audit.bregctl.jsonl.lock").exists());
        drop(created_by_apply);

        let held_writer = prepare_companion_audit(&writable_config, CompanionAuditMode::OpenWriter)
            .await
            .expect("apply path opens the companion writer")
            .expect("apply path returns an open audit writer");
        assert!(companion_journal.exists());
        assert!(companion_lock.exists());
        assert!(matches!(
            prepare_companion_audit(&writable_config, CompanionAuditMode::OpenWriter).await,
            Err(Error::AuditUnavailable)
        ));
        let while_locked =
            prepare_companion_audit(&writable_config, CompanionAuditMode::ValidateProfileOnly)
                .await
                .expect("preview does not take the companion writer lock");
        assert!(while_locked.is_none());
        drop(held_writer);
    }

    #[tokio::test]
    async fn preview_audit_preparation_refuses_invalid_or_missing_audit_profile() {
        let fixture = SyntheticConfigFixture::new();
        let audit_dir = fixture.dir("audit");
        let config = fixture.runtime_config(&audit_dir);

        assert!(matches!(
            prepare_companion_audit(&config, CompanionAuditMode::ValidateProfileOnly).await,
            Err(Error::AuditUnavailable)
        ));
        assert!(directory_entries(&audit_dir).is_empty());

        fixture.write_secret("audit-key", b"too-short");
        assert!(matches!(
            prepare_companion_audit(&config, CompanionAuditMode::ValidateProfileOnly).await,
            Err(Error::AuditUnavailable)
        ));
        assert!(directory_entries(&audit_dir).is_empty());
    }

    #[tokio::test]
    async fn purge_fails_closed_when_service_has_no_audit_writer() {
        let fixture = SyntheticConfigFixture::new();
        fixture.write_secret(
            "migration-database-url",
            b"postgresql://breg_migration:unused@migration.invalid/registry?sslmode=require",
        );
        let config = fixture.runtime_config(&fixture.absent_dir("absent-audit"));
        let source = registry_platform_yaml::Reader::new("registry.yaml")
            .scan(include_bytes!(
                "../../../products/breg/examples/minimal/registry.yaml"
            ))
            .expect("minimal registry yaml scans")
            .expect("minimal registry yaml has document")
            .to_json_value();
        let project =
            crate::parse_project_json(&serde_json::to_vec(&source).expect("project json"))
                .expect("minimal project parses");
        let registry = crate::compile_project(&project, &[], crate::CompileProfile::Authoring)
            .expect("minimal project compiles");
        let service = ExternalProjectionOperatorService {
            indexed: BTreeSet::from(["projection".to_owned()]),
            expected: ExpectedRegistryIdentity {
                package_id: "projection-package".to_owned(),
                database_id: "projection-database".to_owned(),
                package_digest: format!("sha256:{}", "a".repeat(64)),
                activation_id: Uuid::new_v4().to_string(),
                schema_fingerprint: format!("sha256:{}", "b".repeat(64)),
            },
            expected_catalog: ExpectedManagedCatalog::compiled(&registry),
            lock_key: RegistryLockKey::derive(registry.registry_id()).expect("lock key derives"),
            migration_connection: config
                .migration_database_connection_config()
                .expect("migration connection config parses"),
            migration_role: config.database().roles().migration().clone(),
            runtime_role: config.database().roles().runtime().clone(),
            lock_timeout: Duration::from_secs(1),
            statement_timeout: Duration::from_secs(1),
            audit: None,
        };
        assert!(matches!(
            service.purge("projection").await,
            Err(Error::AuditUnavailable)
        ));
    }
}

#[cfg(test)]
#[cfg(feature = "postgres-test")]
mod postgres_tests {
    use super::*;
    use crate::postgres::external_projection::postgres_tests::{two_projection_project, Activated};
    use crate::postgres::external_view_query::tests::compile_project;
    use registry_platform_audit::AuditProfile;

    fn audit(fixture: &Activated) -> RegistryAudit {
        fixture.database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x4e; 32].into())
                .expect("test owns a strong keyed audit profile"),
        )
    }

    fn operator(
        registry: &CompiledRegistry,
        fixture: &Activated,
    ) -> ExternalProjectionOperatorService {
        ExternalProjectionOperatorService::new_for_test(
            registry,
            fixture.expected.clone(),
            fixture.database.migration_config.clone(),
            fixture.database.migration_role.clone(),
            fixture.database.runtime_role.clone(),
            audit(fixture),
        )
    }

    fn inspect_only_operator(
        registry: &CompiledRegistry,
        fixture: &Activated,
    ) -> ExternalProjectionOperatorService {
        let mut service = operator(registry, fixture);
        service.audit = None;
        service
    }

    fn external_projection_audit_responses(fixture: &Activated) -> Vec<(String, String)> {
        fixture
            .database
            .audit_entries()
            .into_iter()
            .filter(|entry| {
                entry["schema"] == EXTERNAL_PROJECTION_AUDIT_SCHEMA && entry["phase"] == "response"
            })
            .map(|entry| {
                (
                    entry["record"]["action"].as_str().unwrap().to_owned(),
                    entry["record"]["outcome"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn operators_inspect_and_purge_one_projection_under_audit() {
        let registry = compile_project(&two_projection_project());
        let fixture = Activated::new(&registry).await;
        let operator = operator(&registry, &fixture);
        let preview = inspect_only_operator(&registry, &fixture);

        let audit_count_before_unbound = fixture.database.audit_entries().len();
        let unbound_preview = preview.inspect("projection").await.unwrap();
        assert!(unbound_preview["epoch"].is_null());
        assert_eq!(unbound_preview["active"], false);
        let unbound = operator.inspect("projection").await.unwrap();
        assert_eq!(unbound_preview, unbound);
        assert!(matches!(
            preview.inspect("missing").await,
            Err(Error::UnknownProjection(id)) if id == "missing"
        ));
        assert!(matches!(
            operator.inspect("missing").await,
            Err(Error::UnknownProjection(id)) if id == "missing"
        ));
        assert!(matches!(
            preview.purge("projection").await,
            Err(Error::AuditUnavailable)
        ));
        assert_eq!(
            fixture.database.audit_entries().len(),
            audit_count_before_unbound
        );
        assert!(matches!(
            operator.purge("projection").await,
            Err(Error::NotBound(id)) if id == "projection"
        ));
        assert_eq!(
            external_projection_audit_responses(&fixture),
            [("purge".to_owned(), "failed".to_owned())]
        );

        let first = fixture
            .bind(&registry, "projection", "binding", "grant", 60)
            .await
            .unwrap();
        let other = fixture
            .bind(&registry, "other", "other-binding", "other-grant", 120)
            .await
            .unwrap();
        fixture.cache(&first).await;
        fixture.cache(&other).await;
        let audit_count_before_bound = fixture.database.audit_entries().len();
        let preview_inspected = preview.inspect("projection").await.unwrap();
        assert_eq!(preview_inspected["epoch"], first.epoch.to_string());
        assert_eq!(preview_inspected["active"], true);
        assert_eq!(preview_inspected["bindingDigest"], "binding");
        assert_eq!(preview_inspected["snapshotCounts"]["fresh"], 1);
        assert_eq!(
            preview_inspected["packageDigest"],
            fixture.expected.package_digest
        );
        let inspected = operator.inspect("projection").await.unwrap();
        assert_eq!(preview_inspected, inspected);
        assert!(matches!(
            preview.purge("projection").await,
            Err(Error::AuditUnavailable)
        ));
        assert_eq!(
            preview.inspect("projection").await.unwrap(),
            preview_inspected
        );
        assert_eq!(fixture.cached("projection", first.epoch).await, 1);
        assert!(
            fixture
                .serves(&registry, "projection", "binding", "grant")
                .await
        );
        assert_eq!(fixture.cached("other", other.epoch).await, 1);
        assert!(
            fixture
                .serves(&registry, "other", "other-binding", "other-grant")
                .await
        );
        assert_eq!(
            fixture.database.audit_entries().len(),
            audit_count_before_bound
        );

        let purged = operator.purge("projection").await.unwrap();
        assert_eq!(purged["epoch"], first.epoch.to_string());
        assert_eq!(purged["active"], false);
        assert_eq!(fixture.cached("projection", first.epoch).await, 0);
        assert!(
            !fixture
                .serves(&registry, "projection", "binding", "grant")
                .await
        );
        assert_eq!(fixture.cached("other", other.epoch).await, 1);
        assert!(
            fixture
                .serves(&registry, "other", "other-binding", "other-grant")
                .await
        );

        assert_eq!(
            external_projection_audit_responses(&fixture),
            [
                ("purge".to_owned(), "failed".to_owned()),
                ("purge".to_owned(), "purged".to_owned()),
            ]
        );
        fixture.database.assert_every_audit_request_answered_once();
        fixture.cleanup().await;
    }

    #[tokio::test]
    async fn the_runtime_role_cannot_operate_a_projection_scope() {
        let registry = compile_project(&two_projection_project());
        let fixture = Activated::new(&registry).await;
        let bound = fixture
            .bind(&registry, "projection", "binding", "grant", 60)
            .await
            .unwrap();
        let mut runtime = ExternalProjectionOperatorService::new_for_test(
            &registry,
            fixture.expected.clone(),
            fixture.database.runtime_config.clone(),
            fixture.database.migration_role.clone(),
            fixture.database.runtime_role.clone(),
            audit(&fixture),
        );
        assert!(matches!(
            runtime.purge("projection").await,
            Err(Error::MigrationAuthority)
        ));
        assert!(matches!(
            runtime.inspect("projection").await,
            Err(Error::MigrationAuthority)
        ));
        runtime.audit = None;
        assert!(matches!(
            runtime.inspect("projection").await,
            Err(Error::MigrationAuthority)
        ));
        assert!(
            fixture
                .serves(&registry, "projection", "binding", "grant")
                .await
        );
        assert_eq!(
            operator(&registry, &fixture)
                .inspect("projection")
                .await
                .unwrap()["epoch"],
            bound.epoch.to_string()
        );
        fixture.cleanup().await;
    }

    /// A database whose activation moved since the command opened is not
    /// ready for it; that is neither an outage nor a refused binding.
    #[tokio::test]
    async fn a_moved_activation_is_reported_as_not_ready() {
        let registry = compile_project(&two_projection_project());
        let fixture = Activated::new(&registry).await;
        fixture
            .bind(&registry, "projection", "binding", "grant", 60)
            .await
            .unwrap();
        let mut moved = fixture.expected.clone();
        moved.activation_id = Uuid::new_v4().to_string();
        let mut stale = ExternalProjectionOperatorService::new_for_test(
            &registry,
            moved,
            fixture.database.migration_config.clone(),
            fixture.database.migration_role.clone(),
            fixture.database.runtime_role.clone(),
            audit(&fixture),
        );
        assert!(matches!(
            stale.inspect("projection").await,
            Err(Error::NotReady)
        ));
        assert!(matches!(
            stale.purge("projection").await,
            Err(Error::NotReady)
        ));
        stale.audit = None;
        assert!(matches!(
            stale.inspect("projection").await,
            Err(Error::NotReady)
        ));
        assert!(
            fixture
                .serves(&registry, "projection", "binding", "grant")
                .await
        );
        fixture.cleanup().await;
    }
}
