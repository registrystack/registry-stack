// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use registry_platform_audit::AuditEntry;
use registry_platform_hooks::{delivery::blocked_deliveries_in_transaction, HookHandlerKind};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;
use tokio_postgres::error::SqlState;
use tokio_postgres::NoTls;
use tokio_postgres::{Client, GenericClient, Transaction};
use uuid::Uuid;

use crate::action_continuation::WriteRules;
use crate::event_destination::EventDestinationCompatibilityInventory;
use crate::field_encryption::{FieldEncryptionProvider, FieldEncryptionService, FieldKeyStore};
use crate::generated_ddl::{DdlStatementKind, REFERENCE_LIFECYCLE_COLUMN};
use crate::history_commit::{install_empty_history_baseline, install_history_commit_schema};
use crate::history_migration::{
    ensure_successor_history_ready as ensure_successor_history_ready_state,
    finish_bounded_history_update, finish_reviewed_page_update, prepare_bounded_history_update,
    prepare_reviewed_page_capture,
};
use crate::history_schema::HistorySchemaDescriptor;
use crate::history_store::{
    install_history_schema_store, retain_descriptor, verify_retainable_descriptor,
};
use crate::hooks::prepare_delivery_tables;
use crate::migration_plan::{
    AffectedRowBounds, ReviewedFieldEncryptionHistory, ReviewedMigrationObject,
    ReviewedMigrationObjectKind, ReviewedMigrationStepDescriptor,
    ValidatedReviewedMigrationAssertion, ValidatedReviewedMigrationPlan,
    ValidatedReviewedMigrationStep,
};
use crate::model::{
    CompiledBlindIndex, CompiledEntity, CompiledEventDelivery, CompiledEventOwner, CompiledField,
    CompiledRegistry,
};
use crate::mutation::install_mutation_schema;
use crate::open_work_report::BlockedOpenWork;
use crate::package::{CompiledRegistryMigrationBaseline, MAX_MIGRATION_STATEMENTS};

use super::{
    catalog::{
        fingerprint_catalog, install_registry_state_schema, managed_schema_fingerprint,
        pre_1_0_attachment_verification_present, refuse_missing_engine_state_tables,
        registry_state_shape, reissue_engine_state_grants, snapshot, table_definition,
        verify_active_catalog, verify_managed_catalog, CatalogDifference, CatalogSnapshot,
        ExpectedManagedCatalog, RegistryStateShape,
    },
    config::ConnectionTls,
    migration_ledger::{
        ensure_migration_statement_capacity, in_flight_activation, migration_phase_state,
        record_applied, record_chunk_progress, record_failed, record_postconditions_complete,
        record_preconditions_complete, record_reverted, record_started, record_step_complete,
        statement_checksum, step_progress, verify_open_activation, verify_resumable,
        ActivationPlanKind, MigrationKind, MigrationLedgerEntry, MigrationLedgerStep,
        MigrationLedgerStepKind, MigrationStepProgress,
    },
    schema::{
        execute_compiled_ddl_statement, is_spatial_candidate_view_drop_sql,
        is_spatial_candidate_view_sql, map_pattern_database_error, pattern_field_for_constraint,
        reconcile_compiled_runtime_acl, retire_spatial_bbox_role, transfer_spatial_candidate_views,
    },
    verify_btree_gist, verify_migration_role, verify_postgis_prerequisites, ConnectionConfig,
    ExpectedRegistryIdentity, PostgresKernelError, Result, SqlIdentifier,
};

// These defense-in-depth bounds match the verified package manifest envelope.
const MAX_VERIFIED_DDL_STATEMENTS: usize = MAX_MIGRATION_STATEMENTS;
const MAX_VERIFIED_DDL_STATEMENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_VERIFIED_DDL_STATEMENT_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// Final field-encryption verification must inspect every affected row without
/// materializing an entity in process memory. A live envelope is bounded near
/// 64 KiB, keeping one page near 32 MiB at its declared maximum.
const FIELD_ENCRYPTION_LIVE_VERIFICATION_PAGE_SIZE: i64 = 512;
/// Journal snapshots can reach 3 MiB, so use a smaller page that remains near
/// 48 MiB even when every retained boundary snapshot is at its maximum size.
const FIELD_ENCRYPTION_JOURNAL_VERIFICATION_PAGE_SIZE: i64 = 16;
/// Unique-index preflight values share the live encrypted-value bound. Each
/// page keeps at most about 32 MiB of plaintext in process before retaining
/// only keyed 32-byte digests in the transaction-local database table.
const FIELD_ENCRYPTION_DUPLICATE_PREFLIGHT_PAGE_SIZE: i64 = 512;
const FIELD_ENCRYPTION_PREFLIGHT_SAVEPOINT: &str = "field_encryption_preflight_scan";

/// The fixed finding reported when the live managed schema fingerprint differs
/// from the one an expected package binds. Reconciliation retains the finding
/// without treating it as a lost database connection.
pub(crate) const SCHEMA_FINGERPRINT_FINDING: &str =
    "managed schema fingerprint differs from the expected package";

/// The durable ledger row one maintenance transition records, together with
/// the exact catalog and roles it verifies in the same transaction.
pub(crate) struct MaintenanceTransition<'a> {
    pub ledger: &'a MigrationLedgerEntry,
    pub expected_catalog: &'a ExpectedManagedCatalog,
    pub migration_role: &'a SqlIdentifier,
    pub runtime_role: &'a SqlIdentifier,
}

pub(crate) enum SuccessorCatalogCheck<'a> {
    RetainedRelease {
        catalog: &'a ExpectedManagedCatalog,
        current_installation: Option<&'a ExpectedManagedCatalog>,
        migration_role: &'a SqlIdentifier,
        runtime_role: &'a SqlIdentifier,
    },
    V051ProposalStore(MaintenanceTransition<'a>),
}

/// How long a trial installation waits for one lock.
const TRIAL_LOCK_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a trial installation may take, and so how long it may hold a lock.
const TRIAL_DEADLINE: Duration = Duration::from_secs(15);
/// How much longer the client waits for the answer to the rollback.
const TRIAL_ANSWER_MARGIN: Duration = Duration::from_secs(3);

/// One engine table a successor adds, and the digest
/// [`table_definition`] gives it when only this version installs it.
pub(crate) struct EngineTable<'a> {
    pub name: &'a str,
    pub definition: &'a str,
}

/// What a trial installation says about the change an activation would make.
/// Only `Passed` means every check ran and found nothing.
#[derive(Debug)]
#[cfg_attr(
    not(any(feature = "tooling", all(test, feature = "postgres-test"))),
    expect(
        dead_code,
        reason = "only the tooling decides whether a plan needs a trial"
    )
)]
pub(crate) enum TrialInstallation {
    Passed,
    /// Everything the trial found.
    Failed(Vec<TrialFailure>),
    NotRun(TrialNotRun),
}

#[derive(Debug)]
#[cfg_attr(
    not(any(feature = "tooling", all(test, feature = "postgres-test"))),
    expect(
        dead_code,
        reason = "only the tooling decides whether a plan needs a trial"
    )
)]
pub(crate) enum TrialFailure {
    /// The begin, the installation, or the check of the catalog refused.
    Refused(PostgresKernelError),
    /// These engine tables are there before the installation.
    TablesExist { tables: Vec<String> },
    /// The installation leaves the engine table with another definition, or
    /// without one when it does not create the table.
    TableDefinition {
        table: String,
        measured: Option<String>,
    },
    /// The rows written to this table are not the ones a begin records.
    RowsWritten { table: String },
    /// An object that is not part of the engine table depends on it.
    TableInUse { table: String },
    /// Without the engine tables the installation still changes this.
    Changed(CatalogDifference),
}

/// Why a trial installation says nothing about the change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TrialNotRun {
    /// Another session held a lock the installation needs.
    LockWait,
    /// The trial took longer than it may.
    Deadline,
    /// The database session ended.
    SessionLost,
    /// PostgreSQL does not count written rows while `track_counts` is off.
    RowsNotCounted,
}

/// Why a trial ends before its last check.
enum TrialStop {
    Failed(TrialFailure),
    NotRun(TrialNotRun),
}

impl From<PostgresKernelError> for TrialStop {
    fn from(error: PostgresKernelError) -> Self {
        Self::Failed(TrialFailure::Refused(error))
    }
}

impl From<tokio_postgres::Error> for TrialStop {
    fn from(error: tokio_postgres::Error) -> Self {
        PostgresKernelError::from_statement_error(&error).into()
    }
}

/// What a trial reads before it installs anything.
struct TrialStart {
    accepted_prepared: BTreeSet<String>,
    catalog: CatalogSnapshot,
    rows: BTreeMap<String, WrittenRows>,
}

/// The rows a transaction inserted, updated, and deleted in one table.
type WrittenRows = [i64; 3];

/// The durable maintenance state of the singleton Registry state row, read
/// under the exclusive apply lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MaintenanceSnapshot {
    pub posture: registry_platform_config::Posture,
    pub identity: ExpectedRegistryIdentity,
    pub maintenance_status: String,
    pub maintenance_target_package_digest: Option<String>,
}

/// How far a reviewed plan durably progressed for one pinned target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ReviewedMigrationProgress {
    /// Every precondition, step, and postcondition the ledger binds completed.
    pub closed: bool,
    /// At least one step committed rows, a checkpoint, or its completion.
    pub durable_step_progress: bool,
}

pub(crate) struct PackageDdlStatement<'a> {
    pub sql: &'a str,
    pub checksum: &'a str,
    pub kind: DdlStatementKind,
    pub pattern_field: Option<(&'a str, &'a str)>,
    pub membership_source: Option<&'a str>,
    pub ordinal: i32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReviewedExecutionOutcome {
    Complete,
    Interrupted,
}

/// The borrowed field-encryption key source one field-encryption backfill
/// resolves its data-encryption key through. It carries no authority beyond
/// reading the configured provider during this apply.
pub(crate) struct ReviewedFieldEncryptionContext<'a> {
    pub provider: &'a FieldEncryptionProvider,
    pub secrets: &'a registry_platform_config::SecretResolver,
}

pub(crate) struct ReviewedPackageExecutionRequest<'a> {
    pub registry: &'a CompiledRegistry,
    pub current: &'a ExpectedRegistryIdentity,
    pub target_package_revision: &'a str,
    pub plan: &'a ValidatedReviewedMigrationPlan,
    pub predecessor_baseline: Option<&'a CompiledRegistryMigrationBaseline>,
    pub predecessor_history_descriptor: Option<&'a HistorySchemaDescriptor>,
    pub declares_encrypted_fields: bool,
    pub field_encryption: Option<ReviewedFieldEncryptionContext<'a>>,
    pub runtime_role: &'a SqlIdentifier,
    pub compiler_statements: &'a [PackageDdlStatement<'a>],
    pub ledger: &'a MigrationLedgerEntry,
    pub prior_tables: &'a [String],
    pub candidate_tables: &'a [String],
    pub compiler_lock_timeout: Duration,
    pub compiler_statement_timeout: Duration,
    pub fault_after_committed_chunks: Option<u64>,
}

/// The checks one blind-index re-index step passes before the apply commits.
struct BlindIndexReindexPreflightRequest<'a> {
    service: &'a FieldEncryptionService,
    table: &'a str,
    reindexed: &'a [ReindexedBlindIndex<'a>],
    step_id: &'a str,
    progress: MigrationStepProgress,
    max_total_rows: u64,
}

/// The plan-wide field-encryption checks that run before the apply commits.
struct FieldEncryptionPreflightRequest<'a> {
    registry: &'a CompiledRegistry,
    plan: &'a ValidatedReviewedMigrationPlan,
    predecessor_baseline: Option<&'a CompiledRegistryMigrationBaseline>,
    field_encryption: Option<&'a ReviewedFieldEncryptionContext<'a>>,
    ledger: &'a MigrationLedgerEntry,
}

/// One covered field of a field-encryption backfill step: the successor field
/// that owns the envelope and blind-index columns, paired with the predecessor
/// field that owns the plaintext column being sealed.
pub(crate) struct FieldEncryptionCoveredField<'a> {
    pub(crate) entity_id: &'a str,
    pub(crate) candidate: &'a CompiledField,
    pub(crate) prior: &'a CompiledField,
    pub(crate) blind: Option<&'a CompiledBlindIndex>,
    /// The successor API name reported to the operator.
    pub(crate) api_name: &'a str,
    /// The predecessor API name retained in pre-flip idempotency responses.
    pub(crate) predecessor_api_name: &'a str,
    /// The stable logical field id retained in outbox projections.
    pub(crate) logical_field_id: &'a str,
}

/// One field whose blind-index digests a re-index step re-derives from the
/// stored envelopes: the successor field that owns both columns and the
/// blind index whose normalization list changed.
pub(crate) struct ReindexedBlindIndex<'a> {
    pub(crate) entity_id: &'a str,
    pub(crate) field: &'a CompiledField,
    pub(crate) blind: &'a CompiledBlindIndex,
}

/// The per-chunk request one blind-index re-index execution carries.
struct BlindIndexReindexChunkRequest<'a> {
    step: &'a ValidatedReviewedMigrationStep,
    ledger: &'a MigrationLedgerEntry,
    ledger_step: &'a MigrationLedgerStep,
    table: &'a str,
    reindexed: &'a [ReindexedBlindIndex<'a>],
    service: &'a FieldEncryptionService,
    chunk_size: u32,
    max_total_rows: u64,
    lock_timeout_ms: u64,
    statement_timeout_ms: u64,
}

/// The per-chunk request one field-encryption backfill execution carries.
struct FieldEncryptionChunkRequest<'a> {
    registry: &'a CompiledRegistry,
    step: &'a ValidatedReviewedMigrationStep,
    ledger: &'a MigrationLedgerEntry,
    ledger_step: &'a MigrationLedgerStep,
    descriptor_path: &'a str,
    target_package_revision: &'a str,
    table: &'a str,
    covered: &'a [FieldEncryptionCoveredField<'a>],
    service: &'a FieldEncryptionService,
    history_choice: ReviewedFieldEncryptionHistory,
    chunk_size: u32,
    max_total_rows: u64,
    lock_timeout_ms: u64,
    statement_timeout_ms: u64,
}

struct ReviewedChunkExecutionRequest<'a> {
    registry: &'a CompiledRegistry,
    target_package_revision: &'a str,
    descriptor_path: &'a str,
    step: &'a ValidatedReviewedMigrationStep,
    ledger: &'a MigrationLedgerEntry,
    ledger_step: &'a MigrationLedgerStep,
    table: &'a str,
    chunk_size: u32,
    max_total_rows: u64,
    lock_timeout_ms: u64,
    statement_timeout_ms: u64,
}

/// One covered field's sealed pair for one row: the envelope bytes and the
/// recomputed blind index, each absent when the row carries no value.
type FieldEncryptionSeal = (Option<Vec<u8>>, Option<Vec<u8>>);

/// Stable Registry-scoped PostgreSQL advisory lock key and the posture
/// expected by transactions that use it to open the active Registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegistryLockKey {
    key: i64,
    posture: registry_platform_config::Posture,
}

impl RegistryLockKey {
    pub fn derive(registry_id: &str) -> Result<Self> {
        Self::derive_with_domain(b"breg/advisory-lock/v1/", registry_id)
    }

    pub(crate) fn derive_index_preparation(registry_id: &str) -> Result<Self> {
        Self::derive_with_domain(b"breg/index-prep-lock/v1/", registry_id)
    }

    fn derive_with_domain(domain: &[u8], registry_id: &str) -> Result<Self> {
        if registry_id.is_empty() || registry_id.len() > 255 {
            return Err(PostgresKernelError::Configuration(
                "Registry id is missing or outside its bound",
            ));
        }
        let digest = Sha256::digest([domain, registry_id.as_bytes()].concat());
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&digest[..8]);
        Ok(Self {
            key: i64::from_be_bytes(bytes),
            posture: registry_platform_config::Posture::Production,
        })
    }

    /// Attach the process posture without changing the PostgreSQL lock key.
    #[must_use]
    pub fn for_posture(self, posture: registry_platform_config::Posture) -> Self {
        Self { posture, ..self }
    }

    pub fn get(self) -> i64 {
        self.key
    }

    pub(crate) fn posture(self) -> registry_platform_config::Posture {
        self.posture
    }
}

/// One unpooled connection holding the session-level exclusive apply lock.
pub struct DedicatedApplyConnection {
    client: Client,
    connection_task: JoinHandle<()>,
    lock_key: RegistryLockKey,
    locked: bool,
    verified_migration_role: bool,
    migration_role: Option<SqlIdentifier>,
}

impl DedicatedApplyConnection {
    #[cfg(feature = "postgres-test")]
    pub async fn acquire(
        config: &ConnectionConfig,
        lock_key: RegistryLockKey,
        lock_timeout: Duration,
    ) -> Result<Self> {
        Self::acquire_inner(config, lock_key, lock_timeout, None, None).await
    }

    /// Acquires the product apply connection only after proving that it uses
    /// the exact configured migration role. Role verification deliberately
    /// precedes the maintenance transition, control-plane bootstrap, and DDL.
    pub(crate) async fn acquire_for_verified_package(
        config: &ConnectionConfig,
        lock_key: RegistryLockKey,
        migration_role: &SqlIdentifier,
        lock_timeout: Duration,
        statement_timeout: Duration,
    ) -> Result<Self> {
        Self::acquire_inner(
            config,
            lock_key,
            lock_timeout,
            Some(migration_role),
            Some(statement_timeout),
        )
        .await
    }

    pub(crate) fn client_for_activation_inspection(&self) -> &Client {
        &self.client
    }

    /// A transaction for the activation guard, which rolls it back.
    pub(crate) async fn activation_guard_transaction(
        &mut self,
    ) -> Result<tokio_postgres::Transaction<'_>> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        Ok(self.client.transaction().await?)
    }

    async fn acquire_inner(
        config: &ConnectionConfig,
        lock_key: RegistryLockKey,
        lock_timeout: Duration,
        migration_role: Option<&SqlIdentifier>,
        statement_timeout: Option<Duration>,
    ) -> Result<Self> {
        validate_timeout(
            lock_timeout,
            Duration::from_secs(300),
            "apply lock timeout must be between 1 millisecond and 5 minutes",
        )?;
        if let Some(timeout) = statement_timeout {
            validate_timeout(
                timeout,
                MAX_VERIFIED_DDL_STATEMENT_TIMEOUT,
                "verified DDL statement timeout must be between 1 millisecond and 1 hour",
            )?;
        }
        let (client, connection_task) = connect_dedicated(config).await?;
        if let Some(role) = migration_role {
            verify_migration_role(&client, role).await?;
        }
        client
            .execute(
                "SELECT pg_catalog.set_config('search_path',
                         'pg_catalog, registry_internal, registry_data, pg_temp', false)",
                &[],
            )
            .await?;
        set_session_timeout(&client, "lock_timeout", lock_timeout).await?;
        if let Some(timeout) = statement_timeout {
            set_session_timeout(&client, "statement_timeout", timeout).await?;
        }
        // Every failure other than a held lock keeps its own refusal.
        client
            .execute("SELECT pg_catalog.pg_advisory_lock($1)", &[&lock_key.get()])
            .await
            .map_err(|error| {
                if lock_wait_ended(&error) {
                    PostgresKernelError::MigrationLockHeld
                } else {
                    PostgresKernelError::RegistryUnavailable
                }
            })?;
        Ok(Self {
            client,
            connection_task,
            lock_key,
            locked: true,
            verified_migration_role: migration_role.is_some(),
            migration_role: migration_role.cloned(),
        })
    }

    /// Executes already package-verified DDL atomically while retaining the
    /// dedicated session-level apply lock.
    #[cfg(any(test, feature = "postgres-test"))]
    #[allow(dead_code)]
    pub(crate) async fn execute_verified_ddl(
        &mut self,
        statements: &[&str],
        statement_timeout: Duration,
    ) -> Result<()> {
        validate_verified_ddl_request(self.locked, statements, statement_timeout)?;
        let transaction = self.client.transaction().await?;
        let timeout_millis = u64::try_from(statement_timeout.as_millis()).map_err(|_| {
            PostgresKernelError::Configuration(
                "verified DDL statement timeout is outside PostgreSQL bounds",
            )
        })?;
        transaction
            .execute(
                "SELECT set_config('statement_timeout', $1, true)",
                &[&format!("{timeout_millis}ms")],
            )
            .await?;
        for statement in statements {
            if let Err(error) = transaction.batch_execute(statement).await {
                transaction.rollback().await?;
                return Err(PostgresKernelError::from_statement_error(&error));
            }
        }
        transaction.commit().await?;
        Ok(())
    }

    /// Executes only the ordered, checksum-bound successor statements carried
    /// by a verified package. Its DDL and runtime grants commit only after
    /// the exact target catalog verifies in this same transaction. A refusal
    /// rolls them back while the earlier durable maintenance target stays pinned.
    /// Reviewed plans keep their separate durable chunk contract.
    pub(crate) async fn execute_successor_package_ddl(
        &mut self,
        registry: &CompiledRegistry,
        statements: &[PackageDdlStatement<'_>],
        target: &ExpectedRegistryIdentity,
        transition: MaintenanceTransition<'_>,
        statement_timeout: Duration,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        target.validate()?;
        validate_package_ddl(statements, statement_timeout)?;
        let runtime_role = transition.runtime_role;
        let transaction = self.client.transaction().await?;
        set_local_statement_timeout(&transaction, statement_timeout).await?;
        // A predecessor installed before generated identifiers has no
        // allocation tables. Install them before the first seed statement.
        if statements
            .iter()
            .any(|statement| is_generated_identifier_seed(statement))
        {
            crate::generated_identifiers::install(&transaction, runtime_role)
                .await
                .map_err(|_| PostgresKernelError::Connection)?;
        }
        for statement in statements {
            validate_statement_checksum(statement)?;
            if statement.kind == DdlStatementKind::Index
                && super::prepared_indexes::try_adopt_prepared_index(
                    &transaction,
                    statement.sql,
                    statement.checksum,
                )
                .await?
            {
                continue;
            }
            if let Err(error) = execute_compiled_ddl_statement(
                &transaction,
                statement.sql,
                statement.kind,
                statement.pattern_field,
                statement.membership_source,
                runtime_role,
            )
            .await
            {
                transaction.rollback().await?;
                return Err(error);
            }
            if statement.kind == DdlStatementKind::Table {
                if let Some(entity_id) = hierarchy_closure_table_entity_id(registry, statement.sql)
                {
                    if let Err(error) =
                        fill_existing_hierarchy_in(&transaction, registry, entity_id).await
                    {
                        transaction.rollback().await?;
                        return Err(error);
                    }
                }
            }
        }
        let verified = async {
            install_engine_objects_in(
                &transaction,
                registry,
                runtime_role,
                transition.expected_catalog,
            )
            .await?;
            verify_managed_catalog(
                &transaction,
                target,
                transition.expected_catalog,
                transition.migration_role,
                runtime_role,
            )
            .await
        }
        .await;
        if let Err(error) = verified {
            transaction.rollback().await?;
            return Err(error);
        }
        transaction.commit().await?;
        Ok(())
    }

    /// Reconciles engine-owned schema and runtime grants without executing
    /// package DDL. It commits only if the managed catalog matches the exact
    /// verified target in the same transaction.
    pub(crate) async fn reconcile_exact_target_catalog(
        &mut self,
        registry: &CompiledRegistry,
        target: &ExpectedRegistryIdentity,
        transition: MaintenanceTransition<'_>,
        statement_timeout: Duration,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        target.validate()?;
        validate_timeout(
            statement_timeout,
            MAX_VERIFIED_DDL_STATEMENT_TIMEOUT,
            "verified DDL statement timeout must be between 1 millisecond and 1 hour",
        )?;
        let transaction = self.client.transaction().await?;
        set_local_statement_timeout(&transaction, statement_timeout).await?;
        let runtime_role = transition.runtime_role;
        let verified = async {
            install_engine_objects_in(
                &transaction,
                registry,
                runtime_role,
                transition.expected_catalog,
            )
            .await?;
            verify_managed_catalog(
                &transaction,
                target,
                transition.expected_catalog,
                transition.migration_role,
                runtime_role,
            )
            .await
        }
        .await;
        if let Err(error) = verified {
            transaction.rollback().await?;
            return Err(error);
        }
        transaction.commit().await?;
        Ok(())
    }

    /// Executes the AST-validated reviewed plan and only its package-derived
    /// compiler DDL. Every durable checkpoint is committed with the exact
    /// chunk update that advances it.
    pub(crate) async fn execute_reviewed_package_plan(
        &mut self,
        request: ReviewedPackageExecutionRequest<'_>,
    ) -> Result<ReviewedExecutionOutcome> {
        let ReviewedPackageExecutionRequest {
            registry,
            current,
            target_package_revision,
            plan,
            predecessor_baseline,
            predecessor_history_descriptor,
            declares_encrypted_fields,
            field_encryption,
            runtime_role,
            compiler_statements,
            ledger,
            prior_tables,
            candidate_tables,
            compiler_lock_timeout,
            compiler_statement_timeout,
            fault_after_committed_chunks,
        } = request;
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        ledger.validate()?;
        if plan.migrations().is_empty() {
            return Err(PostgresKernelError::RegistryUnavailable);
        }

        // The first key belongs to this target. Keep it provisional until
        // encryption preflight and the reviewed preconditions have passed.
        let mut transaction = self.client.transaction().await?;
        if declares_encrypted_fields {
            let context = field_encryption
                .as_ref()
                .ok_or(PostgresKernelError::RegistryUnavailable)?;
            Self::activate_field_encryption_key_state_in(
                &transaction,
                context,
                registry,
                target_package_revision,
            )
            .await?;
        }
        ensure_successor_history_ready_state(&transaction, current, predecessor_history_descriptor)
            .await
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        retain_descriptor(&transaction, registry, target_package_revision)
            .await
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        Self::field_encryption_preflight(
            &mut transaction,
            FieldEncryptionPreflightRequest {
                registry,
                plan,
                predecessor_baseline,
                field_encryption: field_encryption.as_ref(),
                ledger,
            },
        )
        .await?;
        Self::execute_reviewed_assertion_phase(&transaction, plan, ledger, prior_tables, false)
            .await?;
        transaction.commit().await?;

        self.execute_reviewed_compiler_steps(
            registry,
            compiler_statements,
            ledger,
            compiler_lock_timeout,
            compiler_statement_timeout,
            false,
            runtime_role,
        )
        .await?;
        let refresh_views = compiler_statements.iter().any(|statement| {
            statement.kind == DdlStatementKind::View
                && !is_spatial_candidate_view_sql(statement.sql)
        });
        let post_manual_compiler_steps = compiler_statements
            .iter()
            .any(|statement| compiler_statement_runs_after_reviewed_steps(statement));
        if refresh_views {
            self.drop_managed_read_views(compiler_lock_timeout, compiler_statement_timeout)
                .await?;
        }

        let mut committed_chunks = 0_u64;
        for (migration_index, migration) in plan.migrations().iter().enumerate() {
            let migration_ordinal = i32::try_from(migration_index + 1)
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
            for (step_index, step) in migration.steps.iter().enumerate() {
                let step_ordinal = i32::try_from(step_index)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
                let ledger_step = ledger_step(ledger, migration_ordinal, step_ordinal)?;
                match &step.descriptor {
                    ReviewedMigrationStepDescriptor::TransactionalSql { affected_rows, .. } => {
                        if ledger_step.kind != MigrationLedgerStepKind::TransactionalSql {
                            return Err(PostgresKernelError::RegistryUnavailable);
                        }
                        self.execute_reviewed_transactional_step(
                            registry,
                            target_package_revision,
                            &migration.descriptor_path,
                            step,
                            affected_rows.as_ref(),
                            ledger,
                            ledger_step,
                            migration.descriptor.lock_timeout_ms,
                            migration.descriptor.statement_timeout_ms,
                        )
                        .await?;
                    }
                    ReviewedMigrationStepDescriptor::ChunkedBackfill {
                        entity_id,
                        chunk_size,
                        max_total_rows,
                        lock_timeout_ms,
                        statement_timeout_ms,
                        ..
                    } => {
                        if ledger_step.kind != MigrationLedgerStepKind::ChunkedBackfill {
                            return Err(PostgresKernelError::RegistryUnavailable);
                        }
                        let table = &registry
                            .entities()
                            .get(entity_id)
                            .ok_or(PostgresKernelError::RegistryUnavailable)?
                            .physical_table;
                        loop {
                            let advanced = self
                                .execute_reviewed_chunk(ReviewedChunkExecutionRequest {
                                    registry,
                                    target_package_revision,
                                    descriptor_path: &migration.descriptor_path,
                                    step,
                                    ledger,
                                    ledger_step,
                                    table,
                                    chunk_size: *chunk_size,
                                    max_total_rows: *max_total_rows,
                                    lock_timeout_ms: *lock_timeout_ms,
                                    statement_timeout_ms: *statement_timeout_ms,
                                })
                                .await?;
                            if !advanced {
                                break;
                            }
                            committed_chunks = committed_chunks
                                .checked_add(1)
                                .ok_or(PostgresKernelError::RegistryUnavailable)?;
                            if fault_after_committed_chunks == Some(committed_chunks) {
                                return Ok(ReviewedExecutionOutcome::Interrupted);
                            }
                        }
                    }
                    ReviewedMigrationStepDescriptor::FieldEncryptionBackfill {
                        entity_id,
                        chunk_size,
                        max_total_rows,
                        lock_timeout_ms,
                        statement_timeout_ms,
                        ..
                    } => {
                        if ledger_step.kind != MigrationLedgerStepKind::FieldEncryptionBackfill {
                            return Err(PostgresKernelError::RegistryUnavailable);
                        }
                        let context = field_encryption
                            .as_ref()
                            .ok_or(PostgresKernelError::RegistryUnavailable)?;
                        if step.descriptor.is_blind_index_reindex() {
                            let service = Self::open_field_encryption_service(
                                &self.client,
                                context,
                                registry,
                            )
                            .await?;
                            let reindexed =
                                reindexed_blind_index_fields(registry, entity_id, step)?;
                            let table = &registry
                                .entities()
                                .get(entity_id)
                                .ok_or(PostgresKernelError::RegistryUnavailable)?
                                .physical_table;
                            loop {
                                let advanced = self
                                    .execute_blind_index_reindex_chunk(
                                        BlindIndexReindexChunkRequest {
                                            step,
                                            ledger,
                                            ledger_step,
                                            table,
                                            reindexed: &reindexed,
                                            service: &service,
                                            chunk_size: *chunk_size,
                                            max_total_rows: *max_total_rows,
                                            lock_timeout_ms: *lock_timeout_ms,
                                            statement_timeout_ms: *statement_timeout_ms,
                                        },
                                    )
                                    .await?;
                                if !advanced {
                                    break;
                                }
                                committed_chunks = committed_chunks
                                    .checked_add(1)
                                    .ok_or(PostgresKernelError::RegistryUnavailable)?;
                                if fault_after_committed_chunks == Some(committed_chunks) {
                                    return Ok(ReviewedExecutionOutcome::Interrupted);
                                }
                            }
                            continue;
                        }
                        let history_choice = migration
                            .descriptor
                            .history
                            .ok_or(PostgresKernelError::RegistryUnavailable)?;
                        let service =
                            Self::open_field_encryption_service(&self.client, context, registry)
                                .await?;
                        let covered = covered_field_encryption_fields(
                            registry,
                            predecessor_baseline,
                            entity_id,
                            step,
                        )?;
                        let table = &registry
                            .entities()
                            .get(entity_id)
                            .ok_or(PostgresKernelError::RegistryUnavailable)?
                            .physical_table;
                        loop {
                            let advanced = self
                                .execute_field_encryption_chunk(FieldEncryptionChunkRequest {
                                    registry,
                                    step,
                                    ledger,
                                    ledger_step,
                                    descriptor_path: &migration.descriptor_path,
                                    target_package_revision,
                                    table,
                                    covered: &covered,
                                    service: &service,
                                    history_choice,
                                    chunk_size: *chunk_size,
                                    max_total_rows: *max_total_rows,
                                    lock_timeout_ms: *lock_timeout_ms,
                                    statement_timeout_ms: *statement_timeout_ms,
                                })
                                .await?;
                            if !advanced {
                                break;
                            }
                            committed_chunks = committed_chunks
                                .checked_add(1)
                                .ok_or(PostgresKernelError::RegistryUnavailable)?;
                            if fault_after_committed_chunks == Some(committed_chunks) {
                                return Ok(ReviewedExecutionOutcome::Interrupted);
                            }
                        }
                    }
                }
            }
        }

        if post_manual_compiler_steps {
            self.execute_reviewed_compiler_steps(
                registry,
                compiler_statements,
                ledger,
                compiler_lock_timeout,
                compiler_statement_timeout,
                true,
                runtime_role,
            )
            .await?;
        }
        let transaction = self.client.transaction().await?;
        Self::execute_reviewed_assertion_phase(&transaction, plan, ledger, candidate_tables, true)
            .await?;
        // A plan that committed a step can only go forward, and is completable
        // once the catalog is the target's, so the delivery tables close with
        // it. They are not the package's own tables, so the operator's limits
        // apply and not those of its author. A plan without a committed step
        // can still go back, which needs the active package's catalog.
        if reviewed_migration_progress_in(&transaction, ledger)
            .await?
            .durable_step_progress
        {
            set_local_duration_timeouts(
                &transaction,
                compiler_lock_timeout,
                compiler_statement_timeout,
            )
            .await?;
            prepare_delivery_tables(&transaction).await?;
        }
        transaction.commit().await?;
        Ok(ReviewedExecutionOutcome::Complete)
    }

    async fn execute_reviewed_assertion_phase(
        transaction: &Transaction<'_>,
        plan: &ValidatedReviewedMigrationPlan,
        ledger: &MigrationLedgerEntry,
        tables: &[String],
        postconditions: bool,
    ) -> Result<()> {
        let phase = migration_phase_state(transaction, ledger).await?;
        if if postconditions {
            phase.postconditions_complete
        } else {
            phase.preconditions_complete
        } {
            return Ok(());
        }
        if postconditions && !phase.preconditions_complete {
            return Err(PostgresKernelError::RegistryUnavailable);
        }

        let first = plan
            .migrations()
            .first()
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        set_local_migration_timeouts(
            transaction,
            first.descriptor.lock_timeout_ms,
            first.descriptor.statement_timeout_ms,
        )
        .await?;
        set_force_row_security(transaction, tables, false).await?;
        for migration in plan.migrations() {
            set_local_migration_timeouts(
                transaction,
                migration.descriptor.lock_timeout_ms,
                migration.descriptor.statement_timeout_ms,
            )
            .await?;
            let assertions = if postconditions {
                &migration.post_assertions
            } else {
                &migration.pre_assertions
            };
            for assertion in assertions {
                execute_boolean_assertion(transaction, assertion).await?;
            }
        }
        set_force_row_security(transaction, tables, true).await?;
        if postconditions {
            record_postconditions_complete(transaction, ledger).await?;
        } else {
            record_preconditions_complete(transaction, ledger).await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_reviewed_compiler_steps(
        &mut self,
        registry: &CompiledRegistry,
        statements: &[PackageDdlStatement<'_>],
        ledger: &MigrationLedgerEntry,
        lock_timeout: Duration,
        statement_timeout: Duration,
        views: bool,
        runtime_role: &SqlIdentifier,
    ) -> Result<()> {
        validate_timeout(
            lock_timeout,
            Duration::from_secs(300),
            "compiler DDL lock timeout is outside its bound",
        )?;
        validate_timeout(
            statement_timeout,
            MAX_VERIFIED_DDL_STATEMENT_TIMEOUT,
            "compiler DDL statement timeout is outside its bound",
        )?;
        for statement in statements
            .iter()
            .filter(|statement| compiler_statement_runs_after_reviewed_steps(statement) == views)
        {
            validate_statement_checksum(statement)?;
            let ledger_step = ledger_step(ledger, 0, statement.ordinal)?;
            if ledger_step.kind != MigrationLedgerStepKind::CompilerDdl
                || ledger_step.checksum != statement.checksum
            {
                return Err(PostgresKernelError::RegistryUnavailable);
            }
            let transaction = self.client.transaction().await?;
            set_local_duration_timeouts(&transaction, lock_timeout, statement_timeout).await?;
            let complete = step_progress(&transaction, ledger, ledger_step)
                .await?
                .complete;
            let rerun_when_complete = views
                && statement.kind == DdlStatementKind::View
                && !is_spatial_candidate_view_sql(statement.sql);
            if complete && !rerun_when_complete {
                transaction.commit().await?;
                continue;
            }
            // The first generated identifier may need an allocation store.
            // Its install, retained-value seed, and checkpoint commit together.
            if is_generated_identifier_seed(statement) {
                crate::generated_identifiers::install(&transaction, runtime_role)
                    .await
                    .map_err(|_| PostgresKernelError::Connection)?;
            }
            // An adopted index already exists. Its adoption commits with the
            // step, so a retry finds both or neither.
            let adopted = statement.kind == DdlStatementKind::Index
                && super::prepared_indexes::try_adopt_prepared_index(
                    &transaction,
                    statement.sql,
                    statement.checksum,
                )
                .await?;
            if !adopted {
                execute_compiled_ddl_statement(
                    &transaction,
                    statement.sql,
                    statement.kind,
                    statement.pattern_field,
                    statement.membership_source,
                    runtime_role,
                )
                .await?;
            }
            if statement.kind == DdlStatementKind::Table {
                if let Some(entity_id) = hierarchy_closure_table_entity_id(registry, statement.sql)
                {
                    fill_existing_hierarchy_in(&transaction, registry, entity_id).await?;
                }
            }
            if !complete {
                record_step_complete(&transaction, ledger, ledger_step, 0).await?;
            }
            transaction.commit().await?;
        }
        Ok(())
    }

    async fn drop_managed_read_views(
        &mut self,
        lock_timeout: Duration,
        statement_timeout: Duration,
    ) -> Result<()> {
        let transaction = self.client.transaction().await?;
        set_local_duration_timeouts(&transaction, lock_timeout, statement_timeout).await?;
        drop_managed_read_view_set(&transaction).await?;
        transaction.commit().await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)] // The ledger and history use distinct verified bindings.
    async fn execute_reviewed_transactional_step(
        &mut self,
        registry: &CompiledRegistry,
        target_package_revision: &str,
        descriptor_path: &str,
        step: &ValidatedReviewedMigrationStep,
        affected_bounds: Option<&AffectedRowBounds>,
        ledger: &MigrationLedgerEntry,
        ledger_step: &MigrationLedgerStep,
        lock_timeout_ms: u64,
        statement_timeout_ms: u64,
    ) -> Result<()> {
        if step.sha256 != statement_checksum(&step.sql) || ledger_step.checksum != step.sha256 {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        let transaction = self.client.transaction().await?;
        set_local_migration_timeouts(&transaction, lock_timeout_ms, statement_timeout_ms).await?;
        if step_progress(&transaction, ledger, ledger_step)
            .await?
            .complete
        {
            transaction.commit().await?;
            return Ok(());
        }

        let objects = match &step.descriptor {
            ReviewedMigrationStepDescriptor::TransactionalSql { objects, .. }
            | ReviewedMigrationStepDescriptor::ChunkedBackfill { objects, .. }
            | ReviewedMigrationStepDescriptor::FieldEncryptionBackfill { objects, .. } => objects,
        };
        for object in objects {
            let Some((entity_id, field_id)) =
                pattern_field_for_constraint(registry, &object.physical_name)
            else {
                continue;
            };
            if let Some(pattern) = &registry.entities()[entity_id].fields[field_id].pattern {
                // A reviewed replacement also validates native syntax when
                // the target table is empty. PostgreSQL evaluates the exact
                // candidate expression, as in the compiler installer.
                transaction
                    .query_one("SELECT '' ~ $1::text", &[pattern])
                    .await
                    .map_err(|error| {
                        map_pattern_database_error(error, Some((entity_id, field_id)))
                    })?;
            }
        }

        let affected = if let Some(bounds) = affected_bounds {
            let tables = step_tables(step)?;
            set_force_row_security(&transaction, &tables, false).await?;
            let history_capture =
                prepare_bounded_history_update(&transaction, registry, descriptor_path, step)
                    .await
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
            let affected = transaction
                .execute(&step.sql, &[])
                .await
                .map_err(|error| map_reviewed_pattern_error(error, registry, step))?;
            if affected < bounds.min || affected > bounds.max {
                return Err(PostgresKernelError::RegistryUnavailable);
            }
            finish_bounded_history_update(
                &transaction,
                registry,
                target_package_revision,
                history_capture,
            )
            .await
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
            set_force_row_security(&transaction, &tables, true).await?;
            affected
        } else {
            let tables = live_reference_validation_tables(&transaction, step, objects).await?;
            // FK validation must inspect retained rows as well as active
            // rows. Both endpoints need owner visibility, with exclusive
            // table locks until FORCE RLS is restored or this step rolls back.
            set_force_row_security(&transaction, &tables, false).await?;
            transaction
                .batch_execute(&step.sql)
                .await
                .map_err(|error| map_reviewed_pattern_error(error, registry, step))?;
            set_force_row_security(&transaction, &tables, true).await?;
            0
        };
        record_step_complete(&transaction, ledger, ledger_step, affected).await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn execute_reviewed_chunk(
        &mut self,
        request: ReviewedChunkExecutionRequest<'_>,
    ) -> Result<bool> {
        let ReviewedChunkExecutionRequest {
            registry,
            target_package_revision,
            descriptor_path,
            step,
            ledger,
            ledger_step,
            table,
            chunk_size,
            max_total_rows,
            lock_timeout_ms,
            statement_timeout_ms,
        } = request;
        if step.sha256 != statement_checksum(&step.sql)
            || ledger_step.checksum != step.sha256
            || chunk_size == 0
            || max_total_rows == 0
        {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        let table = SqlIdentifier::parse(table)?;
        let transaction = self.client.transaction().await?;
        set_local_migration_timeouts(&transaction, lock_timeout_ms, statement_timeout_ms).await?;
        let progress = step_progress(&transaction, ledger, ledger_step).await?;
        if progress.complete {
            transaction.commit().await?;
            return Ok(false);
        }
        if progress.affected_rows > max_total_rows {
            return Err(PostgresKernelError::RegistryUnavailable);
        }

        set_force_row_security(&transaction, &[table.as_str().to_owned()], false).await?;
        let limit = i64::from(chunk_size);
        let select_sql = format!(
            "SELECT record_id
             FROM registry_data.{}
             WHERE ($1::pg_catalog.uuid IS NULL OR record_id > $1)
             ORDER BY record_id
             LIMIT $2
             FOR UPDATE",
            table.quoted()
        );
        let rows = transaction
            .query(&select_sql, &[&progress.checkpoint_record_id, &limit])
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
        let ids = rows
            .iter()
            .map(|row| row.try_get::<_, Uuid>(0))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        if ids.is_empty() {
            set_force_row_security(&transaction, &[table.as_str().to_owned()], true).await?;
            record_step_complete(&transaction, ledger, ledger_step, progress.affected_rows).await?;
            transaction.commit().await?;
            return Ok(false);
        }
        let selected =
            u64::try_from(ids.len()).map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        let total = progress
            .affected_rows
            .checked_add(selected)
            .filter(|total| *total <= max_total_rows)
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        // Each chunk journals the rows it changed as one history commit in
        // the chunk's own transaction, so a resumed backfill never journals a
        // committed chunk twice.
        let capture =
            prepare_reviewed_page_capture(&transaction, registry, descriptor_path, step, &ids)
                .await
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        let affected = transaction
            .execute(&step.sql, &[&ids])
            .await
            .map_err(|error| map_reviewed_pattern_error(error, registry, step))?;
        if affected != selected {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        finish_reviewed_page_update(&transaction, registry, target_package_revision, capture)
            .await
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        set_force_row_security(&transaction, &[table.as_str().to_owned()], true).await?;
        let checkpoint = ids
            .last()
            .copied()
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        record_chunk_progress(&transaction, ledger, ledger_step, checkpoint, total).await?;
        transaction.commit().await?;
        Ok(true)
    }

    /// Activate the package's field-encryption key state on the dedicated
    /// migration connection. Runtime startup and diagnostics are read-only;
    /// only governed apply may select the first custodian.
    pub(crate) async fn activate_field_encryption_key_state(
        &self,
        context: &ReviewedFieldEncryptionContext<'_>,
        registry: &CompiledRegistry,
        target_package_revision: &str,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        Self::activate_field_encryption_key_state_in(
            &self.client,
            context,
            registry,
            target_package_revision,
        )
        .await
    }

    async fn activate_field_encryption_key_state_in(
        store: &impl FieldKeyStore,
        context: &ReviewedFieldEncryptionContext<'_>,
        registry: &CompiledRegistry,
        target_package_revision: &str,
    ) -> Result<()> {
        FieldEncryptionService::activate(
            context.provider,
            registry.registry_id(),
            target_package_revision,
            context.secrets,
            store,
        )
        .await
        .map(drop)
        .map_err(|_| PostgresKernelError::RegistryUnavailable)
    }

    /// Open the singleton selected by package apply so preflight and backfill
    /// verify that the configured provider can read the stored key.
    async fn open_field_encryption_service(
        store: &impl FieldKeyStore,
        context: &ReviewedFieldEncryptionContext<'_>,
        registry: &CompiledRegistry,
    ) -> Result<FieldEncryptionService> {
        FieldEncryptionService::open_existing(
            context.provider,
            registry.registry_id(),
            context.secrets,
            store,
        )
        .await
        .map_err(|_| PostgresKernelError::RegistryUnavailable)
    }

    /// Run field-encryption preflight for all remaining steps before the
    /// reviewed preconditions, compiler DDL, and read-view drop. A refusal
    /// rolls back first-key selection by this attempt, leaving earlier
    /// checkpoints intact. A resume skips steps the ledger records complete.
    async fn field_encryption_preflight(
        transaction: &mut Transaction<'_>,
        request: FieldEncryptionPreflightRequest<'_>,
    ) -> Result<()> {
        let FieldEncryptionPreflightRequest {
            registry,
            plan,
            predecessor_baseline,
            field_encryption,
            ledger,
        } = request;
        let mut service = None;
        for (migration_index, migration) in plan.migrations().iter().enumerate() {
            let migration_ordinal = i32::try_from(migration_index + 1)
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
            for (step_index, step) in migration.steps.iter().enumerate() {
                let ReviewedMigrationStepDescriptor::FieldEncryptionBackfill {
                    entity_id,
                    max_total_rows,
                    ..
                } = &step.descriptor
                else {
                    continue;
                };
                let step_ordinal = i32::try_from(step_index)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
                let ledger_step = ledger_step(ledger, migration_ordinal, step_ordinal)?;
                if ledger_step.kind != MigrationLedgerStepKind::FieldEncryptionBackfill {
                    return Err(PostgresKernelError::RegistryUnavailable);
                }
                let progress = step_progress(transaction, ledger, ledger_step).await?;
                if progress.complete {
                    continue;
                }
                let context = field_encryption.ok_or(PostgresKernelError::RegistryUnavailable)?;
                if service.is_none() {
                    service = Some(
                        Self::open_field_encryption_service(transaction, context, registry).await?,
                    );
                }
                let service = service
                    .as_ref()
                    .ok_or(PostgresKernelError::RegistryUnavailable)?;
                let table = &registry
                    .entities()
                    .get(entity_id)
                    .ok_or(PostgresKernelError::RegistryUnavailable)?
                    .physical_table;
                if step.descriptor.is_blind_index_reindex() {
                    let reindexed = reindexed_blind_index_fields(registry, entity_id, step)?;
                    Self::blind_index_reindex_preflight(
                        transaction,
                        BlindIndexReindexPreflightRequest {
                            service,
                            table,
                            reindexed: &reindexed,
                            step_id: &ledger_step.step_id,
                            progress,
                            max_total_rows: *max_total_rows,
                        },
                    )
                    .await?;
                    continue;
                }
                let history_choice = migration
                    .descriptor
                    .history
                    .ok_or(PostgresKernelError::RegistryUnavailable)?;
                let covered = covered_field_encryption_fields(
                    registry,
                    predecessor_baseline,
                    entity_id,
                    step,
                )?;
                Self::refuse_retained_plaintext_proposal_snapshots(
                    transaction,
                    history_choice,
                    &covered,
                )
                .await?;
                Self::field_encryption_duplicate_preflight(transaction, service, table, &covered)
                    .await?;
            }
        }
        Ok(())
    }

    /// Refuse the whole step, before any sealing, when normalizing two
    /// existing records onto one unique blind index would collide. The refusal
    /// names record ids only, never field values, and caps the named set so a
    /// bulk collision cannot flood an operator surface.
    async fn field_encryption_duplicate_preflight(
        parent: &mut Transaction<'_>,
        service: &FieldEncryptionService,
        table: &str,
        covered: &[FieldEncryptionCoveredField<'_>],
    ) -> Result<()> {
        if !covered
            .iter()
            .any(|field| field.blind.is_some_and(|blind| blind.unique))
        {
            return Ok(());
        }
        let table = SqlIdentifier::parse(table)?;
        let projection = covered
            .iter()
            .map(|field| prior_plaintext_projection(field.prior))
            .collect::<Vec<_>>()
            .join(", ");
        let select_sql = format!(
            "SELECT record_id, {projection}
             FROM registry_data.{}
             WHERE ($1::uuid IS NULL OR record_id > $1::uuid)
             ORDER BY record_id
             LIMIT $2",
            table.quoted()
        );
        // Roll back scan-local temporary tables and settings without
        // discarding the provisional field key in the parent transaction.
        let transaction = parent
            .savepoint(FIELD_ENCRYPTION_PREFLIGHT_SAVEPOINT)
            .await?;
        // The migration role owns the table, but every prior step leaves FORCE
        // ROW LEVEL SECURITY on, which would subject this read to the default
        // deny and hide the rows whose duplicates must refuse the step.
        set_force_row_security(&transaction, &[table.as_str().to_owned()], false).await?;
        // Blind indexes are derived from text the projection renders in the
        // session time zone, so pin it exactly as the runtime read path does.
        transaction
            .execute("SELECT set_config('TimeZone', 'UTC', true)", &[])
            .await?;
        prepare_unique_blind_index_preflight(&transaction).await?;
        let mut after_record_id: Option<Uuid> = None;
        loop {
            let rows = transaction
                .query(
                    &select_sql,
                    &[
                        &after_record_id,
                        &FIELD_ENCRYPTION_DUPLICATE_PREFLIGHT_PAGE_SIZE,
                    ],
                )
                .await
                .map_err(|_| PostgresKernelError::Connection)?;
            if rows.is_empty() {
                break;
            }
            for (field_index, field) in covered.iter().enumerate() {
                let Some(blind) = field.blind.filter(|blind| blind.unique) else {
                    continue;
                };
                let mut digests = Vec::with_capacity(rows.len());
                let mut record_ids = Vec::with_capacity(rows.len());
                for row in &rows {
                    let record_id: Uuid = row
                        .try_get(0)
                        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
                    let value = row
                        .try_get::<_, Option<Value>>(field_index + 1)
                        .map_err(|_| PostgresKernelError::RegistryUnavailable)?
                        .unwrap_or(Value::Null);
                    let Some(plaintext) = field_plaintext_string(field.prior, &value)? else {
                        continue;
                    };
                    digests.push(
                        service
                            .blind_index(
                                field.entity_id,
                                field.candidate.id.as_str(),
                                &FieldEncryptionService::normalize(
                                    &blind.normalization,
                                    &plaintext,
                                ),
                            )
                            .to_vec(),
                    );
                    record_ids.push(record_id);
                }
                let field_slot = i16::try_from(field_index)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
                let duplicates = record_unique_blind_index_page(
                    &transaction,
                    field_slot,
                    &digests,
                    &record_ids,
                    64,
                )
                .await?;
                if !duplicates.is_empty() {
                    return Err(PostgresKernelError::FieldEncryptionBlindCollision {
                        entity_id: field.entity_id.to_owned(),
                        record_ids: duplicates,
                    });
                }
            }
            after_record_id = Some(
                rows.last()
                    .and_then(|row| row.try_get(0).ok())
                    .ok_or(PostgresKernelError::RegistryUnavailable)?,
            );
        }
        set_force_row_security(&transaction, &[table.as_str().to_owned()], true).await?;
        transaction
            .rollback()
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
        parent
            .batch_execute(&format!(
                "RELEASE SAVEPOINT {FIELD_ENCRYPTION_PREFLIGHT_SAVEPOINT}"
            ))
            .await?;
        Ok(())
    }

    /// Refuse the whole re-index, before any digest changes, when two records'
    /// re-derived digests would collide on a unique blind index, or when the
    /// step would walk more rows than its reviewed `maxTotalRows` and so stop
    /// partway with mixed digests. A collision names the first colliding field's
    /// record ids only, never field values, and caps the named set.
    async fn blind_index_reindex_preflight(
        parent: &mut Transaction<'_>,
        request: BlindIndexReindexPreflightRequest<'_>,
    ) -> Result<()> {
        let BlindIndexReindexPreflightRequest {
            service,
            table,
            reindexed,
            step_id,
            progress,
            max_total_rows,
        } = request;
        let transaction = parent
            .savepoint(FIELD_ENCRYPTION_PREFLIGHT_SAVEPOINT)
            .await?;
        let scan = scan_blind_index_reindex(
            &transaction,
            service,
            table,
            reindexed,
            progress.checkpoint_record_id,
        )
        .await?;
        let entity_id = reindexed
            .first()
            .map(|field| field.entity_id)
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        if let Some(record_ids) = scan
            .duplicate_record_ids
            .into_iter()
            .find(|record_ids| !record_ids.is_empty())
        {
            return Err(PostgresKernelError::FieldEncryptionBlindCollision {
                entity_id: entity_id.to_owned(),
                record_ids,
            });
        }
        // A resumed step has already walked `affected_rows` rows up to its
        // checkpoint; the scan counts the rows after it.
        let row_count = progress
            .affected_rows
            .checked_add(scan.remaining_rows)
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        if row_count > max_total_rows {
            return Err(PostgresKernelError::BlindIndexReindexRowLimit {
                entity_id: entity_id.to_owned(),
                step_id: step_id.to_owned(),
                row_count,
                maximum_total_rows: max_total_rows,
            });
        }
        transaction
            .rollback()
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
        parent
            .batch_execute(&format!(
                "RELEASE SAVEPOINT {FIELD_ENCRYPTION_PREFLIGHT_SAVEPOINT}"
            ))
            .await?;
        Ok(())
    }

    /// Re-derive the blind-index digests of one keyset chunk from the stored
    /// envelopes and advance the durable cursor, in one transaction. Record
    /// content, envelopes, and history are untouched: only the digest columns
    /// of the covered fields change, and on a unique lookup a later row's
    /// stale digest equal to a new one is cleared first. The draining chunk,
    /// which selects no rows, closes the step.
    async fn execute_blind_index_reindex_chunk(
        &mut self,
        request: BlindIndexReindexChunkRequest<'_>,
    ) -> Result<bool> {
        let BlindIndexReindexChunkRequest {
            step,
            ledger,
            ledger_step,
            table,
            reindexed,
            service,
            chunk_size,
            max_total_rows,
            lock_timeout_ms,
            statement_timeout_ms,
        } = request;
        if step.sha256 != statement_checksum(&step.sql)
            || ledger_step.checksum != step.sha256
            || chunk_size == 0
            || max_total_rows == 0
        {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        let table = SqlIdentifier::parse(table)?;
        let transaction = self.client.transaction().await?;
        set_local_migration_timeouts(&transaction, lock_timeout_ms, statement_timeout_ms).await?;
        let progress = step_progress(&transaction, ledger, ledger_step).await?;
        if progress.complete {
            transaction.commit().await?;
            return Ok(false);
        }
        if progress.affected_rows > max_total_rows {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        set_force_row_security(&transaction, &[table.as_str().to_owned()], false).await?;
        let envelopes = reindexed_envelope_projection(reindexed);
        let select_sql = format!(
            "SELECT record_id, {envelopes}
             FROM registry_data.{}
             WHERE ($1::pg_catalog.uuid IS NULL OR record_id > $1)
             ORDER BY record_id
             LIMIT $2
             FOR UPDATE",
            table.quoted()
        );
        let limit = i64::from(chunk_size);
        let rows = transaction
            .query(&select_sql, &[&progress.checkpoint_record_id, &limit])
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
        if rows.is_empty() {
            set_force_row_security(&transaction, &[table.as_str().to_owned()], true).await?;
            record_step_complete(&transaction, ledger, ledger_step, progress.affected_rows).await?;
            transaction.commit().await?;
            return Ok(false);
        }
        let selected =
            u64::try_from(rows.len()).map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        let total = progress
            .affected_rows
            .checked_add(selected)
            .filter(|total| *total <= max_total_rows)
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        let assignments = reindexed
            .iter()
            .enumerate()
            .map(|(index, field)| {
                format!(
                    "{} = ${}",
                    crate::generated_ddl::quote_identifier(&field.blind.physical_name),
                    index + 2
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let update_sql = format!(
            "UPDATE registry_data.{} SET {assignments} WHERE record_id = $1",
            table.quoted()
        );
        let mut rederived = Vec::with_capacity(rows.len());
        for row in &rows {
            let record_id: Uuid = row
                .try_get(0)
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
            let digests = reindexed
                .iter()
                .enumerate()
                .map(|(index, field)| rederived_digest(service, field, row, index))
                .collect::<Result<Vec<_>>>()?;
            rederived.push((record_id, digests));
        }
        clear_stale_unique_digests(
            &transaction,
            &table,
            reindexed,
            progress.checkpoint_record_id,
            &rederived,
        )
        .await?;
        let mut checkpoint = None;
        for (record_id, digests) in &rederived {
            let mut parameters: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![record_id];
            parameters.extend(
                digests
                    .iter()
                    .map(|digest| digest as &(dyn tokio_postgres::types::ToSql + Sync)),
            );
            let changed = transaction
                .execute(&update_sql, &parameters)
                .await
                .map_err(|_| PostgresKernelError::Connection)?;
            if changed != 1 {
                return Err(PostgresKernelError::RegistryUnavailable);
            }
            checkpoint = Some(*record_id);
        }
        set_force_row_security(&transaction, &[table.as_str().to_owned()], true).await?;
        record_chunk_progress(
            &transaction,
            ledger,
            ledger_step,
            checkpoint.ok_or(PostgresKernelError::RegistryUnavailable)?,
            total,
        )
        .await?;
        transaction.commit().await?;
        Ok(true)
    }

    /// Phase 1 cannot safely reinterpret retained Proposal copies after
    /// a plaintext-to-envelope boundary. Refuse before the first chunk commits,
    /// while the operator-facing preflight counts identify what must be cleared.
    async fn refuse_retained_plaintext_proposal_snapshots(
        transaction: &Transaction<'_>,
        history_choice: ReviewedFieldEncryptionHistory,
        covered: &[FieldEncryptionCoveredField<'_>],
    ) -> Result<()> {
        if history_choice != ReviewedFieldEncryptionHistory::RetainPlaintextHistory {
            return Ok(());
        }
        // A frozen effect target keeps the snake-case member names of its tagged
        // form (`entity_id`); guard targets and other frozen members are camelCase.
        for field in covered {
            let retained: bool = transaction
                .query_one(
                    "SELECT
                         EXISTS (
                             SELECT 1
                               FROM registry_internal.registry_proposal_targets
                              WHERE target_entity_id = $1
                                AND (base_snapshot ? $2 OR after_snapshot ? $2)
                         )
                         OR EXISTS (
                             SELECT 1
                               FROM registry_internal.registry_proposal_submissions AS proposal
                              WHERE proposal.snapshot IS NOT NULL
                                AND (
                                    EXISTS (
                                        SELECT 1
                                          FROM jsonb_array_elements(
                                              COALESCE(
                                                  proposal.snapshot -> 'effects',
                                                  '[]'::jsonb
                                              )
                                          ) AS effect
                                          CROSS JOIN LATERAL jsonb_array_elements(
                                              COALESCE(
                                                  effect -> 'fieldChanges',
                                                  '[]'::jsonb
                                              )
                                          ) AS field_change
                                         WHERE effect -> 'target' ->> 'entity_id' = $1
                                           AND field_change ->> 'field' = $2
                                    )
                                    OR EXISTS (
                                        SELECT 1
                                          FROM jsonb_array_elements(
                                              COALESCE(
                                                  proposal.snapshot #> '{applicationPreconditions,targets}',
                                                  '[]'::jsonb
                                              )
                                          ) AS guard
                                         WHERE guard ->> 'entityId' = $1
                                           AND guard -> 'values' ? $2
                                    )
                                )
                         )",
                    &[&field.entity_id, &field.candidate.id.as_str()],
                )
                .await
                .map_err(|_| PostgresKernelError::Connection)?
                .get(0);
            if retained {
                return Err(
                    PostgresKernelError::FieldEncryptionRetainedProposalSnapshots {
                        entity_id: field.entity_id.to_owned(),
                        field_id: field.candidate.id.clone(),
                    },
                );
            }
        }
        Ok(())
    }

    /// Seal one chunk of rows: select the keyset page under lock, capture its
    /// pre-change history shape, seal every covered field's plaintext into the
    /// envelope and blind-index columns, journal the change as first-class
    /// internal revisions, and advance the durable cursor, all in one
    /// transaction. The draining chunk, which selects no rows, instead runs the
    /// pre-drop content verification, records the flip boundary rows, and
    /// closes the step.
    async fn execute_field_encryption_chunk(
        &mut self,
        request: FieldEncryptionChunkRequest<'_>,
    ) -> Result<bool> {
        let FieldEncryptionChunkRequest {
            registry,
            step,
            ledger,
            ledger_step,
            descriptor_path,
            target_package_revision,
            table,
            covered,
            service,
            history_choice,
            chunk_size,
            max_total_rows,
            lock_timeout_ms,
            statement_timeout_ms,
        } = request;
        if step.sha256 != statement_checksum(&step.sql)
            || ledger_step.checksum != step.sha256
            || chunk_size == 0
            || max_total_rows == 0
        {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        let table = SqlIdentifier::parse(table)?;
        let transaction = self.client.transaction().await?;
        set_local_migration_timeouts(&transaction, lock_timeout_ms, statement_timeout_ms).await?;
        let progress = step_progress(&transaction, ledger, ledger_step).await?;
        if progress.complete {
            transaction.commit().await?;
            return Ok(false);
        }
        if progress.affected_rows > max_total_rows {
            return Err(PostgresKernelError::RegistryUnavailable);
        }

        set_force_row_security(&transaction, &[table.as_str().to_owned()], false).await?;
        // Plaintext text, journal projections, and the sealed-value check all
        // render typed columns through the session time zone; pin it to the
        // same UTC the runtime read path pins.
        transaction
            .execute("SELECT set_config('TimeZone', 'UTC', true)", &[])
            .await?;

        let prior_projection = covered
            .iter()
            .map(|field| prior_plaintext_projection(field.prior))
            .collect::<Vec<_>>()
            .join(", ");
        let limit = i64::from(chunk_size);
        let select_sql = format!(
            "SELECT record_id, {prior_projection}
             FROM registry_data.{}
             WHERE ($1::pg_catalog.uuid IS NULL OR record_id > $1)
             ORDER BY record_id
             LIMIT $2
             FOR UPDATE",
            table.quoted()
        );
        let rows = transaction
            .query(&select_sql, &[&progress.checkpoint_record_id, &limit])
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
        if rows.is_empty() {
            // Draining chunk: verify stored content before any reviewed DROP
            // COLUMN can run, record the flip boundary, and close the step in
            // this one transaction so a failure leaves the step resumable.
            let history_commit_position = transaction
                .query_one(
                    "SELECT latest_position
                       FROM registry_internal.registry_commit_head
                      WHERE singleton
                      FOR UPDATE",
                    &[],
                )
                .await
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?
                .get::<_, i64>(0)
                .checked_add(1)
                .ok_or(PostgresKernelError::RegistryUnavailable)?;
            for field in covered {
                let verification = verify_field_encryption_content(
                    &transaction,
                    service,
                    field,
                    &table,
                    target_package_revision,
                )
                .await?;
                record_field_encryption_flip(
                    &transaction,
                    field,
                    target_package_revision,
                    history_choice,
                    history_commit_position,
                    &verification,
                )
                .await?;
            }
            set_force_row_security(&transaction, &[table.as_str().to_owned()], true).await?;
            record_step_complete(&transaction, ledger, ledger_step, progress.affected_rows).await?;
            transaction.commit().await?;
            return Ok(false);
        }

        let ids = rows
            .iter()
            .map(|row| row.try_get::<_, Uuid>(0))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        let selected =
            u64::try_from(ids.len()).map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        let total = progress
            .affected_rows
            .checked_add(selected)
            .filter(|total| *total <= max_total_rows)
            .ok_or(PostgresKernelError::RegistryUnavailable)?;

        let capture =
            prepare_reviewed_page_capture(&transaction, registry, descriptor_path, step, &ids)
                .await
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?;

        let update_sql = field_encryption_update_statement(&table, covered);
        for (row_index, record_id) in ids.iter().enumerate() {
            let mut parameters: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![record_id];
            let mut seals: Vec<FieldEncryptionSeal> = Vec::new();
            let mut any_value = false;
            for (field_index, field) in covered.iter().enumerate() {
                let value = rows[row_index]
                    .try_get::<_, Option<Value>>(field_index + 1)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?
                    .unwrap_or(Value::Null);
                let Some(plaintext) = field_plaintext_string(field.prior, &value)? else {
                    seals.push((None, None));
                    continue;
                };
                let envelope = service
                    .seal(
                        field.entity_id,
                        field.candidate.id.as_str(),
                        &record_id.to_string(),
                        plaintext.as_bytes(),
                    )
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
                let blind = field.blind.map(|blind| {
                    service.blind_index(
                        field.entity_id,
                        field.candidate.id.as_str(),
                        &FieldEncryptionService::normalize(&blind.normalization, &plaintext),
                    )
                });
                seals.push((Some(envelope), blind.map(|index| index.to_vec())));
                any_value = true;
            }
            if !any_value {
                // Every covered field is null for this row: nothing to seal,
                // so no revision, no envelope, and no blind index.
                continue;
            }
            for ((envelope, blind), field) in seals.iter().zip(covered) {
                parameters.push(envelope);
                if field.blind.is_some() {
                    parameters.push(blind);
                }
            }
            let changed = transaction
                .execute(&update_sql, &parameters)
                .await
                .map_err(|_| PostgresKernelError::Connection)?;
            if changed != 1 {
                return Err(PostgresKernelError::RegistryUnavailable);
            }
        }

        finish_reviewed_page_update(&transaction, registry, target_package_revision, capture)
            .await
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        set_force_row_security(&transaction, &[table.as_str().to_owned()], true).await?;
        let checkpoint = ids
            .last()
            .copied()
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        record_chunk_progress(&transaction, ledger, ledger_step, checkpoint, total).await?;
        transaction.commit().await?;
        Ok(true)
    }

    /// Commits the engine-owned storage, compiler DDL, and runtime privileges
    /// only after the resulting catalog matches the exact initial target.
    /// The state and ledger control plane is already committed.
    pub(crate) async fn execute_initial_package_ddl(
        &mut self,
        registry: &CompiledRegistry,
        statements: &[PackageDdlStatement<'_>],
        target: &ExpectedRegistryIdentity,
        transition: MaintenanceTransition<'_>,
        statement_timeout: Duration,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        verify_initial_ledger(target, transition.ledger)?;
        let transaction = self.client.transaction().await?;
        let verified = async {
            execute_initial_package_ddl_in(
                &transaction,
                registry,
                &target.activation_id,
                statements,
                transition.migration_role,
                transition.runtime_role,
                statement_timeout,
            )
            .await?;
            verify_managed_catalog(
                &transaction,
                target,
                transition.expected_catalog,
                transition.migration_role,
                transition.runtime_role,
            )
            .await
        }
        .await;
        if let Err(error) = verified {
            transaction.rollback().await?;
            return Err(error);
        }
        transaction.commit().await?;
        Ok(())
    }

    /// Runs the begin, the initial DDL, and the runtime grants a fresh
    /// initial activation runs, in one transaction it rolls back, and
    /// returns the schema fingerprint the resulting catalog would have, so a
    /// package that declares another fingerprint is refused before
    /// maintenance begins rather than after its DDL committed.
    pub(crate) async fn rehearse_initial_schema_fingerprint(
        &mut self,
        registry: &CompiledRegistry,
        target: &ExpectedRegistryIdentity,
        ledger: &MigrationLedgerEntry,
        statements: &[PackageDdlStatement<'_>],
        runtime_role: &SqlIdentifier,
        statement_timeout: Duration,
    ) -> Result<String> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        verify_initial_ledger(target, ledger)?;
        let migration_role = self
            .migration_role
            .clone()
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        let transaction = self.client.transaction().await?;
        let measured = async {
            begin_initial_in(&transaction, target, ledger, runtime_role).await?;
            execute_initial_package_ddl_in(
                &transaction,
                registry,
                &target.activation_id,
                statements,
                &migration_role,
                runtime_role,
                statement_timeout,
            )
            .await?;
            reconcile_runtime_acl_in(&transaction, registry, runtime_role).await?;
            managed_schema_fingerprint(
                &transaction,
                runtime_role,
                &ExpectedManagedCatalog::compiled(registry),
            )
            .await
        }
        .await;
        transaction.rollback().await?;
        measured
    }

    /// Verifies current successor history under the dedicated apply lock.
    pub(crate) async fn ensure_successor_history_ready(
        &mut self,
        current: &ExpectedRegistryIdentity,
        predecessor_history_descriptor: Option<&HistorySchemaDescriptor>,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        let transaction = self.client.transaction().await?;
        ensure_successor_history_ready_state(&transaction, current, predecessor_history_descriptor)
            .await
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        transaction.commit().await?;
        Ok(())
    }

    /// Checks the retained predecessor and the ability to retain the target
    /// descriptor without changing the history store.
    pub(crate) async fn verify_reconciliation_history(
        &mut self,
        current: &ExpectedRegistryIdentity,
        predecessor_history_descriptor: Option<&HistorySchemaDescriptor>,
        registry: &CompiledRegistry,
        package_revision: &str,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        let transaction = self
            .client
            .build_transaction()
            .read_only(true)
            .start()
            .await?;
        ensure_successor_history_ready_state(&transaction, current, predecessor_history_descriptor)
            .await
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        verify_retainable_descriptor(&transaction, registry, package_revision)
            .await
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        transaction.commit().await?;
        Ok(())
    }

    pub(crate) async fn verify_compiled_prerequisites(
        &self,
        registry: &CompiledRegistry,
        runtime_role: &SqlIdentifier,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        verify_compiled_prerequisites_for_client(
            &self.client,
            registry,
            self.migration_role
                .as_ref()
                .ok_or(PostgresKernelError::RegistryUnavailable)?,
            runtime_role,
        )
        .await
    }

    /// Activates a re-apply that changes only the roles the registry serves
    /// with. The move of each spatial candidate view to the serving bbox
    /// role, the control-plane and runtime grants, the retirement of the
    /// runtime role the activation stops serving with and of its bbox role,
    /// and the activation commit in one transaction, so a refused activation
    /// leaves the role the ledger still names with every view and grant it
    /// serves with, and the role it would have served with holds nothing.
    #[allow(clippy::too_many_arguments)] // Proposal carry needs the verified predecessor beside the ledger inputs.
    pub(crate) async fn activate_role_change(
        &mut self,
        registry: &CompiledRegistry,
        predecessor: Option<&crate::package::VerifiedPredecessorPackage>,
        events: crate::proposal_events::ActivationEventCapture<'_>,
        current: Option<&ExpectedRegistryIdentity>,
        target: &ExpectedRegistryIdentity,
        transition: MaintenanceTransition<'_>,
        retired_runtime_role: Option<&SqlIdentifier>,
    ) -> Result<SettledOpenWork> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        target.validate()?;
        transition.ledger.validate()?;
        let transaction = self.client.transaction().await?;
        if let Some(retired) = retired_runtime_role {
            transfer_spatial_candidate_views(
                &transaction,
                registry,
                retired,
                transition.runtime_role,
            )
            .await?;
        }
        install_registry_state_schema(&transaction, transition.runtime_role).await?;
        install_history_schema_store(&transaction, transition.runtime_role)
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
        reconcile_package_runtime_acl_in(
            &transaction,
            registry,
            transition.runtime_role,
            transition.expected_catalog,
        )
        .await?;
        if let Some(retired) = retired_runtime_role {
            retire_runtime_role_in(
                &transaction,
                registry,
                retired,
                transition.migration_role,
                transition.runtime_role,
            )
            .await?;
        }
        let mut settled =
            activate_verified_package_in(&transaction, registry, current, None, target, transition)
                .await?;
        super::timer::reconcile_record_timer_bindings(
            &transaction,
            registry,
            &target.activation_id,
        )
        .await?;
        record_action_continuations_in(&transaction, registry, predecessor, current, target)
            .await?;
        settled.blocked.proposals = finish_proposal_activation_in(
            &transaction,
            registry,
            predecessor,
            &crate::proposal_retention::OpenWorkStatements::new(),
            &BTreeSet::new(),
            events,
            current,
            target,
        )
        .await?;
        transaction.commit().await?;
        Ok(settled)
    }

    /// Bootstraps only durable state and ledger structures, then records the
    /// initial applying state before any entity or mutation DDL can run.
    pub(crate) async fn begin_initial_package(
        &mut self,
        target: &ExpectedRegistryIdentity,
        ledger: &MigrationLedgerEntry,
        runtime_role: &SqlIdentifier,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        verify_initial_ledger(target, ledger)?;
        let transaction = self.client.transaction().await?;
        begin_initial_in(&transaction, target, ledger, runtime_role).await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Runs every check and write [`Self::begin_initial_package`] runs, in
    /// one transaction it rolls back, so a plan reports what the begin would
    /// refuse and leaves the database as it was.
    pub(crate) async fn rehearse_initial_package(
        &mut self,
        target: &ExpectedRegistryIdentity,
        ledger: &MigrationLedgerEntry,
        runtime_role: &SqlIdentifier,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        verify_initial_ledger(target, ledger)?;
        let transaction = self.client.transaction().await?;
        let rehearsed = begin_initial_in(&transaction, target, ledger, runtime_role).await;
        transaction.rollback().await?;
        rehearsed
    }

    /// The kernel state shape this database holds.
    pub(crate) async fn registry_state_shape(&mut self) -> Result<RegistryStateShape> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        Ok(registry_state_shape(&self.client).await?)
    }

    /// Whether the database carries the attachment verification shape a
    /// pre-1.0 release installed.
    pub(crate) async fn pre_1_0_attachment_verification_present(&mut self) -> Result<bool> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        Ok(pre_1_0_attachment_verification_present(&self.client).await?)
    }

    /// The first way the split-role runtime role could write the activation
    /// ledger or the registry state, read under the apply lock.
    pub(crate) async fn runtime_write_authority(
        &mut self,
        migration_role: &SqlIdentifier,
        runtime_role: &SqlIdentifier,
    ) -> Result<Option<super::RuntimeWriteAuthority>> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        super::find_runtime_write_authority(&self.client, migration_role, runtime_role).await
    }

    /// Whether the split-role runtime role lacks a grant the compiled catalog
    /// gives it, read under the apply lock.
    pub(crate) async fn runtime_grants_missing(
        &mut self,
        runtime_role: &SqlIdentifier,
        expected_catalog: &ExpectedManagedCatalog,
    ) -> Result<bool> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        super::runtime_grants_missing(&self.client, runtime_role, expected_catalog).await
    }

    /// Records or resumes a successor only when the durable source identity,
    /// exact target, ordered checksums, and activation all agree.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn begin_successor_package(
        &mut self,
        registry: &CompiledRegistry,
        predecessor: Option<&CompiledRegistryMigrationBaseline>,
        current: &ExpectedRegistryIdentity,
        target: &ExpectedRegistryIdentity,
        ledger: &MigrationLedgerEntry,
        event_destination_compatibility_inventory: Option<&EventDestinationCompatibilityInventory>,
        catalog_check: Option<SuccessorCatalogCheck<'_>>,
        target_catalog: &ExpectedManagedCatalog,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        validate_successor_ledger(current, target, ledger)?;
        let transaction = self.client.transaction().await?;
        let began = async {
            let fresh = begin_successor_in(
                &transaction,
                registry,
                predecessor,
                current,
                target,
                ledger,
                event_destination_compatibility_inventory,
                catalog_check,
            )
            .await?;
            // The checks after the DDL refuse an unusable index too, but by
            // then the registry is in maintenance. A resumed activation is
            // already there.
            if fresh {
                super::prepared_indexes::verify_managed_indexes_valid(
                    &transaction,
                    target_catalog.declared_indexes(),
                    super::prepared_indexes::UnfinishedIndexes::Refuse,
                )
                .await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = began {
            transaction.rollback().await?;
            return Err(error);
        }
        transaction.commit().await?;
        Ok(())
    }

    /// Rehearses successor begin in a transaction it rolls back, leaving the
    /// current catalog and state unchanged when planning.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn rehearse_successor_package(
        &mut self,
        registry: &CompiledRegistry,
        predecessor: Option<&CompiledRegistryMigrationBaseline>,
        current: &ExpectedRegistryIdentity,
        target: &ExpectedRegistryIdentity,
        ledger: &MigrationLedgerEntry,
        event_destination_compatibility_inventory: Option<&EventDestinationCompatibilityInventory>,
        catalog_check: Option<SuccessorCatalogCheck<'_>>,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        validate_successor_ledger(current, target, ledger)?;
        let transaction = self.client.transaction().await?;
        let rehearsed = async {
            begin_successor_in(
                &transaction,
                registry,
                predecessor,
                current,
                target,
                ledger,
                event_destination_compatibility_inventory,
                catalog_check,
            )
            .await
            .map(|_| ())
        }
        .await;
        transaction.rollback().await?;
        rehearsed
    }

    /// Installs a successor's engine objects in a transaction it always rolls
    /// back, and reports whether the installation adds the named engine tables
    /// and changes nothing else. An error means the arguments do not belong
    /// together. Whatever the database answers is part of the outcome.
    ///
    /// The transaction locks the tables the installation touches, so it has
    /// limits of its own. PostgreSQL ends a session that reaches the deadline,
    /// which undoes the trial and frees the registry lock even if this process
    /// is gone. After that the connection only accepts [`Self::release`].
    #[cfg_attr(
        not(any(feature = "tooling", all(test, feature = "postgres-test"))),
        expect(
            dead_code,
            reason = "only the tooling decides whether a plan needs a trial"
        )
    )]
    #[allow(
        clippy::too_many_arguments,
        reason = "the begin it tries takes the same arguments"
    )]
    pub(crate) async fn try_successor_installation(
        &mut self,
        registry: &CompiledRegistry,
        predecessor: Option<&CompiledRegistryMigrationBaseline>,
        current: &ExpectedRegistryIdentity,
        target: &ExpectedRegistryIdentity,
        transition: MaintenanceTransition<'_>,
        event_destination_compatibility_inventory: Option<&EventDestinationCompatibilityInventory>,
        catalog_check: Option<SuccessorCatalogCheck<'_>>,
        engine_tables: &[EngineTable<'_>],
    ) -> Result<TrialInstallation> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        validate_successor_ledger(current, target, transition.ledger)?;
        let started = Instant::now();
        let mut failures = Vec::new();
        let trial = async {
            let transaction = self.client.transaction().await?;
            let tried = async {
                let before = start_trial_in(&transaction, &transition, engine_tables).await?;
                begin_successor_in(
                    &transaction,
                    registry,
                    predecessor,
                    current,
                    target,
                    transition.ledger,
                    event_destination_compatibility_inventory,
                    catalog_check,
                )
                .await?;
                install_engine_objects_in(
                    &transaction,
                    registry,
                    transition.runtime_role,
                    transition.expected_catalog,
                )
                .await?;
                finish_trial_in(
                    &transaction,
                    target,
                    &transition,
                    engine_tables,
                    &before,
                    &mut failures,
                )
                .await
            }
            .await;
            transaction.rollback().await?;
            Ok::<_, PostgresKernelError>(tried)
        };
        let answered = tokio::time::timeout(TRIAL_DEADLINE + TRIAL_ANSWER_MARGIN, trial)
            .await
            .unwrap_or(Err(PostgresKernelError::Connection));
        let elapsed = started.elapsed();
        let not_run = match answered {
            Ok(Ok(())) => None,
            Ok(Err(TrialStop::NotRun(reason))) => Some(reason),
            Ok(Err(TrialStop::Failed(TrialFailure::Refused(error))))
                if trial_lock_wait_ended(&error, elapsed) =>
            {
                Some(TrialNotRun::LockWait)
            }
            Ok(Err(TrialStop::Failed(failure))) => {
                failures.push(failure);
                None
            }
            // Without an answer to the rollback the session is over or out of
            // reach, and PostgreSQL frees the registry lock with it.
            Err(_) => {
                self.connection_task.abort();
                self.locked = false;
                Some(if elapsed >= TRIAL_DEADLINE {
                    TrialNotRun::Deadline
                } else {
                    TrialNotRun::SessionLost
                })
            }
        };
        Ok(match not_run {
            _ if !failures.is_empty() => TrialInstallation::Failed(failures),
            Some(reason) => TrialInstallation::NotRun(reason),
            None => TrialInstallation::Passed,
        })
    }

    /// Records maintenance in its own committed transaction while retaining
    /// the session lock.
    #[cfg(feature = "postgres-test")]
    pub async fn mark_applying(
        &mut self,
        current: &ExpectedRegistryIdentity,
        target_package_digest: &str,
    ) -> Result<()> {
        current.validate()?;
        if target_package_digest.is_empty() {
            return Err(PostgresKernelError::Configuration(
                "apply target package digest must be non-empty",
            ));
        }
        let transaction = self.client.transaction().await?;
        let changed = transaction
            .execute(
                "UPDATE registry_internal.registry_state
                 SET maintenance_status = 'applying', maintenance_target_package_digest = $1,
                     updated_at = transaction_timestamp()
                 WHERE singleton
                   AND maintenance_status = 'ready'
                   AND package_id = $2
                   AND database_id = $3
                   AND active_package_digest = $4
                   AND active_activation_id = $5
                   AND schema_fingerprint = $6",
                &[
                    &target_package_digest,
                    &current.package_id,
                    &current.database_id,
                    &current.package_digest,
                    &current.activation_uuid()?,
                    &current.schema_fingerprint,
                ],
            )
            .await?;
        if changed != 1 {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        transaction.commit().await?;
        Ok(())
    }

    /// Confirms that a durable failed apply is being resumed for the exact
    /// previous active identity and the same maintenance target. The failed
    /// state is deliberately left unchanged.
    #[cfg(any(test, feature = "postgres-test"))]
    #[allow(dead_code)]
    pub(crate) async fn resume_failed(
        &mut self,
        current: &ExpectedRegistryIdentity,
        target_package_digest: &str,
    ) -> Result<()> {
        validate_failed_resume_request(self.locked, current, target_package_digest)?;
        let transaction = self.client.transaction().await?;
        let accepted = transaction
            .query_opt(
                "SELECT 1
                 FROM registry_internal.registry_state
                 WHERE singleton
                   AND maintenance_status = 'failed'
                   AND maintenance_target_package_digest = $1
                   AND package_id = $2
                   AND database_id = $3
                   AND active_package_digest = $4
                   AND active_activation_id = $5
                   AND schema_fingerprint = $6
                 FOR UPDATE",
                &[
                    &target_package_digest,
                    &current.package_id,
                    &current.database_id,
                    &current.package_digest,
                    &current.activation_uuid()?,
                    &current.schema_fingerprint,
                ],
            )
            .await?;
        if accepted.is_none() {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        transaction.commit().await?;
        Ok(())
    }

    /// Atomically records the immutable applied-ledger outcome and makes the
    /// exact package digest and its activation ready after catalog verification
    /// and retention of the exact history descriptor. Answers what it did to
    /// the open work. `rewritten` names the Record types the reviewed
    /// migration rewrote.
    #[allow(clippy::too_many_arguments)] // Proposal carry needs the verified predecessor beside the ledger inputs.
    pub(crate) async fn activate_verified_package(
        &mut self,
        registry: &CompiledRegistry,
        predecessor: Option<&crate::package::VerifiedPredecessorPackage>,
        statements: &crate::proposal_retention::OpenWorkStatements,
        rewritten: &BTreeSet<String>,
        events: crate::proposal_events::ActivationEventCapture<'_>,
        current: Option<&ExpectedRegistryIdentity>,
        predecessor_history_descriptor: Option<&HistorySchemaDescriptor>,
        target: &ExpectedRegistryIdentity,
        transition: MaintenanceTransition<'_>,
    ) -> Result<SettledOpenWork> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        target.validate()?;
        transition.ledger.validate()?;
        let transaction = self.client.transaction().await?;
        let mut settled = activate_verified_package_in(
            &transaction,
            registry,
            current,
            predecessor_history_descriptor,
            target,
            transition,
        )
        .await?;
        super::timer::reconcile_record_timer_bindings(
            &transaction,
            registry,
            &target.activation_id,
        )
        .await?;
        record_action_continuations_in(&transaction, registry, predecessor, current, target)
            .await?;
        settled.blocked.proposals = finish_proposal_activation_in(
            &transaction,
            registry,
            predecessor,
            statements,
            rewritten,
            events,
            current,
            target,
        )
        .await?;
        transaction.commit().await?;
        Ok(settled)
    }

    /// Activates the target only after exact package-catalog verification in
    /// the same transaction as the Registry state transition.
    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub async fn activate_for_catalog(
        &mut self,
        target: &ExpectedRegistryIdentity,
        expected_catalog: &ExpectedManagedCatalog,
        migration_role: &SqlIdentifier,
        runtime_role: &SqlIdentifier,
    ) -> Result<()> {
        ensure_apply_lock(self.locked)?;
        let transaction = self.client.transaction().await?;
        target.validate()?;
        verify_managed_catalog(
            &transaction,
            target,
            expected_catalog,
            migration_role,
            runtime_role,
        )
        .await?;
        let changed = transaction
            .execute(
                "UPDATE registry_internal.registry_state
                 SET active_package_digest = $1,
                     active_activation_id = $2,
                     schema_fingerprint = $3,
                     maintenance_status = 'ready',
                     maintenance_target_package_digest = NULL,
                     updated_at = transaction_timestamp()
                 WHERE singleton
                   AND package_id = $4
                   AND database_id = $5
                   AND maintenance_status IN ('applying', 'failed')
                   AND maintenance_target_package_digest = $1
                   AND active_activation_id <> $2",
                &[
                    &target.package_digest,
                    &target.activation_uuid()?,
                    &target.schema_fingerprint,
                    &target.package_id,
                    &target.database_id,
                ],
            )
            .await?;
        if changed != 1 {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        transaction.commit().await?;
        Ok(())
    }

    /// Test-only compiled activation seam. It retains the same catalog and
    /// exclusive-lock checks as [`Self::activate_for_catalog`] and additionally
    /// advances the engine-owned timer binding inventory in that transaction.
    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub async fn activate_compiled_for_catalog(
        &mut self,
        registry: &CompiledRegistry,
        target: &ExpectedRegistryIdentity,
        expected_catalog: &ExpectedManagedCatalog,
        migration_role: &SqlIdentifier,
        runtime_role: &SqlIdentifier,
    ) -> Result<()> {
        ensure_apply_lock(self.locked)?;
        let transaction = self.client.transaction().await?;
        target.validate()?;
        reconcile_runtime_acl_in(&transaction, registry, runtime_role).await?;
        verify_managed_catalog(
            &transaction,
            target,
            expected_catalog,
            migration_role,
            runtime_role,
        )
        .await?;
        let changed = transaction
            .execute(
                "UPDATE registry_internal.registry_state
                 SET active_package_digest = $1,
                     active_activation_id = $2,
                     schema_fingerprint = $3,
                     maintenance_status = 'ready',
                     maintenance_target_package_digest = NULL,
                     updated_at = transaction_timestamp()
                 WHERE singleton
                   AND package_id = $4
                   AND database_id = $5
                   AND maintenance_status IN ('applying', 'failed')
                   AND maintenance_target_package_digest = $1
                   AND active_activation_id <> $2",
                &[
                    &target.package_digest,
                    &target.activation_uuid()?,
                    &target.schema_fingerprint,
                    &target.package_id,
                    &target.database_id,
                ],
            )
            .await?;
        if changed != 1 {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        super::timer::reconcile_record_timer_bindings(
            &transaction,
            registry,
            &target.activation_id,
        )
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Leaves a durable failed-maintenance state. There is intentionally no
    /// API that clears failed maintenance without a reconciled activation.
    #[cfg(feature = "postgres-test")]
    pub async fn mark_failed(&mut self) -> Result<()> {
        let transaction = self.client.transaction().await?;
        let changed = transaction
            .execute(
                "UPDATE registry_internal.registry_state
                 SET maintenance_status = 'failed', updated_at = transaction_timestamp()
                 WHERE singleton AND maintenance_status = 'applying'",
                &[],
            )
            .await?;
        if changed != 1 {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        transaction.commit().await?;
        Ok(())
    }

    /// Leaves both maintenance state and the exact package ledger durably
    /// failed. Applied ledger rows cannot match the update predicate.
    pub(crate) async fn mark_verified_package_failed(
        &mut self,
        target: &ExpectedRegistryIdentity,
        ledger: &MigrationLedgerEntry,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        target.validate()?;
        ledger.validate()?;
        let transaction = self.client.transaction().await?;
        let changed = transaction
            .execute(
                "UPDATE registry_internal.registry_state
                 SET maintenance_status = 'failed', updated_at = transaction_timestamp()
                 WHERE singleton
                   AND package_id = $1
                   AND database_id = $2
                   AND maintenance_status IN ('applying', 'failed')
                   AND maintenance_target_package_digest = $3",
                &[
                    &target.package_id,
                    &target.database_id,
                    &target.package_digest,
                ],
            )
            .await?;
        if changed != 1 {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        record_failed(&transaction, ledger).await?;
        transaction.commit().await?;
        Ok(())
    }

    /// The activation a retry of `package_digest` resumes: the open
    /// activation the ledger records for it, if any. A database with no
    /// ledger yet has none.
    pub(crate) async fn in_flight_activation(
        &mut self,
        package_digest: &str,
    ) -> Result<Option<super::migration_ledger::InFlightActivation>> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        let ledger_exists: bool = self
            .client
            .query_one(
                "SELECT to_regclass('registry_internal.registry_migrations') IS NOT NULL",
                &[],
            )
            .await?
            .try_get(0)?;
        if !ledger_exists {
            return Ok(None);
        }
        in_flight_activation(&self.client, package_digest).await
    }

    /// Verifies the pinned activation with the retry binding, while leaving
    /// the attempt's operator and backup references untouched.
    pub(crate) async fn verify_open_activation(
        &mut self,
        ledger: &MigrationLedgerEntry,
    ) -> Result<()> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        let transaction = self.client.transaction().await?;
        let binding = verify_open_activation(&transaction, ledger).await;
        transaction.rollback().await?;
        binding
    }

    /// Read the active posture under the exclusive activation lock.
    pub(crate) async fn active_activation_posture(
        &mut self,
    ) -> Result<Option<registry_platform_config::Posture>> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        let row = self
            .client
            .query_opt(
                "SELECT coalesce(to_jsonb(m) ->> 'posture', 'production')
             FROM registry_internal.registry_state s
             JOIN registry_internal.registry_migrations m
               ON m.activation_id = s.active_activation_id
             WHERE s.singleton",
                &[],
            )
            .await?;
        row.map(|row| super::catalog::recorded_posture(row.try_get(0)?))
            .transpose()
    }

    /// The roles of the active applied ledger row, when present.
    pub(crate) async fn active_activation_roles(&mut self) -> Result<Option<(String, String)>> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        let row = self
            .client
            .query_opt(
                "SELECT migration.role_mode, migration.runtime_role
                 FROM registry_internal.registry_state AS state
                 JOIN registry_internal.registry_migrations AS migration
                   ON migration.activation_id = state.active_activation_id
                 WHERE state.singleton AND migration.outcome = 'applied'",
                &[],
            )
            .await?;
        Ok(row.map(|row| (row.get(0), row.get(1))))
    }

    /// Reads the durable maintenance state while this session holds the
    /// exclusive apply lock, so a reconciling operator can be told what the
    /// database actually records rather than inferring it from a failure.
    pub(crate) async fn maintenance_snapshot(&mut self) -> Result<MaintenanceSnapshot> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        let row = self
            .client
            .query_opt(
                "SELECT package_id, database_id, active_package_digest,
                        active_activation_id::text, schema_fingerprint,
                        maintenance_status, maintenance_target_package_digest,
                        coalesce(to_jsonb(registry_state) ->> 'posture', 'production')
                 FROM registry_internal.registry_state
                 WHERE singleton",
                &[],
            )
            .await
            .map_err(|error| {
                // A provisioned database that was never activated has no
                // registry state table. The database answered, so this is
                // absent state like a missing singleton row, not a lost
                // connection; every other driver error stays a connection
                // failure.
                if error.code() == Some(&tokio_postgres::error::SqlState::UNDEFINED_TABLE) {
                    PostgresKernelError::RegistryUnavailable
                } else {
                    PostgresKernelError::from(error)
                }
            })?
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        Ok(MaintenanceSnapshot {
            identity: ExpectedRegistryIdentity {
                package_id: row.try_get(0)?,
                database_id: row.try_get(1)?,
                package_digest: row.try_get(2)?,
                activation_id: row.try_get(3)?,
                schema_fingerprint: row.try_get(4)?,
            },
            maintenance_status: row.try_get(5)?,
            maintenance_target_package_digest: row.try_get(6)?,
            posture: super::catalog::recorded_posture(row.try_get(7)?)?,
        })
    }

    /// Whether the database holds the table of continued Action revisions
    /// and the package was sealed without it.
    pub(crate) async fn holds_table_left_out_of(
        &self,
        expected_catalog: &ExpectedManagedCatalog,
    ) -> Result<bool> {
        Ok(expected_catalog.sealed_without_continuations
            && crate::action_continuation::table_exists(&self.client).await?)
    }

    /// Compares the live managed catalog with one expected package catalog
    /// using the exact activation verification, and reports the invariant that
    /// differs instead of activating. The comparison transaction is always
    /// rolled back, so an assessment changes nothing.
    pub(crate) async fn managed_catalog_finding(
        &mut self,
        expected: &ExpectedRegistryIdentity,
        expected_catalog: &ExpectedManagedCatalog,
        migration_role: &SqlIdentifier,
        runtime_role: &SqlIdentifier,
    ) -> Result<Option<&'static str>> {
        self.active_catalog_finding(
            expected,
            expected_catalog,
            None,
            migration_role,
            runtime_role,
        )
        .await
        .map(|(_, finding)| finding)
    }

    /// Return the exact inventory to recheck if reconciliation reverts.
    pub(crate) async fn active_catalog_finding<'a>(
        &mut self,
        expected: &ExpectedRegistryIdentity,
        expected_catalog: &'a ExpectedManagedCatalog,
        current_installation: Option<&'a ExpectedManagedCatalog>,
        migration_role: &SqlIdentifier,
        runtime_role: &SqlIdentifier,
    ) -> Result<(&'a ExpectedManagedCatalog, Option<&'static str>)> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        expected.validate()?;
        let transaction = self.client.transaction().await?;
        let assessment = match verify_active_catalog(
            &transaction,
            expected,
            expected_catalog,
            current_installation,
            migration_role,
            runtime_role,
        )
        .await
        {
            Ok(catalog) => (catalog, None),
            Err(PostgresKernelError::CatalogInvariant(finding)) => {
                (expected_catalog, Some(finding))
            }
            Err(PostgresKernelError::RegistryUnavailable)
            | Err(PostgresKernelError::SchemaFingerprintMismatch { .. }) => {
                (expected_catalog, Some(SCHEMA_FINGERPRINT_FINDING))
            }
            Err(error) => return Err(error),
        };
        transaction.rollback().await?;
        Ok(assessment)
    }

    /// Reads how far a reviewed plan durably progressed. Chunked backfills and
    /// transactional steps change records without changing the catalog, so a
    /// reverting decision needs this in addition to the catalog comparison.
    pub(crate) async fn reviewed_migration_progress(
        &mut self,
        ledger: &MigrationLedgerEntry,
    ) -> Result<ReviewedMigrationProgress> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        let transaction = self.client.transaction().await?;
        let progress = reviewed_migration_progress_in(&transaction, ledger).await;
        transaction.rollback().await?;
        progress
    }

    /// Reads only whether first-key custody was committed by this activation.
    pub(crate) async fn has_target_field_encryption_key(
        &self,
        ledger: &MigrationLedgerEntry,
    ) -> Result<bool> {
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        ledger.validate()?;
        has_target_field_encryption_key_in(&self.client, ledger).await
    }

    /// Abandons a pinned maintenance target, after proving in the same
    /// transaction that the live managed catalog is still exactly the active
    /// package's and the target has neither committed reviewed steps nor
    /// selected the first field-encryption key. The active identity is left
    /// unchanged and the target's ledger row is closed as reverted, so a later
    /// apply of the same package is a separate activation with its own id. The
    /// layout columns this release added go with it, so the release that made
    /// the active package can start again.
    pub(crate) async fn revert_failed_package(
        &mut self,
        current: &ExpectedRegistryIdentity,
        target_package_digest: &str,
        transition: MaintenanceTransition<'_>,
    ) -> Result<()> {
        let MaintenanceTransition {
            ledger,
            expected_catalog,
            migration_role,
            runtime_role,
        } = transition;
        ensure_verified_package_session(self.locked, self.verified_migration_role)?;
        validate_failed_resume_request(self.locked, current, target_package_digest)?;
        ledger.validate()?;
        if ledger.package_digest != target_package_digest
            || ledger.predecessor_package_digest.as_deref() != Some(current.package_digest.as_str())
        {
            return Err(PostgresKernelError::Configuration(
                "abandoned target and migration ledger differ",
            ));
        }
        let transaction = self.client.transaction().await?;
        verify_open_activation(&transaction, ledger).await?;
        if (ledger.migration_kind == MigrationKind::Reviewed
            && reviewed_migration_progress_in(&transaction, ledger)
                .await?
                .durable_step_progress)
            || has_target_field_encryption_key_in(&transaction, ledger).await?
        {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        verify_managed_catalog(
            &transaction,
            current,
            expected_catalog,
            migration_role,
            runtime_role,
        )
        .await?;
        let changed = transaction
            .execute(
                "UPDATE registry_internal.registry_state
                 SET maintenance_status = 'ready',
                     maintenance_target_package_digest = NULL,
                     updated_at = transaction_timestamp()
                 WHERE singleton
                   AND package_id = $1
                   AND database_id = $2
                   AND active_package_digest = $3
                   AND active_activation_id = $4
                   AND schema_fingerprint = $5
                   AND maintenance_status IN ('applying', 'failed')
                   AND maintenance_target_package_digest = $6",
                &[
                    &current.package_id,
                    &current.database_id,
                    &current.package_digest,
                    &current.activation_uuid()?,
                    &current.schema_fingerprint,
                    &target_package_digest,
                ],
            )
            .await?;
        if changed != 1 {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        record_reverted(&transaction, ledger).await?;
        super::catalog::drop_unused_policy_layout_columns(&transaction).await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Frees the registry lock and closes the connection. A session that ended
    /// already freed it.
    pub async fn release(mut self) -> Result<()> {
        if !self.locked {
            return Ok(());
        }
        let unlocked: bool = self
            .client
            .query_one("SELECT pg_advisory_unlock($1)", &[&self.lock_key.get()])
            .await?
            .get(0);
        if !unlocked {
            return Err(PostgresKernelError::CatalogInvariant(
                "dedicated apply connection did not hold its Registry lock",
            ));
        }
        self.locked = false;
        self.connection_task.abort();
        Ok(())
    }
}

async fn has_target_field_encryption_key_in(
    client: &impl GenericClient,
    ledger: &MigrationLedgerEntry,
) -> Result<bool> {
    let key_table_exists: bool = client
        .query_one(
            "SELECT pg_catalog.to_regclass('registry_internal.registry_field_encryption_keys') IS NOT NULL",
            &[],
        )
        .await?
        .try_get(0)?;
    if !key_table_exists {
        return Ok(false);
    }
    Ok(client
        .query_one(
            "SELECT EXISTS (
                 SELECT 1 FROM registry_internal.registry_field_encryption_keys
                 WHERE activated_package_revision = $1::uuid::text
             )",
            &[&ledger.activation_id],
        )
        .await?
        .try_get(0)?)
}

async fn reviewed_migration_progress_in(
    transaction: &tokio_postgres::Transaction<'_>,
    ledger: &MigrationLedgerEntry,
) -> Result<ReviewedMigrationProgress> {
    let phase = migration_phase_state(transaction, ledger).await?;
    let mut progress = ReviewedMigrationProgress {
        closed: phase.preconditions_complete && phase.postconditions_complete,
        durable_step_progress: false,
    };
    for step in &ledger.steps {
        let state = step_progress(transaction, ledger, step).await?;
        if state.complete || state.checkpoint_record_id.is_some() || state.affected_rows > 0 {
            progress.durable_step_progress = true;
        }
        if !state.complete {
            progress.closed = false;
        }
    }
    Ok(progress)
}

/// The activation transaction's work: closed catalog verification, the
/// applied ledger outcome, and the registry state transition. Answers the
/// audit entry of every import authority and import run it ended.
#[allow(clippy::too_many_arguments)] // What the reviewed migration states and rewrites come beside both activations.
async fn finish_proposal_activation_in(
    transaction: &tokio_postgres::Transaction<'_>,
    registry: &CompiledRegistry,
    predecessor: Option<&crate::package::VerifiedPredecessorPackage>,
    statements: &crate::proposal_retention::OpenWorkStatements,
    rewritten: &BTreeSet<String>,
    events: crate::proposal_events::ActivationEventCapture<'_>,
    current: Option<&ExpectedRegistryIdentity>,
    target: &ExpectedRegistryIdentity,
) -> Result<BTreeMap<String, u64>> {
    // Activating the active package again, as a role change does, changes no
    // Action: the database names the package, so it is its own verified
    // predecessor.
    let same_package = current
        .filter(|current| current.package_digest == target.package_digest)
        .map(|_| {
            crate::package::CompiledRegistryMigrationBaseline::from_compiled(
                &target.package_digest,
                registry,
            )
        });
    // The checks run after the reviewed migrations, so a record a frozen
    // Patch targets is read as they left it.
    crate::proposal_retention::mark_incompatible_proposals(
        transaction,
        registry,
        current,
        target,
        same_package
            .as_ref()
            .map(Into::into)
            .or(predecessor.map(Into::into)),
        statements,
        rewritten,
        events,
    )
    .await
    .map_err(|_| PostgresKernelError::RegistryUnavailable)
}

/// Records which earlier register revisions the Actions of `target` continue
/// from. Activating the active package again replaces the package by itself,
/// so the list goes on unchanged.
async fn record_action_continuations_in(
    transaction: &tokio_postgres::Transaction<'_>,
    registry: &CompiledRegistry,
    predecessor: Option<&crate::package::VerifiedPredecessorPackage>,
    current: Option<&ExpectedRegistryIdentity>,
    target: &ExpectedRegistryIdentity,
) -> Result<()> {
    let same_package =
        current.is_some_and(|current| current.package_digest == target.package_digest);
    let rules = if same_package {
        Some(WriteRules::compiled(registry))
    } else {
        predecessor.and_then(WriteRules::archived)
    };
    crate::action_continuation::record_activation(
        transaction,
        rules.as_ref(),
        registry,
        current,
        target,
    )
    .await
}

async fn activate_verified_package_in(
    transaction: &tokio_postgres::Transaction<'_>,
    registry: &CompiledRegistry,
    current: Option<&ExpectedRegistryIdentity>,
    predecessor_history_descriptor: Option<&HistorySchemaDescriptor>,
    target: &ExpectedRegistryIdentity,
    transition: MaintenanceTransition<'_>,
) -> Result<SettledOpenWork> {
    let MaintenanceTransition {
        ledger,
        expected_catalog,
        migration_role,
        runtime_role,
    } = transition;
    verify_open_activation(transaction, ledger).await?;
    verify_managed_catalog(
        transaction,
        target,
        expected_catalog,
        migration_role,
        runtime_role,
    )
    .await?;
    // A field-encryption erase lifecycle marks coverage incomplete before
    // releasing its first lock transaction. Refusing successor activation
    // until rebaseline completes freezes the durable flip manifest used to
    // correlate crash-resumable audit counts.
    if let Some(current) = current {
        verify_complete_history_coverage(transaction).await?;
        ensure_successor_history_ready_state(transaction, current, predecessor_history_descriptor)
            .await
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    }
    retain_descriptor(transaction, registry, &target.activation_id)
        .await
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    super::catalog::ensure_activation_posture_columns(transaction).await?;
    super::catalog::ensure_activation_policy_layout_columns(transaction).await?;
    record_applied(transaction, ledger).await?;
    // A registry that has never recorded a claim, as one upgraded from a
    // release before the claim, is claimed by the activation that runs in
    // it. A recorded claim is kept, so a restored copy stays a copy until
    // an operator adopts it.
    crate::instance_claim::record_if_unclaimed(transaction).await?;
    let changed = if let Some(current) = current {
        current.validate()?;
        transaction
            .execute(
                "UPDATE registry_internal.registry_state
                 SET active_package_digest = $1,
                     active_activation_id = $2,
                     schema_fingerprint = $3,
                     posture = $9,
                     policy_layout = 'role-scoped',
                     maintenance_status = 'ready',
                     maintenance_target_package_digest = NULL,
                     updated_at = transaction_timestamp()
                 WHERE singleton
                   AND package_id = $4
                   AND database_id = $5
                   AND active_package_digest = $6
                   AND active_activation_id = $7
                   AND schema_fingerprint = $8
                   AND maintenance_status IN ('applying', 'failed')
                   AND maintenance_target_package_digest = $1",
                &[
                    &target.package_digest,
                    &target.activation_uuid()?,
                    &target.schema_fingerprint,
                    &target.package_id,
                    &target.database_id,
                    &current.package_digest,
                    &current.activation_uuid()?,
                    &current.schema_fingerprint,
                    &ledger.posture.as_str(),
                ],
            )
            .await?
    } else {
        transaction
            .execute(
                "UPDATE registry_internal.registry_state
                 SET policy_layout = 'role-scoped',
                     maintenance_status = 'ready',
                     maintenance_target_package_digest = NULL,
                     updated_at = transaction_timestamp()
                 WHERE singleton
                   AND package_id = $1
                   AND database_id = $2
                   AND active_package_digest = $3
                   AND active_activation_id = $4
                   AND schema_fingerprint = $5
                   AND maintenance_status IN ('applying', 'failed')
                   AND maintenance_target_package_digest = $3",
                &[
                    &target.package_id,
                    &target.database_id,
                    &target.package_digest,
                    &target.activation_uuid()?,
                    &target.schema_fingerprint,
                ],
            )
            .await?
    };
    if changed != 1 {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    settle_import_work_in(transaction, registry, target).await
}

/// What an activation did to the open work.
pub(crate) struct SettledOpenWork {
    /// The entry of every import authority it superseded and every import run
    /// it blocked. The caller appends them once the activation has committed.
    pub(crate) import_entries: Vec<AuditEntry>,
    pub(crate) blocked: BlockedOpenWork,
}

/// Ends the import work the activated registry changed a rule of, in the
/// transaction that makes it active. Import work it leaves unchanged
/// continues.
async fn settle_import_work_in(
    transaction: &tokio_postgres::Transaction<'_>,
    registry: &CompiledRegistry,
    target: &ExpectedRegistryIdentity,
) -> Result<SettledOpenWork> {
    let mut superseded = Vec::new();
    crate::import_authority::supersede_changed(
        transaction,
        &mut superseded,
        registry,
        &target.activation_id,
    )
    .await
    .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    let mut entries = crate::import_authority::transition_entries(superseded)
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    let blocked_runs =
        crate::ingestion_store::block_changed_runs(transaction, registry, &target.package_digest)
            .await
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    let blocked = BlockedOpenWork {
        import_runs: blocked_runs.len(),
        ..BlockedOpenWork::default()
    };
    entries.extend(blocked_runs);
    Ok(SettledOpenWork {
        import_entries: entries,
        blocked,
    })
}

/// Runs the import step of an activation for a test that moves the active
/// package without applying one.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn settle_import_work_for_test(
    client: &mut Client,
    registry: &CompiledRegistry,
    target: &ExpectedRegistryIdentity,
) -> Result<Vec<AuditEntry>> {
    let transaction = client.transaction().await?;
    let settled = settle_import_work_in(&transaction, registry, target).await?;
    transaction.commit().await?;
    Ok(settled.import_entries)
}

/// [`reconcile_runtime_acl_in`] for an activation of the package
/// `expected_catalog` describes. The table of continued Action revisions stays
/// out for a package sealed without it, whose schema fingerprint would not
/// match otherwise. Whatever the database had before this stays.
pub(super) async fn reconcile_package_runtime_acl_in(
    transaction: &Transaction<'_>,
    registry: &CompiledRegistry,
    runtime_role: &SqlIdentifier,
    expected_catalog: &ExpectedManagedCatalog,
) -> Result<()> {
    let leaves_out = expected_catalog.sealed_without_continuations
        && !crate::action_continuation::table_exists(transaction).await?;
    reconcile_runtime_acl_in(transaction, registry, runtime_role).await?;
    if leaves_out {
        transaction
            .batch_execute(&format!(
                "DROP TABLE {}",
                crate::action_continuation::ACTION_CONTINUATIONS_TABLE
            ))
            .await?;
    }
    Ok(())
}

/// Installs the mutation schema and the compiled runtime grants inside the
/// caller's transaction.
pub(super) async fn reconcile_runtime_acl_in(
    transaction: &impl GenericClient,
    registry: &CompiledRegistry,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    // The tables these grants are on exist by now. Nothing below creates them.
    reissue_engine_state_grants(transaction, runtime_role).await?;
    install_mutation_schema(transaction, runtime_role)
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    if crate::generated_identifiers::registry_uses_generated_identifiers(registry) {
        crate::generated_identifiers::install(transaction, runtime_role)
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
    }
    super::external_projection::reconcile(transaction, registry, runtime_role)
        .await
        .map_err(super::external_projection::kernel_error)?;
    super::timer::install_record_timer_schema(transaction, registry, runtime_role).await?;
    reconcile_compiled_runtime_acl(transaction, registry, runtime_role).await
}

/// Brings the engine's own objects and the compiled runtime grants to the ones
/// this version installs for the package `expected_catalog` describes, inside
/// the caller's transaction. An activation and its trial both call this, so the
/// trial installs what the activation does.
async fn install_engine_objects_in(
    transaction: &Transaction<'_>,
    registry: &CompiledRegistry,
    runtime_role: &SqlIdentifier,
    expected_catalog: &ExpectedManagedCatalog,
) -> Result<()> {
    reconcile_package_runtime_acl_in(transaction, registry, runtime_role, expected_catalog).await?;
    prepare_delivery_tables(transaction).await
}

/// Retires the runtime role an activation stops serving with, so the role
/// a registry stops serving with keeps no access it held as the runtime.
/// A separate runtime role loses every privilege on the managed schemas
/// and their tables, sequences, and functions; a role that no longer
/// exists holds nothing to revoke. When the retired runtime role is the
/// migration role, it keeps its ownership and loses only the column
/// grants it held as the runtime, which the serving runtime role now holds.
/// The spatial bbox role of the retired runtime role, which no longer owns a
/// candidate view once the activation moved them, loses every privilege on
/// the managed schemas either way. So do the policy roles of the retired
/// runtime role. The policy roles the serving runtime role runs under keep
/// their privileges: a long runtime role name does not show in the name of a
/// policy role, so the name alone does not tell the two sets apart.
async fn retire_runtime_role_in(
    transaction: &tokio_postgres::Transaction<'_>,
    registry: &CompiledRegistry,
    retired: &SqlIdentifier,
    migration_role: &SqlIdentifier,
    serving: &SqlIdentifier,
) -> Result<()> {
    if retired == migration_role {
        let revokes = transaction
            .query(
                "SELECT DISTINCT format(
                     'REVOKE ALL (%I) ON TABLE %I.%I FROM %I',
                     attribute.attname, namespace.nspname, class.relname,
                     pg_catalog.pg_get_userbyid(class.relowner)
                 )
                 FROM pg_catalog.pg_class AS class
                 JOIN pg_catalog.pg_namespace AS namespace
                   ON namespace.oid = class.relnamespace
                 JOIN pg_catalog.pg_attribute AS attribute
                   ON attribute.attrelid = class.oid
                  AND attribute.attnum > 0
                  AND NOT attribute.attisdropped
                 CROSS JOIN LATERAL pg_catalog.aclexplode(attribute.attacl) AS acl
                 WHERE namespace.nspname = ANY($1::text[])
                   AND acl.grantee = class.relowner",
                &[&super::catalog::MANAGED_SCHEMAS],
            )
            .await?;
        for revoke in revokes {
            let revoke: String = revoke.try_get(0)?;
            transaction.batch_execute(&revoke).await?;
        }
    } else {
        let exists: bool = transaction
            .query_one("SELECT to_regrole($1) IS NOT NULL", &[&retired.as_str()])
            .await?
            .try_get(0)?;
        if exists {
            super::roles::revoke_every_privilege(
                transaction,
                retired,
                super::catalog::MANAGED_SCHEMAS,
            )
            .await?;
        }
    }
    retire_spatial_bbox_role(transaction, retired, super::catalog::MANAGED_SCHEMAS).await?;
    super::roles::revoke_retired_policy_roles(
        transaction,
        retired,
        &super::roles::required_policy_roles(registry, serving)
            .values()
            .map(|role| role.as_str().to_owned())
            .collect(),
        super::catalog::MANAGED_SCHEMAS,
    )
    .await?;
    Ok(())
}

/// Refuse a successor unless history coverage is complete or narrowed only by
/// a recorded standalone erasure. An absent commit head is refused.
async fn verify_complete_history_coverage(
    client: &impl tokio_postgres::GenericClient,
) -> Result<()> {
    if !history_coverage_admits_successor(client)
        .await?
        .unwrap_or(false)
    {
        return Err(PostgresKernelError::HistoryCoverageIncomplete);
    }
    Ok(())
}

/// Refuses a ledger entry that is not this initial package's.
fn verify_initial_ledger(
    target: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
) -> Result<()> {
    target.validate()?;
    ledger.validate()?;
    if ledger.plan_kind != ActivationPlanKind::Initial
        || ledger.package_digest != target.package_digest
        || ledger.activation_id != target.activation_uuid()?
    {
        return Err(PostgresKernelError::Configuration(
            "initial package and migration ledger differ",
        ));
    }
    Ok(())
}

/// The begin of an initial activation, inside the caller's transaction.
async fn begin_initial_in(
    transaction: &tokio_postgres::Transaction<'_>,
    target: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    install_registry_state_schema(transaction, runtime_role).await?;
    super::catalog::ensure_activation_posture_columns(transaction).await?;
    super::catalog::ensure_activation_policy_layout_columns(transaction).await?;
    let changed = transaction
        .execute(
            "INSERT INTO registry_internal.registry_state (
                 singleton, package_id, database_id, active_package_digest,
                 active_activation_id, schema_fingerprint,
                 maintenance_status, maintenance_target_package_digest, posture, policy_layout
             ) VALUES (true, $1, $2, $3, $4, $5, 'applying', $3, $6, 'role-scoped')
             ON CONFLICT (singleton) DO NOTHING",
            &[
                &target.package_id,
                &target.database_id,
                &target.package_digest,
                &target.activation_uuid()?,
                &target.schema_fingerprint,
                &ledger.posture.as_str(),
            ],
        )
        .await?;
    if changed == 1 {
        crate::instance_claim::record_if_unclaimed(transaction).await?;
        record_started(transaction, ledger).await?;
    } else {
        verify_initial_resumable_state(transaction, target).await?;
        verify_resumable(transaction, ledger).await?;
    }
    Ok(())
}

/// The mutation tables and every compiler-produced initial DDL statement,
/// inside the caller's transaction, after the same checks
/// [`VerifiedPackageApplyConnection::execute_initial_package_ddl`] makes.
async fn execute_initial_package_ddl_in(
    transaction: &tokio_postgres::Transaction<'_>,
    registry: &CompiledRegistry,
    package_revision: &str,
    statements: &[PackageDdlStatement<'_>],
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
    statement_timeout: Duration,
) -> Result<()> {
    validate_package_ddl(statements, statement_timeout)?;
    if statements.len() != registry.ddl().statements.len()
        || statements
            .iter()
            .zip(&registry.ddl().statements)
            .any(|(package, compiled)| package.sql != compiled.sql)
    {
        return Err(PostgresKernelError::CatalogInvariant(
            "initial package DDL differs from the compiled registry",
        ));
    }
    set_local_statement_timeout(transaction, statement_timeout).await?;
    verify_compiled_prerequisites_for_client(transaction, registry, migration_role, runtime_role)
        .await?;
    install_mutation_schema(transaction, runtime_role)
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    prepare_delivery_tables(transaction).await?;
    if crate::generated_identifiers::registry_uses_generated_identifiers(registry) {
        crate::generated_identifiers::install(transaction, runtime_role)
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
    }
    install_history_schema_store(transaction, runtime_role)
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    install_history_commit_schema(transaction, runtime_role)
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    let mut spatial_candidate_view_statements = Vec::new();
    for (statement, compiled) in statements.iter().zip(&registry.ddl().statements) {
        validate_statement_checksum(statement)?;
        // The two managed schemas are administrator-provisioned and owned
        // by the migration role before apply. Requiring database CREATE
        // here would violate that role boundary, so the exact compiler
        // schema statement is checksum-validated above but not rerun.
        if compiled.kind == DdlStatementKind::Schema {
            continue;
        }
        if is_spatial_candidate_view_sql(statement.sql) {
            spatial_candidate_view_statements.push(statement);
            continue;
        }
        execute_compiled_ddl_statement(
            transaction,
            statement.sql,
            statement.kind,
            statement.pattern_field,
            statement.membership_source,
            runtime_role,
        )
        .await?;
    }
    for statement in spatial_candidate_view_statements {
        execute_compiled_ddl_statement(
            transaction,
            statement.sql,
            statement.kind,
            statement.pattern_field,
            statement.membership_source,
            runtime_role,
        )
        .await?;
    }
    super::external_projection::reconcile(transaction, registry, runtime_role)
        .await
        .map_err(super::external_projection::kernel_error)?;
    super::timer::install_record_timer_schema(transaction, registry, runtime_role).await?;
    reconcile_compiled_runtime_acl(transaction, registry, runtime_role).await?;
    super::timer::initialize_record_timer_bindings(transaction, registry, package_revision).await?;
    retain_descriptor(transaction, registry, package_revision)
        .await
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    for table in &registry.ddl().tables {
        let table_name = SqlIdentifier::parse(&table.physical_name)?;
        let row = transaction
            .query_one(
                &format!(
                    "SELECT count(*)::bigint FROM registry_data.{}",
                    table_name.quoted()
                ),
                &[],
            )
            .await?;
        if row.get::<_, i64>(0) != 0 {
            return Err(PostgresKernelError::CatalogInvariant(
                "initial activation requires empty registry tables",
            ));
        }
    }
    install_empty_history_baseline(transaction, package_revision)
        .await
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    Ok(())
}

/// The ledger entry of a successor names exactly the active package it starts
/// from and the package and activation it leads to.
fn validate_successor_ledger(
    current: &ExpectedRegistryIdentity,
    target: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
) -> Result<()> {
    current.validate()?;
    target.validate()?;
    ledger.validate()?;
    if ledger.plan_kind != ActivationPlanKind::Successor
        || ledger.predecessor_package_digest.as_deref() != Some(current.package_digest.as_str())
        || ledger.package_digest != target.package_digest
        || ledger.activation_id != target.activation_uuid()?
        || target.activation_id == current.activation_id
    {
        return Err(PostgresKernelError::Configuration(
            "successor package and migration ledger differ",
        ));
    }
    Ok(())
}

/// The begin of a successor activation, inside the caller's transaction.
/// Records maintenance for a successor, or verifies that the recorded
/// maintenance is this successor's. Returns whether maintenance began here.
#[allow(clippy::too_many_arguments)]
async fn begin_successor_in(
    transaction: &tokio_postgres::Transaction<'_>,
    registry: &CompiledRegistry,
    predecessor: Option<&CompiledRegistryMigrationBaseline>,
    current: &ExpectedRegistryIdentity,
    target: &ExpectedRegistryIdentity,
    ledger: &MigrationLedgerEntry,
    event_destination_compatibility_inventory: Option<&EventDestinationCompatibilityInventory>,
    catalog_check: Option<SuccessorCatalogCheck<'_>>,
) -> Result<bool> {
    // Refuse before maintenance or ledger state can start: otherwise a
    // successor could add new flip rows while an erase lifecycle is using
    // the current durable flip manifest for crash-resumable correlation.
    verify_complete_history_coverage(transaction).await?;
    // An activation of the active package installs these tables again. A
    // successor does not, and its catalog check stops over a missing one.
    if target.package_digest == current.package_digest {
        refuse_missing_engine_state_tables(transaction).await?;
    }
    verify_retained_hook_delivery_bindings(
        transaction,
        registry,
        predecessor,
        event_destination_compatibility_inventory,
    )
    .await?;
    super::catalog::ensure_activation_posture_columns(transaction).await?;
    super::catalog::ensure_activation_policy_layout_columns(transaction).await?;
    let fresh = transaction
        .query_opt(
            "SELECT 1
             FROM registry_internal.registry_state
             WHERE singleton
               AND maintenance_status = 'ready'
               AND package_id = $1
               AND database_id = $2
               AND active_package_digest = $3
               AND active_activation_id = $4
               AND schema_fingerprint = $5
             FOR UPDATE",
            &[
                &current.package_id,
                &current.database_id,
                &current.package_digest,
                &current.activation_uuid()?,
                &current.schema_fingerprint,
            ],
        )
        .await?
        .is_some();
    if fresh {
        if let Some(SuccessorCatalogCheck::RetainedRelease {
            catalog,
            current_installation,
            migration_role,
            runtime_role,
        }) = &catalog_check
        {
            verify_active_catalog(
                transaction,
                current,
                catalog,
                *current_installation,
                migration_role,
                runtime_role,
            )
            .await?;
        }
        verify_import_run_admission_state(transaction).await?;
        // A role change re-applies the active package, whose fingerprint
        // covers the ledger constraint already in place; only a successor to
        // a different package may widen it. The v0.51 Proposal upgrade
        // already has the required ledger shape.
        if target.package_digest != current.package_digest
            && !matches!(
                &catalog_check,
                Some(SuccessorCatalogCheck::V051ProposalStore(_))
            )
        {
            ensure_migration_statement_capacity(transaction).await?;
        }
    }
    let changed = transaction
        .execute(
            "UPDATE registry_internal.registry_state
             SET maintenance_status = 'applying', maintenance_target_package_digest = $1,
                 updated_at = transaction_timestamp()
             WHERE singleton
               AND maintenance_status = 'ready'
               AND package_id = $2
               AND database_id = $3
               AND active_package_digest = $4
               AND active_activation_id = $5
               AND schema_fingerprint = $6",
            &[
                &target.package_digest,
                &current.package_id,
                &current.database_id,
                &current.package_digest,
                &current.activation_uuid()?,
                &current.schema_fingerprint,
            ],
        )
        .await?;
    if changed == 1 {
        record_started(transaction, ledger).await?;
    } else {
        verify_successor_resumable_state(transaction, current, target).await?;
        verify_resumable(transaction, ledger).await?;
    }
    if let Some(SuccessorCatalogCheck::V051ProposalStore(upgrade)) = catalog_check {
        // v0.52 could pin this ledger before installing Proposal storage.
        // On resume the live fingerprint selects the predecessor check.
        // Both catalogs still require full verification, including runtime grants.
        if changed == 1
            || fingerprint_catalog(
                transaction,
                upgrade.runtime_role,
                &upgrade.expected_catalog.clone().v051_predecessor(),
                &BTreeSet::new(),
            )
            .await?
                == current.schema_fingerprint
        {
            verify_managed_catalog(
                transaction,
                current,
                &upgrade.expected_catalog.clone().v051_predecessor(),
                upgrade.migration_role,
                upgrade.runtime_role,
            )
            .await?;
            crate::proposal_store::upgrade_v051_party_storage(transaction, upgrade.runtime_role)
                .await?;
            super::prepared_indexes::install_prepared_indexes_table(
                transaction,
                upgrade.runtime_role,
            )
            .await?;
            if !upgrade.expected_catalog.sealed_without_continuations {
                crate::action_continuation::install(transaction, upgrade.runtime_role).await?;
            }
        }
        verify_managed_catalog(
            transaction,
            target,
            upgrade.expected_catalog,
            upgrade.migration_role,
            upgrade.runtime_role,
        )
        .await?;
    }
    Ok(changed == 1)
}

/// Sets the limits of a trial installation and reads the catalog. The begin
/// already adds columns to an older state table, so this comes before it.
async fn start_trial_in(
    transaction: &Transaction<'_>,
    transition: &MaintenanceTransition<'_>,
    engine_tables: &[EngineTable<'_>],
) -> std::result::Result<TrialStart, TrialStop> {
    set_local_duration_timeouts(transaction, TRIAL_LOCK_TIMEOUT, TRIAL_DEADLINE).await?;
    transaction
        .execute(
            "SELECT pg_catalog.set_config('transaction_timeout', $1, true)",
            &[&format!("{}ms", TRIAL_DEADLINE.as_millis())],
        )
        .await?;
    let accepted_prepared = super::prepared_indexes::verified_prepared_index_names(
        transaction,
        super::prepared_indexes::UnfinishedIndexes::AcceptRecorded,
    )
    .await?;
    let catalog = snapshot(
        transaction,
        transition.runtime_role,
        transition.expected_catalog,
        &accepted_prepared,
    )
    .await?;
    let tables = installed_tables(transaction, engine_tables).await?;
    if !tables.is_empty() {
        return Err(TrialStop::Failed(TrialFailure::TablesExist { tables }));
    }
    Ok(TrialStart {
        accepted_prepared,
        catalog,
        rows: written_rows(transaction).await?,
    })
}

/// Checks what a trial installed against the sealed target, then drops the
/// engine tables and compares what is left with the start.
async fn finish_trial_in(
    transaction: &Transaction<'_>,
    target: &ExpectedRegistryIdentity,
    transition: &MaintenanceTransition<'_>,
    engine_tables: &[EngineTable<'_>],
    before: &TrialStart,
    failures: &mut Vec<TrialFailure>,
) -> std::result::Result<(), TrialStop> {
    let verified = verify_managed_catalog(
        transaction,
        target,
        transition.expected_catalog,
        transition.migration_role,
        transition.runtime_role,
    )
    .await;
    keep_refusal(verified, failures)?;
    for table in engine_tables {
        let measured = table_definition(transaction, table.name, transition.runtime_role).await;
        let Some(measured) = keep_refusal(measured, failures)? else {
            continue;
        };
        if measured.as_deref() != Some(table.definition) {
            failures.push(TrialFailure::TableDefinition {
                table: table.name.to_owned(),
                measured,
            });
        }
    }
    let created = installed_tables(transaction, engine_tables).await?;
    failures.extend(unexpected_rows(
        &before.rows,
        &written_rows(transaction).await?,
        &created,
    ));
    // Without CASCADE, so PostgreSQL refuses when anything else uses a table.
    for table in created {
        let dropped = transaction
            .batch_execute(&format!("DROP TABLE {table}"))
            .await;
        match dropped {
            Err(error) if error.code() == Some(&SqlState::DEPENDENT_OBJECTS_STILL_EXIST) => {
                return Err(TrialStop::Failed(TrialFailure::TableInUse { table }));
            }
            other => other?,
        }
    }
    let after = snapshot(
        transaction,
        transition.runtime_role,
        transition.expected_catalog,
        &before.accepted_prepared,
    )
    .await?;
    let changed = before.catalog.difference(&after);
    failures.extend(changed.into_iter().map(TrialFailure::Changed));
    Ok(())
}

/// Keeps the refusal of a check and lets the trial go on. After a database
/// error the transaction accepts no further statement, so that ends it.
fn keep_refusal<T>(
    checked: Result<T>,
    failures: &mut Vec<TrialFailure>,
) -> std::result::Result<Option<T>, TrialStop> {
    match checked {
        Ok(value) => Ok(Some(value)),
        Err(error @ (PostgresKernelError::Connection | PostgresKernelError::Statement(_))) => {
            Err(error.into())
        }
        Err(refusal) => {
            failures.push(TrialFailure::Refused(refusal));
            Ok(None)
        }
    }
}

/// The engine tables that exist, as quoted names in the order given.
async fn installed_tables(
    transaction: &Transaction<'_>,
    engine_tables: &[EngineTable<'_>],
) -> std::result::Result<Vec<String>, TrialStop> {
    let names: Vec<&str> = engine_tables.iter().map(|table| table.name).collect();
    let rows = transaction
        .query(
            "SELECT pg_catalog.format('%I.%I', n.nspname, c.relname)
               FROM pg_catalog.unnest($1::text[]) WITH ORDINALITY AS named(name, position)
               JOIN pg_catalog.pg_class c ON c.oid = pg_catalog.to_regclass(named.name)
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              ORDER BY named.position",
            &[&names],
        )
        .await?;
    Ok(rows.into_iter().map(|row| row.get(0)).collect())
}

/// The rows this transaction wrote so far, by table. The counts can still
/// hold rows of the transaction before it, so only a difference says anything.
async fn written_rows(
    transaction: &Transaction<'_>,
) -> std::result::Result<BTreeMap<String, WrittenRows>, TrialStop> {
    let counted: bool = transaction
        .query_one(
            "SELECT pg_catalog.current_setting('track_counts')::boolean",
            &[],
        )
        .await?
        .get(0);
    if !counted {
        return Err(TrialStop::NotRun(TrialNotRun::RowsNotCounted));
    }
    let rows = transaction
        .query(
            "SELECT pg_catalog.format('%I.%I', schemaname, relname),
                    n_tup_ins, n_tup_upd, n_tup_del
               FROM pg_catalog.pg_stat_xact_user_tables
              WHERE n_tup_ins + n_tup_upd + n_tup_del > 0",
            &[],
        )
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.get(0), [row.get(1), row.get(2), row.get(3)]))
        .collect())
}

/// Names each table whose written rows are not the ones a begin records: one
/// update of the state row and one new ledger row. The rows of a table the
/// installation created go when it is dropped.
fn unexpected_rows(
    before: &BTreeMap<String, WrittenRows>,
    after: &BTreeMap<String, WrittenRows>,
    created: &[String],
) -> Vec<TrialFailure> {
    let recorded = BTreeMap::from([
        ("registry_internal.registry_state".to_owned(), [0, 1, 0]),
        (
            "registry_internal.registry_migrations".to_owned(),
            [1, 0, 0],
        ),
    ]);
    let none = [0; 3];
    let tables: BTreeSet<&String> = recorded.keys().chain(after.keys()).collect();
    tables
        .into_iter()
        .filter(|table| {
            let earlier = before.get(*table).unwrap_or(&none);
            let later = after.get(*table).unwrap_or(&none);
            let written: WrittenRows = std::array::from_fn(|kind| later[kind] - earlier[kind]);
            !created.contains(table) && written != *recorded.get(*table).unwrap_or(&none)
        })
        .map(|table| TrialFailure::RowsWritten {
            table: table.clone(),
        })
        .collect()
}

/// Whether a trial ended because another session kept a lock. Several engine
/// steps report any database error as a lost connection. The session answered
/// the rollback, so there the time tells a lock wait from another error.
fn trial_lock_wait_ended(error: &PostgresKernelError, elapsed: Duration) -> bool {
    match error {
        PostgresKernelError::Statement(failure) => {
            failure.sqlstate.as_deref() == Some(SqlState::LOCK_NOT_AVAILABLE.code())
        }
        PostgresKernelError::Connection => elapsed >= TRIAL_LOCK_TIMEOUT,
        _ => false,
    }
}

/// Refuse a fresh successor before maintenance when legacy data predates the
/// one-run-per-authority admission rule. Only a still-live authority can admit
/// more work; historical run rows remain retained without blocking upgrade.
/// The existing runtime remains able to list and cancel each creator's live
/// conflicts while the registry stays ready.
async fn verify_import_run_admission_state(transaction: &impl GenericClient) -> Result<()> {
    let table_exists = transaction
        .query_one(
            "SELECT to_regclass('registry_internal.registry_ingestion_runs') IS NOT NULL",
            &[],
        )
        .await?
        .try_get::<_, bool>(0)?;
    if !table_exists {
        return Ok(());
    }
    let conflict = transaction
        .query_one(
            "SELECT EXISTS (
                 SELECT run.import_authority_id
                   FROM registry_internal.registry_ingestion_runs AS run
                   JOIN registry_internal.registry_import_authorities AS authority
                     ON authority.authority_id = run.import_authority_id
                  WHERE run.status IN ('open', 'blocked')
                    AND authority.status = 'open'
                    AND authority.expires_at > transaction_timestamp()
                  GROUP BY run.import_authority_id
                 HAVING count(*) > 1
             )",
            &[],
        )
        .await?
        .try_get::<_, bool>(0)?;
    if conflict {
        return Err(PostgresKernelError::ConflictingImportRuns);
    }
    Ok(())
}

/// Whether the locked commit head admits a successor package, or `None` when
/// the registry has no commit head yet.
///
/// Complete coverage admits it. So does coverage that a standalone erasure
/// narrowed after the baseline: that erasure leaves the head ready with an
/// unavailable-after position, and records the same position in
/// `registry_history_erasure_coverage` in its own commit. A lifecycle erasure,
/// an erasure at or before the baseline, and every other gap leave the head
/// not ready or unrecorded, and still freeze successors until a rebaseline.
async fn history_coverage_admits_successor(
    client: &impl tokio_postgres::GenericClient,
) -> Result<Option<bool>> {
    let Some(head) = client
        .query_opt(
            "SELECT coverage_ready, unavailable_after_position
               FROM registry_internal.registry_commit_head
              WHERE singleton
              FOR UPDATE",
            &[],
        )
        .await?
    else {
        return Ok(None);
    };
    let coverage_ready: bool = head.get(0);
    let unavailable_after_position: Option<i64> = head.get(1);
    let Some(unavailable_after_position) = unavailable_after_position else {
        return Ok(Some(coverage_ready));
    };
    if !coverage_ready {
        return Ok(Some(false));
    }
    let recorded = client
        .query_one(
            "SELECT EXISTS (
                 SELECT 1
                   FROM registry_internal.registry_history_erasure_coverage
                  WHERE unavailable_after_position = $1
             )",
            &[&unavailable_after_position],
        )
        .await?
        .get::<_, bool>(0);
    Ok(Some(recorded))
}

/// At most one hundred retained deliveries are reported to the operator.
/// A truncated count is a lower bound, and identifiers are deduplicated.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetainedLocalHookDeliveries {
    pub retained_deliveries: u16,
    pub compiled_delivery_ids: Vec<String>,
    pub truncated: bool,
}

/// Retained `url` deliveries whose recipient the successor deployment does
/// not have, by the destination each was captured for.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetainedHookDestinations {
    pub retained_deliveries: u64,
    pub logical_destination_ids: Vec<String>,
}

/// Whether an answer from `delivery` applies under no more authority in
/// `successor` than in the active package `predecessor`.
///
/// An answer to a local delivery applies under the principal its hook names in
/// the active package, so carried work runs under the new package's grants.
/// The principal must be the one the work was captured under, and every Action
/// it may answer with must stand unchanged in the predecessor: the Action
/// revision covers what the Action writes and checks, and the permission
/// covers what the principal may do with it. An Action or grant the successor
/// takes away is no obstacle. A hook without a principal can change nothing.
fn keeps_hook_authority(
    successor: &CompiledRegistry,
    predecessor: Option<&CompiledRegistryMigrationBaseline>,
    delivery: &CompiledEventDelivery,
) -> bool {
    let Some(principal) = delivery.principal.as_deref() else {
        return true;
    };
    let CompiledEventOwner::RecordType { record_type, .. } = &delivery.owner else {
        return false;
    };
    let Some(predecessor) = predecessor else {
        return false;
    };
    let captured = predecessor
        .entities
        .get(record_type)
        .and_then(|entity| entity.hooks.get(&delivery.event_id));
    if captured.and_then(|hook| hook.principal.as_deref()) != Some(principal) {
        return false;
    }
    crate::action_continuation::grants_no_more(
        principal,
        &predecessor.actions.actions,
        &successor.actions().actions,
        |before, action| before.definition_revision == action.definition_revision,
    )
}

/// Unfinished local deliveries, leaving out those `successor` would run with
/// the captured program under the same compiled delivery id and attempt
/// budget, and under no more authority than the active package
/// `predecessor` gives them. Include retired local program kinds so an upgrade
/// cannot strand their work.
pub(crate) async fn retained_local_hook_deliveries(
    transaction: &impl GenericClient,
    successor: Option<(
        &CompiledRegistry,
        Option<&CompiledRegistryMigrationBaseline>,
    )>,
) -> Result<RetainedLocalHookDeliveries> {
    const LIMIT: usize = 100;
    let mut delivery_ids = Vec::new();
    let mut kinds = Vec::new();
    let mut digests = Vec::new();
    let mut timeouts = Vec::new();
    let mut attempts = Vec::new();
    for delivery in successor.into_iter().flat_map(|(registry, predecessor)| {
        registry
            .event_deliveries()
            .deliveries
            .iter()
            .filter(move |delivery| keeps_hook_authority(registry, predecessor, delivery))
    }) {
        if let Some(handler) = &delivery.handler {
            delivery_ids.push(delivery.id.as_str());
            kinds.push(handler.kind.shared().as_str());
            digests.push(handler.digest.as_str());
            timeouts.push(i64::from(delivery.attempt_timeout_ms));
            attempts.push(i16::from(delivery.maximum_attempts));
        }
    }
    let rows = transaction
        .query(
            "SELECT delivery.compiled_delivery_id
         FROM registry_internal.registry_webhook_delivery_state AS state
         JOIN registry_internal.registry_webhook_deliveries AS delivery
           ON delivery.event_id = state.event_id
          AND delivery.compiled_delivery_id = state.compiled_delivery_id
         JOIN registry_internal.registry_outbox AS outbox
           ON outbox.event_id = delivery.event_id
         WHERE delivery.handler_kind <> 'url'
           AND (state.state IN ('pending', 'leased')
                OR (state.state = 'dead-lettered' AND delivery.operator_replay))
           AND outbox.payload IS NOT NULL
           AND outbox.payload_expires_at > transaction_timestamp()
           AND NOT EXISTS (
               SELECT 1
                 FROM unnest($2::text[], $3::text[], $4::text[], $5::bigint[], $6::smallint[])
                      AS carried(compiled_delivery_id, handler_kind, digest, timeout_ms, attempts)
                WHERE carried.compiled_delivery_id = delivery.compiled_delivery_id
                  AND carried.handler_kind = delivery.handler_kind
                  AND carried.digest = delivery.destination_binding_digest
                  AND carried.timeout_ms = delivery.deployed_attempt_timeout_ms
                  AND carried.attempts = delivery.deployed_maximum_attempts
           )
         ORDER BY delivery.compiled_delivery_id, delivery.event_id
         LIMIT $1",
            &[
                &101_i64,
                &delivery_ids,
                &kinds,
                &digests,
                &timeouts,
                &attempts,
            ],
        )
        .await?;
    let mut identifiers = BTreeSet::new();
    for row in rows.iter().take(LIMIT) {
        let identifier: String = row.try_get(0)?;
        if identifier.is_empty() || identifier.len() > 256 {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        identifiers.insert(identifier);
    }
    Ok(RetainedLocalHookDeliveries {
        retained_deliveries: u16::try_from(rows.len().min(LIMIT))
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?,
        compiled_delivery_ids: identifiers.into_iter().collect(),
        truncated: rows.len() > LIMIT,
    })
}

/// Refuse a successor before changing maintenance state when its activated
/// destinations are not the recipients of every retained non-terminal
/// delivery. The package session's exclusive advisory lock prevents Registry
/// workers or mutations from changing this inventory while the check and
/// maintenance transition commit together.
async fn verify_retained_hook_delivery_bindings(
    transaction: &impl GenericClient,
    successor: &CompiledRegistry,
    predecessor: Option<&CompiledRegistryMigrationBaseline>,
    inventory: Option<&EventDestinationCompatibilityInventory>,
) -> Result<()> {
    let tables = transaction
        .query_one(
            "SELECT to_regclass('registry_internal.registry_webhook_deliveries') IS NOT NULL,
                    to_regclass('registry_internal.registry_webhook_delivery_state') IS NOT NULL",
            &[],
        )
        .await?;
    let deliveries_exist = tables.try_get::<_, bool>(0)?;
    let states_exist = tables.try_get::<_, bool>(1)?;
    if !deliveries_exist && !states_exist {
        return Ok(());
    }
    if !deliveries_exist || !states_exist {
        return Err(PostgresKernelError::RegistryUnavailable);
    }

    // A captured local program may finish under the successor only when the
    // successor holds that same program for that same delivery and lets it
    // change no more than before. Any other work settles with the active
    // package first.
    let retained =
        retained_local_hook_deliveries(transaction, Some((successor, predecessor))).await?;
    if retained.retained_deliveries != 0 {
        return Err(PostgresKernelError::RetainedLocalHooks(retained));
    }

    let blocked = blocked_deliveries_in_transaction(
        transaction,
        crate::hooks::DELIVERY_SCHEMA,
        // Local work is settled above.
        |captured| {
            captured.handler_kind != Some(HookHandlerKind::Url)
                || inventory.is_some_and(|inventory| inventory.accepts(captured))
        },
    )
    .await
    .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    if blocked.is_empty() {
        return Ok(());
    }
    Err(PostgresKernelError::RetainedHookBindings(
        RetainedHookDestinations {
            retained_deliveries: blocked
                .iter()
                .map(|entry| entry.unfinished.saturating_add(entry.dead_lettered))
                .fold(0, u64::saturating_add),
            logical_destination_ids: blocked
                .into_iter()
                .filter_map(|entry| entry.logical_destination_id)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        },
    ))
}

/// Drop every view in the two compiler-owned read schemas.
pub(super) async fn drop_managed_read_view_set(client: &impl GenericClient) -> Result<()> {
    // These two schemas are a closed compiler-owned boundary. Reviewed
    // column changes may require their dependent views to be removed
    // first; exact package DDL recreates every candidate view afterward.
    let rows = client
        .query(
            "SELECT schemaname, viewname
               FROM pg_catalog.pg_views
              WHERE schemaname IN ('registry_derived', 'registry_source')
              ORDER BY CASE schemaname WHEN 'registry_derived' THEN 0 ELSE 1 END,
                       viewname",
            &[],
        )
        .await?;
    for row in rows {
        let schema = row
            .try_get::<_, String>(0)
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        let view = row
            .try_get::<_, String>(1)
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        if !matches!(schema.as_str(), "registry_derived" | "registry_source") {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        let schema = SqlIdentifier::parse(&schema)?;
        let view = SqlIdentifier::parse(&view)?;
        client
            .batch_execute(&format!(
                "DROP VIEW {}.{} RESTRICT",
                schema.quoted(),
                view.quoted()
            ))
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
    }
    Ok(())
}

pub(super) fn compiler_statement_runs_after_reviewed_steps(
    statement: &PackageDdlStatement<'_>,
) -> bool {
    if is_spatial_candidate_view_drop_sql(statement.sql) {
        return false;
    }
    statement.kind == DdlStatementKind::View
        || is_spatial_projection_addition(statement)
        || is_deferred_not_null(statement)
        || is_generated_identifier_seed(statement)
        || is_deferred_unique_constraint(statement)
        || is_active_reference_constraint_addition(statement)
}

/// A reviewed backfill may populate an identifier field. Reserve its retained
/// values and validate uniqueness only after the last reviewed data step.
fn is_generated_identifier_seed(statement: &PackageDdlStatement<'_>) -> bool {
    statement.kind == DdlStatementKind::Constraint
        && statement
            .sql
            .contains("registry_internal.registry_generated_identifier_reservations")
}

fn is_deferred_unique_constraint(statement: &PackageDdlStatement<'_>) -> bool {
    statement.kind == DdlStatementKind::Constraint
        && statement.sql.contains(" ADD CONSTRAINT ")
        && statement.sql.contains(" UNIQUE (")
}

/// A column a successor adds for a required field arrives accepting NULL, so
/// the reviewed backfill can populate the rows the entity already holds. The
/// statement that constrains it belongs after those steps.
fn is_deferred_not_null(statement: &PackageDdlStatement<'_>) -> bool {
    statement.kind == DdlStatementKind::Column
        && statement.sql.contains(" ALTER COLUMN ")
        && statement.sql.ends_with(" SET NOT NULL")
}

fn is_spatial_projection_addition(statement: &PackageDdlStatement<'_>) -> bool {
    (statement.kind == DdlStatementKind::Column
        && statement.sql.contains(" ADD COLUMN ")
        && (statement
            .sql
            .contains("registry_spatial_ext.geometry(Point,4326)")
            || statement
                .sql
                .contains("registry_spatial_ext.geometry(MultiPolygon,4326)")))
        || (statement.kind == DdlStatementKind::Index
            && statement.sql.contains(" USING gist ")
            && statement.sql.contains("\"breg_spgeom_"))
}

/// The reviewed SQL may retarget or populate a reference before the compiler
/// installs the corresponding active-row FK. Its source projection and target
/// key are ordinary pre-step statements; only the FK itself is deferred.
fn is_active_reference_constraint_addition(statement: &PackageDdlStatement<'_>) -> bool {
    statement.kind == DdlStatementKind::Reference
        && statement.sql.contains(" ADD CONSTRAINT ")
        && statement.sql.contains(REFERENCE_LIFECYCLE_COLUMN)
}

async fn verify_compiled_prerequisites_for_client(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    migration_role: &SqlIdentifier,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    let required_policy_roles = super::roles::required_policy_roles(registry, runtime_role);
    super::roles::verify_policy_roles(
        client,
        migration_role,
        runtime_role,
        &required_policy_roles,
        registry.ddl().requires_postgis,
    )
    .await?;
    if registry.ddl().requires_btree_gist {
        verify_btree_gist(client).await?;
    }
    if registry.ddl().requires_postgis {
        verify_postgis_prerequisites(
            client,
            migration_role,
            runtime_role,
            registry.ddl().requires_spatial_bbox(),
        )
        .await?;
    }
    Ok(())
}

fn ledger_step(
    ledger: &MigrationLedgerEntry,
    migration_ordinal: i32,
    step_ordinal: i32,
) -> Result<&MigrationLedgerStep> {
    let matches = ledger
        .steps
        .iter()
        .filter(|step| {
            step.migration_ordinal == migration_ordinal && step.step_ordinal == step_ordinal
        })
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    Ok(matches[0])
}

fn map_reviewed_pattern_error(
    error: tokio_postgres::Error,
    registry: &CompiledRegistry,
    step: &ValidatedReviewedMigrationStep,
) -> PostgresKernelError {
    let field = error
        .as_db_error()
        .and_then(|error| error.constraint())
        .and_then(|constraint| pattern_field_for_constraint(registry, constraint))
        .or_else(|| {
            if error.code() != Some(&tokio_postgres::error::SqlState::INVALID_REGULAR_EXPRESSION) {
                return None;
            }
            let objects = match &step.descriptor {
                ReviewedMigrationStepDescriptor::TransactionalSql { objects, .. }
                | ReviewedMigrationStepDescriptor::ChunkedBackfill { objects, .. }
                | ReviewedMigrationStepDescriptor::FieldEncryptionBackfill { objects, .. } => {
                    objects
                }
            };
            let mut fields = objects
                .iter()
                .filter_map(|object| pattern_field_for_constraint(registry, &object.physical_name));
            let field = fields.next()?;
            // A PostgreSQL syntax error has no constraint name. Keep a field
            // address only when the reviewed step binds one unambiguous rule.
            fields.all(|other| other == field).then_some(field)
        });
    map_pattern_database_error(error, field)
}

pub(crate) async fn live_reference_validation_tables(
    transaction: &impl GenericClient,
    step: &ValidatedReviewedMigrationStep,
    objects: &[ReviewedMigrationObject],
) -> Result<Vec<String>> {
    if step.reference_validation_tables.is_empty() {
        return Ok(Vec::new());
    }
    let (sources, constraints): (Vec<_>, Vec<_>) = objects
        .iter()
        .filter(|object| {
            object.kind == ReviewedMigrationObjectKind::Constraint
                && object
                    .member_id
                    .as_deref()
                    .is_some_and(|member| member.starts_with("reference:"))
        })
        .map(|object| (object.table.as_str(), object.physical_name.as_str()))
        .unzip();
    // Earlier steps may have retired an old target table or installed an
    // intermediate FK target. Resolve the current constraint as well as the
    // checked models/SQL so a separate VALIDATE sees its actual target.
    let rows = transaction
        .query(
            "SELECT relation.relname::text
               FROM pg_catalog.pg_class relation
               JOIN pg_catalog.pg_namespace namespace ON namespace.oid = relation.relnamespace
              WHERE namespace.nspname = 'registry_data'
                AND (relation.relname::text = ANY($1::text[])
                     OR relation.oid IN (
                         SELECT foreign_key.confrelid
                           FROM pg_catalog.pg_constraint foreign_key
                           JOIN pg_catalog.pg_class source ON source.oid = foreign_key.conrelid
                           JOIN pg_catalog.pg_namespace source_namespace
                             ON source_namespace.oid = source.relnamespace
                           JOIN unnest($2::text[], $3::text[]) touched(source_table, constraint_name)
                             ON source.relname = touched.source_table
                            AND foreign_key.conname = touched.constraint_name
                          WHERE foreign_key.contype = 'f'
                            AND source_namespace.nspname = 'registry_data'
                     ))
              ORDER BY relation.relname",
            &[&step.reference_validation_tables, &sources, &constraints],
        )
        .await?;
    Ok(rows.into_iter().map(|row| row.get(0)).collect())
}

fn step_tables(step: &ValidatedReviewedMigrationStep) -> Result<Vec<String>> {
    let objects = match &step.descriptor {
        ReviewedMigrationStepDescriptor::TransactionalSql { objects, .. }
        | ReviewedMigrationStepDescriptor::ChunkedBackfill { objects, .. }
        | ReviewedMigrationStepDescriptor::FieldEncryptionBackfill { objects, .. } => objects,
    };
    let tables = objects
        .iter()
        .map(|object| object.table.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if tables.is_empty() {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    Ok(tables)
}

async fn execute_boolean_assertion(
    transaction: &impl GenericClient,
    assertion: &ValidatedReviewedMigrationAssertion,
) -> Result<()> {
    if assertion.sha256 != statement_checksum(&assertion.sql) {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    let rows = transaction
        .query(&assertion.sql, &[])
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    if rows.len() != 1 || rows[0].len() != 1 {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    let accepted = rows[0]
        .try_get::<_, Option<bool>>(0)
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    if accepted != Some(true) {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    Ok(())
}

/// Resolve the fields a blind-index re-index step re-derives: the successor
/// fields whose blind-index columns the step's objects name. The reviewed plan
/// validation already bound each object to a declared lookup; a step that
/// names anything else fails closed here.
pub(crate) fn reindexed_blind_index_fields<'a>(
    registry: &'a CompiledRegistry,
    entity_id: &'a str,
    step: &ValidatedReviewedMigrationStep,
) -> Result<Vec<ReindexedBlindIndex<'a>>> {
    let entity: &CompiledEntity = registry
        .entities()
        .get(entity_id)
        .ok_or(PostgresKernelError::RegistryUnavailable)?;
    let mut reindexed = Vec::new();
    for object in step.descriptor.objects() {
        let field_id = object
            .member_id
            .as_deref()
            .and_then(|member| member.strip_suffix("#lookup"))
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        let field = entity
            .fields
            .get(field_id)
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        let blind = field
            .encryption
            .as_ref()
            .and_then(|encryption| encryption.blind_index.as_ref())
            .filter(|blind| blind.physical_name == object.physical_name)
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        reindexed.push(ReindexedBlindIndex {
            entity_id,
            field,
            blind,
        });
    }
    if reindexed.is_empty() {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    Ok(reindexed)
}

/// The envelope columns a re-index reads, in the order of its fields.
fn reindexed_envelope_projection(reindexed: &[ReindexedBlindIndex<'_>]) -> String {
    reindexed
        .iter()
        .map(|field| crate::generated_ddl::quote_identifier(&field.field.physical_name))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The digest one row's envelope yields under the field's current
/// normalization list, or `None` for a null envelope. An envelope that does
/// not open, or whose plaintext is not text, fails closed without a value.
fn rederived_digest(
    service: &FieldEncryptionService,
    field: &ReindexedBlindIndex<'_>,
    row: &tokio_postgres::Row,
    field_index: usize,
) -> Result<Option<Vec<u8>>> {
    let record_id: Uuid = row
        .try_get(0)
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    let envelope: Option<Vec<u8>> = row
        .try_get(field_index + 1)
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    let Some(envelope) = envelope else {
        return Ok(None);
    };
    let opened = service
        .open(
            field.entity_id,
            field.field.id.as_str(),
            &record_id.to_string(),
            &envelope,
        )
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    let plaintext =
        std::str::from_utf8(&opened).map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    Ok(Some(
        service
            .blind_index(
                field.entity_id,
                field.field.id.as_str(),
                &FieldEncryptionService::normalize(&field.blind.normalization, plaintext),
            )
            .to_vec(),
    ))
}

/// The value-free result of scanning the rows one blind-index re-index step
/// walks: how many rows the step has still to walk, and, per re-indexed field
/// in field order, the record ids whose new digests would collide on a unique
/// blind index, capped at [`MAX_NAMED_REINDEX_DUPLICATES`].
#[derive(Debug)]
pub(crate) struct BlindIndexReindexScan {
    pub(crate) remaining_rows: u64,
    pub(crate) duplicate_record_ids: Vec<Vec<String>>,
}

/// Bound the records one re-index collision report names, per field, so a
/// bulk collision cannot flood an operator surface.
const MAX_NAMED_REINDEX_DUPLICATES: usize = 64;

/// Scan, inside the caller's transaction, every row a blind-index re-index
/// step would re-derive. It counts the rows after `after_record_id` (every
/// row when `None`) and, for each unique lookup, re-derives every row's new
/// digest from its envelope to find the records that would collide. Both the
/// apply and the operator preflight use it, so they agree on what the apply
/// refuses. Nothing is written; `FORCE ROW LEVEL SECURITY` is lifted for the
/// scan and restored before it returns.
pub(crate) async fn scan_blind_index_reindex(
    transaction: &tokio_postgres::Transaction<'_>,
    service: &FieldEncryptionService,
    table: &str,
    reindexed: &[ReindexedBlindIndex<'_>],
    after_record_id: Option<Uuid>,
) -> Result<BlindIndexReindexScan> {
    let table = SqlIdentifier::parse(table)?;
    // The migration role owns the table, but FORCE ROW LEVEL SECURITY would
    // subject this read to the default deny and hide every row.
    set_force_row_security(transaction, &[table.as_str().to_owned()], false).await?;
    let remaining: i64 = transaction
        .query_one(
            &format!(
                "SELECT pg_catalog.count(*)
                 FROM registry_data.{}
                 WHERE ($1::pg_catalog.uuid IS NULL OR record_id > $1)",
                table.quoted()
            ),
            &[&after_record_id],
        )
        .await
        .map_err(|_| PostgresKernelError::Connection)?
        .try_get(0)
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    let remaining_rows =
        u64::try_from(remaining).map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    let mut duplicates = vec![BTreeSet::new(); reindexed.len()];
    if reindexed.iter().any(|field| field.blind.unique) {
        let envelopes = reindexed_envelope_projection(reindexed);
        let select_sql = format!(
            "SELECT record_id, {envelopes}
             FROM registry_data.{}
             WHERE ($1::uuid IS NULL OR record_id > $1::uuid)
             ORDER BY record_id
             LIMIT $2",
            table.quoted()
        );
        prepare_unique_blind_index_preflight(transaction).await?;
        let named_cap = i64::try_from(MAX_NAMED_REINDEX_DUPLICATES)
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
        let mut page_after: Option<Uuid> = None;
        loop {
            let rows = transaction
                .query(
                    &select_sql,
                    &[&page_after, &FIELD_ENCRYPTION_DUPLICATE_PREFLIGHT_PAGE_SIZE],
                )
                .await
                .map_err(|_| PostgresKernelError::Connection)?;
            if rows.is_empty() {
                break;
            }
            for (field_index, field) in reindexed.iter().enumerate() {
                if !field.blind.unique {
                    continue;
                }
                let mut digests = Vec::with_capacity(rows.len());
                let mut record_ids = Vec::with_capacity(rows.len());
                for row in &rows {
                    let record_id: Uuid = row
                        .try_get(0)
                        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
                    if let Some(digest) = rederived_digest(service, field, row, field_index)? {
                        digests.push(digest);
                        record_ids.push(record_id);
                    }
                }
                let field_slot = i16::try_from(field_index)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
                let page_duplicates = record_unique_blind_index_page(
                    transaction,
                    field_slot,
                    &digests,
                    &record_ids,
                    named_cap,
                )
                .await?;
                let named = &mut duplicates[field_index];
                for record_id in page_duplicates {
                    if named.len() < MAX_NAMED_REINDEX_DUPLICATES {
                        named.insert(record_id);
                    }
                }
            }
            page_after = Some(
                rows.last()
                    .and_then(|row| row.try_get(0).ok())
                    .ok_or(PostgresKernelError::RegistryUnavailable)?,
            );
        }
    }
    set_force_row_security(transaction, &[table.as_str().to_owned()], true).await?;
    Ok(BlindIndexReindexScan {
        remaining_rows,
        duplicate_record_ids: duplicates
            .into_iter()
            .map(|named| named.into_iter().collect())
            .collect(),
    })
}

/// Clear, on the rows the walk has not re-derived yet (every row after
/// `after_record_id`, this chunk included), each stored digest of a unique
/// lookup that equals a digest this chunk is about to write. The apply
/// preflight proved the new digests unique and maintenance keeps every other
/// writer out, so a stored digest equal to a new one is stale: its row takes
/// its own new digest when the walk reaches it. Clearing it first keeps the
/// unique index from refusing that valid end state mid-run. Until the walk
/// reaches a cleared row, a lookup cannot find it; maintenance keeps every
/// reader out until the step completes.
async fn clear_stale_unique_digests(
    transaction: &tokio_postgres::Transaction<'_>,
    table: &SqlIdentifier,
    reindexed: &[ReindexedBlindIndex<'_>],
    after_record_id: Option<Uuid>,
    rederived: &[(Uuid, Vec<Option<Vec<u8>>>)],
) -> Result<()> {
    for (field_index, field) in reindexed.iter().enumerate() {
        if !field.blind.unique {
            continue;
        }
        let digests = rederived
            .iter()
            .filter_map(|(_, digests)| digests[field_index].clone())
            .collect::<Vec<_>>();
        if digests.is_empty() {
            continue;
        }
        let column = crate::generated_ddl::quote_identifier(&field.blind.physical_name);
        transaction
            .execute(
                &format!(
                    "UPDATE registry_data.{} SET {column} = NULL
                     WHERE ($1::pg_catalog.uuid IS NULL OR record_id > $1)
                       AND {column} = ANY($2::pg_catalog.bytea[])",
                    table.quoted()
                ),
                &[&after_record_id, &digests],
            )
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
    }
    Ok(())
}

/// Resolve the covered fields of one field-encryption backfill step: the
/// successor fields the step's objects name, each paired with its predecessor
/// plaintext field from the verified baseline. A predecessor that is already
/// encrypted names a key rotation, which this engine step does not implement,
/// so it fails closed.
pub(crate) fn covered_field_encryption_fields<'a>(
    registry: &'a CompiledRegistry,
    predecessor_baseline: Option<&'a CompiledRegistryMigrationBaseline>,
    entity_id: &'a str,
    step: &ValidatedReviewedMigrationStep,
) -> Result<Vec<FieldEncryptionCoveredField<'a>>> {
    let entity: &CompiledEntity = registry
        .entities()
        .get(entity_id)
        .ok_or(PostgresKernelError::RegistryUnavailable)?;
    let baseline = predecessor_baseline.ok_or(PostgresKernelError::RegistryUnavailable)?;
    let prior_entity = baseline
        .entities
        .get(entity_id)
        .ok_or(PostgresKernelError::RegistryUnavailable)?;
    let objects = match &step.descriptor {
        ReviewedMigrationStepDescriptor::FieldEncryptionBackfill { objects, .. } => objects,
        _ => return Err(PostgresKernelError::RegistryUnavailable),
    };
    let mut covered = Vec::new();
    for object in objects {
        let member_id = object
            .member_id
            .as_deref()
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        if member_id.ends_with("#lookup") {
            continue;
        }
        let candidate = entity
            .fields
            .get(member_id)
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        if candidate.encryption.is_none() {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        let prior = prior_entity
            .fields
            .get(member_id)
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        if prior.encryption.is_some() {
            return Err(PostgresKernelError::RegistryUnavailable);
        }
        let api_name = entity
            .stored_fields
            .iter()
            .find(|field| field.logical.id == member_id)
            .map(|field| field.logical.api_name.as_str())
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        let predecessor_api_name = prior_entity
            .stored_fields
            .iter()
            .find(|field| field.logical.id == member_id)
            .map(|field| field.logical.api_name.as_str())
            .ok_or(PostgresKernelError::RegistryUnavailable)?;
        covered.push(FieldEncryptionCoveredField {
            entity_id,
            candidate,
            prior,
            blind: candidate
                .encryption
                .as_ref()
                .and_then(|encryption| encryption.blind_index.as_ref()),
            api_name,
            predecessor_api_name,
            logical_field_id: candidate.id.as_str(),
        });
    }
    if covered.is_empty() {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    Ok(covered)
}

/// The JSON projection of one predecessor plaintext column, matching the shape
/// the mutation read path serves, so sealing derives exactly the canonical
/// string a re-submitted current value would carry.
pub(crate) fn prior_plaintext_projection(prior: &CompiledField) -> String {
    let column = crate::generated_ddl::quote_identifier(&prior.physical_name);
    match &prior.field_type {
        crate::contract::FieldTypeSource::Decimal { .. } => format!("to_jsonb({column}::text)"),
        _ => format!("to_jsonb({column})"),
    }
}

/// The canonical plaintext string of one projected column value, or `None` for
/// null. Validation is the same field-type validation a write passes, so a
/// stored value that no longer parses fails the apply closed instead of
/// sealing an unusable string.
pub(crate) fn field_plaintext_string(
    prior: &CompiledField,
    value: &Value,
) -> Result<Option<String>> {
    if value.is_null() {
        return Ok(None);
    }
    if !crate::data::validate_field_value(crate::data::FieldValue::Json(value), &prior.field_type) {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    let text = match &prior.field_type {
        crate::contract::FieldTypeSource::Boolean => value
            .as_bool()
            .ok_or(PostgresKernelError::RegistryUnavailable)?
            .to_string(),
        crate::contract::FieldTypeSource::Int64 => value
            .as_i64()
            .ok_or(PostgresKernelError::RegistryUnavailable)?
            .to_string(),
        crate::contract::FieldTypeSource::Crs84Point { .. }
        | crate::contract::FieldTypeSource::Crs84Polygon { .. }
        | crate::contract::FieldTypeSource::Structured { .. } => String::from_utf8(
            registry_platform_canonical_json::canonicalize_json(value)
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?,
        )
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?,
        _ => value
            .as_str()
            .ok_or(PostgresKernelError::RegistryUnavailable)?
            .to_owned(),
    };
    Ok(Some(text))
}

/// Prepare transaction-local, value-free collision state shared by the apply
/// and operator preflights. The migration role contract includes temporary
/// table authority. Only keyed 32-byte digests and record ids cross into it;
/// normalized plaintext remains in the bounded client page that derived them.
pub(crate) async fn prepare_unique_blind_index_preflight(
    transaction: &tokio_postgres::Transaction<'_>,
) -> Result<()> {
    transaction
        .batch_execute(
            "CREATE TEMPORARY TABLE IF NOT EXISTS field_encryption_preflight_unique_values (
                 field_slot smallint NOT NULL,
                 digest bytea NOT NULL,
                 first_record_id uuid NOT NULL,
                 PRIMARY KEY (field_slot, digest)
             ) ON COMMIT DROP;
             TRUNCATE pg_temp.field_encryption_preflight_unique_values",
        )
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    Ok(())
}

/// Insert one bounded digest page, retaining only the first record for each
/// field/digest pair, then return the bounded record ids participating in a
/// collision introduced by this page. The insert and lookup are separate
/// statements so the lookup sees rows the insert just committed to the
/// transaction-local table.
pub(crate) async fn record_unique_blind_index_page(
    transaction: &tokio_postgres::Transaction<'_>,
    field_slot: i16,
    digests: &[Vec<u8>],
    record_ids: &[Uuid],
    maximum_named_records: i64,
) -> Result<Vec<String>> {
    if digests.len() != record_ids.len() || maximum_named_records <= 0 {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    if digests.is_empty() {
        return Ok(Vec::new());
    }
    // `tokio-postgres` encodes PostgreSQL arrays from owned vectors. These
    // clones remain page-bounded and avoid handing it a doubly borrowed slice.
    let page_digests = digests.to_vec();
    let page_record_ids = record_ids.to_vec();
    transaction
        .execute(
            "INSERT INTO pg_temp.field_encryption_preflight_unique_values
                 (field_slot, digest, first_record_id)
             SELECT DISTINCT ON (page.digest) $1, page.digest, page.record_id
               FROM unnest($2::bytea[], $3::uuid[]) WITH ORDINALITY
                    AS page(digest, record_id, ordinal)
              ORDER BY page.digest, page.ordinal
             ON CONFLICT (field_slot, digest) DO NOTHING",
            &[&field_slot, &page_digests, &page_record_ids],
        )
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    transaction
        .query(
            "WITH page AS (
                 SELECT digest, record_id
                   FROM unnest($2::bytea[], $3::uuid[]) AS value(digest, record_id)
             ), collision_records AS (
                 SELECT stored.first_record_id AS record_id
                   FROM page
                   JOIN pg_temp.field_encryption_preflight_unique_values AS stored
                     ON stored.field_slot = $1
                    AND stored.digest = page.digest
                  WHERE stored.first_record_id <> page.record_id
                 UNION
                 SELECT page.record_id
                   FROM page
                   JOIN pg_temp.field_encryption_preflight_unique_values AS stored
                     ON stored.field_slot = $1
                    AND stored.digest = page.digest
                  WHERE stored.first_record_id <> page.record_id
             )
             SELECT record_id::text
               FROM collision_records
              ORDER BY record_id
              LIMIT $4",
            &[
                &field_slot,
                &page_digests,
                &page_record_ids,
                &maximum_named_records,
            ],
        )
        .await
        .map_err(|_| PostgresKernelError::Connection)?
        .into_iter()
        .map(|row| {
            row.try_get(0)
                .map_err(|_| PostgresKernelError::RegistryUnavailable)
        })
        .collect()
}

/// The fixed per-row sealing statement of one step: every covered field's
/// envelope column and blind-index column are set together with the plaintext
/// column being nulled, in the same row update.
fn field_encryption_update_statement(
    table: &SqlIdentifier,
    covered: &[FieldEncryptionCoveredField<'_>],
) -> String {
    let mut assignments = Vec::new();
    let mut parameter = 2;
    for field in covered {
        let envelope = crate::generated_ddl::quote_identifier(&field.candidate.physical_name);
        assignments.push(format!("{envelope} = ${parameter}"));
        parameter += 1;
        if let Some(blind) = field.blind {
            let blind_column = crate::generated_ddl::quote_identifier(&blind.physical_name);
            assignments.push(format!("{blind_column} = ${parameter}"));
            parameter += 1;
        }
        let plaintext = crate::generated_ddl::quote_identifier(&field.prior.physical_name);
        assignments.push(format!("{plaintext} = NULL"));
    }
    format!(
        "UPDATE registry_data.{}
            SET {}
          WHERE record_id = $1",
        table.quoted(),
        assignments.join(", ")
    )
}

/// The value-free content counts one field's pre-drop verification produced.
/// Every count names rows, never values.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct FieldEncryptionContentVerification {
    sealed_rows: u64,
    sealed_journal_rows: u64,
    accepted_plaintext_journal_rows: u64,
    accepted_proposal_target_rows: u64,
    accepted_proposal_submission_rows: u64,
    accepted_idempotency_rows: u64,
    accepted_outbox_rows: u64,
}

/// Verify one covered field's stored content, by counting every affected row,
/// before any reviewed DROP COLUMN of the plaintext column can run.
///
/// The live table is authoritative: every row either carries no value, or an
/// envelope that authenticates and whose recomputed blind index matches the
/// stored one. Any remaining live plaintext fails closed. The journal, change
/// request targets and proposals, cached responses, and retained outbox
/// payloads are counted per copy and classified as sealed or as plaintext the
/// declared history choice explicitly accepts; nothing is decrypted into a
/// row it did not already seal.
async fn verify_field_encryption_content(
    transaction: &tokio_postgres::Transaction<'_>,
    service: &FieldEncryptionService,
    field: &FieldEncryptionCoveredField<'_>,
    table: &SqlIdentifier,
    target_package_revision: &str,
) -> Result<FieldEncryptionContentVerification> {
    let mut verification = FieldEncryptionContentVerification::default();
    let entity_id = field.entity_id;
    let field_id = field.logical_field_id;

    let envelope_column = crate::generated_ddl::quote_identifier(&field.candidate.physical_name);
    let plaintext_projection = prior_plaintext_projection(field.prior);
    let blind_selection = field
        .blind
        .map(|blind| {
            format!(
                ", {}",
                crate::generated_ddl::quote_identifier(&blind.physical_name)
            )
        })
        .unwrap_or_default();
    let live_sql = format!(
        "SELECT record_id, {envelope_column}{blind_selection}, {plaintext_projection}
           FROM registry_data.{}
          WHERE ($1::uuid IS NULL OR record_id > $1::uuid)
          ORDER BY record_id",
        table.quoted()
    );
    let live_sql = format!("{live_sql} LIMIT $2");
    let mut after_record_id: Option<Uuid> = None;
    loop {
        let live_rows = transaction
            .query(
                &live_sql,
                &[
                    &after_record_id,
                    &FIELD_ENCRYPTION_LIVE_VERIFICATION_PAGE_SIZE,
                ],
            )
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
        if live_rows.is_empty() {
            break;
        }
        for row in &live_rows {
            let record_uuid: Uuid = row
                .try_get(0)
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
            let record_id = record_uuid.to_string();
            let envelope: Option<Vec<u8>> = row
                .try_get(1)
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
            let blind: Option<Vec<u8>> = if field.blind.is_some() {
                row.try_get(2)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?
            } else {
                None
            };
            let plaintext_column_index = if field.blind.is_some() { 3 } else { 2 };
            let plaintext = row
                .try_get::<_, Option<Value>>(plaintext_column_index)
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?
                .unwrap_or(Value::Null);
            if !plaintext.is_null() {
                // The live row still holds plaintext this step was required to seal.
                return Err(PostgresKernelError::RegistryUnavailable);
            }
            let Some(envelope) = envelope else {
                if blind.is_some() {
                    return Err(PostgresKernelError::RegistryUnavailable);
                }
                after_record_id = Some(record_uuid);
                continue;
            };
            let opened = service
                .open(entity_id, field_id, &record_id, &envelope)
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
            if let Some(blind_config) = field.blind {
                let plaintext = String::from_utf8(opened.to_vec())
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
                let expected = service.blind_index(
                    entity_id,
                    field_id,
                    &FieldEncryptionService::normalize(&blind_config.normalization, &plaintext),
                );
                match blind {
                    Some(stored) if stored.as_slice() == expected.as_slice() => {}
                    _ => return Err(PostgresKernelError::RegistryUnavailable),
                }
            } else if blind.is_some() {
                return Err(PostgresKernelError::RegistryUnavailable);
            }
            verification.sealed_rows = verification
                .sealed_rows
                .checked_add(1)
                .ok_or(PostgresKernelError::RegistryUnavailable)?;
            after_record_id = Some(record_uuid);
        }
    }

    // Journal rows this apply wrote at the target revision must carry the
    // tagged envelope member and authenticate; a plaintext member at or after
    // the boundary is the masquerade direction and fails closed.
    let journal_sql = "SELECT record_id, record_revision, snapshot
                         FROM registry_internal.registry_revisions
                        WHERE entity_id = $1
                          AND package_revision = $2
                          AND (
                              $3::uuid IS NULL
                              OR (record_id, record_revision) > ($3::uuid, $4::bigint)
                          )
                        ORDER BY record_id, record_revision
                        LIMIT $5";
    let mut after_journal_record_id: Option<Uuid> = None;
    let mut after_journal_revision: Option<i64> = None;
    loop {
        let journal_rows = transaction
            .query(
                journal_sql,
                &[
                    &entity_id,
                    &target_package_revision,
                    &after_journal_record_id,
                    &after_journal_revision,
                    &FIELD_ENCRYPTION_JOURNAL_VERIFICATION_PAGE_SIZE,
                ],
            )
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
        if journal_rows.is_empty() {
            break;
        }
        for row in &journal_rows {
            let record_uuid: Uuid = row
                .try_get(0)
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
            let record_revision: i64 = row
                .try_get(1)
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
            let snapshot: Option<Vec<u8>> = row
                .try_get(2)
                .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
            if let Some(snapshot) = snapshot {
                let snapshot: Value = serde_json::from_slice(&snapshot)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
                if let Some(member) = snapshot.get(field_id) {
                    let Some(envelope) =
                        registry_platform_crypto::field_encryption::parse_envelope_member(member)
                    else {
                        return Err(PostgresKernelError::RegistryUnavailable);
                    };
                    service
                        .open(entity_id, field_id, &record_uuid.to_string(), &envelope)
                        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
                    verification.sealed_journal_rows = verification
                        .sealed_journal_rows
                        .checked_add(1)
                        .ok_or(PostgresKernelError::RegistryUnavailable)?;
                }
            }
            after_journal_record_id = Some(record_uuid);
            after_journal_revision = Some(record_revision);
        }
    }

    let accepted_plaintext_journal = transaction
        .query_one(
            "SELECT count(*)::bigint
               FROM registry_internal.registry_revisions
              WHERE entity_id = $1
                AND package_revision <> $2
                AND convert_from(snapshot, 'UTF8')::jsonb ? $3",
            &[&entity_id, &target_package_revision, &field_id],
        )
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    verification.accepted_plaintext_journal_rows =
        u64::try_from(accepted_plaintext_journal.get::<_, i64>(0))
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;

    // Every target copy present while the flip transaction holds the apply
    // lock predates the flip. A structured plaintext value can legitimately
    // have the envelope tag's JSON shape, so value shape cannot subtract it
    // from the accepted pre-flip count. Proposal copies include both frozen
    // effect changes and application-precondition guard values.
    let request_targets = transaction
        .query_one(
            "SELECT count(*) FILTER (
                        WHERE base_snapshot ? $2 OR after_snapshot ? $2
                    )::bigint
               FROM registry_internal.registry_proposal_targets
              WHERE target_entity_id = $1",
            &[&entity_id, &field_id],
        )
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    let target_mentions: i64 = request_targets.get(0);
    verification.accepted_proposal_target_rows =
        u64::try_from(target_mentions).map_err(|_| PostgresKernelError::RegistryUnavailable)?;

    // A frozen effect target keeps the snake-case member names of its tagged
    // form (`entity_id`); guard targets and other frozen members are camelCase.
    let request_proposals = transaction
        .query_one(
            "SELECT count(*)::bigint
               FROM registry_internal.registry_proposal_submissions AS proposal
              WHERE snapshot IS NOT NULL
                AND (
                    EXISTS (
                        SELECT 1
                          FROM jsonb_array_elements(
                                   COALESCE(proposal.snapshot -> 'effects', '[]'::jsonb)
                               ) AS effect
                          CROSS JOIN LATERAL jsonb_array_elements(
                              COALESCE(effect -> 'fieldChanges', '[]'::jsonb)
                          ) AS field_change
                         WHERE effect -> 'target' ->> 'entity_id' = $1
                           AND field_change ->> 'field' = $2
                    )
                    OR EXISTS (
                        SELECT 1
                          FROM jsonb_array_elements(
                              COALESCE(
                                  proposal.snapshot #> '{applicationPreconditions,targets}',
                                  '[]'::jsonb
                              )
                          ) AS guard
                         WHERE guard ->> 'entityId' = $1
                           AND guard -> 'values' ? $2
                    )
                )",
            &[&entity_id, &field_id],
        )
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    verification.accepted_proposal_submission_rows =
        u64::try_from(request_proposals.get::<_, i64>(0))
            .map_err(|_| PostgresKernelError::RegistryUnavailable)?;

    // The recursive path binds as text and casts in the server: no client
    // parameter type maps to jsonpath, and the explicit I/O cast is exact.
    let cached_responses = transaction
        .query_one(
            "SELECT count(*)::bigint
               FROM registry_internal.registry_idempotency
              WHERE convert_from(response_body, 'UTF8')::jsonb @? ($1::text)::jsonpath",
            &[&recursive_member_path(field.predecessor_api_name)?],
        )
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    verification.accepted_idempotency_rows = u64::try_from(cached_responses.get::<_, i64>(0))
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;

    let retained_payloads = transaction
        .query_one(
            "SELECT count(*)::bigint
               FROM registry_internal.registry_outbox
              WHERE payload IS NOT NULL
                AND convert_from(payload, 'UTF8')::jsonb @? ($1::text)::jsonpath",
            &[&recursive_member_path(field.logical_field_id)?],
        )
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    verification.accepted_outbox_rows = u64::try_from(retained_payloads.get::<_, i64>(0))
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;

    Ok(verification)
}

/// The recursive JSONPath that matches one api-named member anywhere in a
/// response or payload document. Api names are compiler identifiers, so a
/// quote or backslash refuses rather than escaping.
pub(crate) fn recursive_member_path(api_name: &str) -> Result<String> {
    if api_name.is_empty()
        || api_name
            .chars()
            .any(|character| matches!(character, '"' | '\\'))
    {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    Ok(format!("$.**.\"{api_name}\""))
}

/// Record one field's flip boundary and its value-free verification counts.
/// The row lands in the same transaction as the step's completion, so a
/// verified step and its boundary are atomic.
async fn record_field_encryption_flip(
    transaction: &tokio_postgres::Transaction<'_>,
    field: &FieldEncryptionCoveredField<'_>,
    boundary_package_revision: &str,
    history_choice: ReviewedFieldEncryptionHistory,
    history_commit_position: i64,
    verification: &FieldEncryptionContentVerification,
) -> Result<()> {
    let history_choice = match history_choice {
        ReviewedFieldEncryptionHistory::EraseAndRebaseline => "erase-and-rebaseline",
        ReviewedFieldEncryptionHistory::RetainPlaintextHistory => "retain-plaintext-history",
    };
    let changed = transaction
        .execute(
            "INSERT INTO registry_internal.registry_field_encryption_flips (
                 entity_id, field_id, boundary_package_revision, history_choice,
                 history_commit_position,
                 sealed_row_count, sealed_journal_row_count,
                 accepted_plaintext_journal_row_count, accepted_proposal_target_row_count,
                 accepted_proposal_submission_row_count, accepted_idempotency_row_count,
                 accepted_outbox_row_count
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            &[
                &field.entity_id,
                &field.candidate.id,
                &boundary_package_revision,
                &history_choice,
                &history_commit_position,
                &i64::try_from(verification.sealed_rows)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?,
                &i64::try_from(verification.sealed_journal_rows)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?,
                &i64::try_from(verification.accepted_plaintext_journal_rows)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?,
                &i64::try_from(verification.accepted_proposal_target_rows)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?,
                &i64::try_from(verification.accepted_proposal_submission_rows)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?,
                &i64::try_from(verification.accepted_idempotency_rows)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?,
                &i64::try_from(verification.accepted_outbox_rows)
                    .map_err(|_| PostgresKernelError::RegistryUnavailable)?,
            ],
        )
        .await
        .map_err(|_| PostgresKernelError::Connection)?;
    if changed != 1 {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    Ok(())
}

/// Returns the Record types present in `predecessor` whose `hierarchy`
/// declaration is added or changed in `candidate`.
pub(crate) fn hierarchy_fill_entities(
    predecessor: &crate::package::CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistry,
) -> Vec<String> {
    candidate
        .entities()
        .iter()
        .filter_map(|(id, candidate_entity)| {
            let prev_entity = predecessor.entities.get(id)?;
            if candidate_entity.hierarchy.is_some()
                && prev_entity.hierarchy != candidate_entity.hierarchy
            {
                Some(id.clone())
            } else {
                None
            }
        })
        .collect()
}

fn hierarchy_closure_table_entity_id<'a>(
    registry: &'a CompiledRegistry,
    sql: &str,
) -> Option<&'a str> {
    let prefix = "CREATE TABLE registry_derived.\"";
    let rest = sql.strip_prefix(prefix)?;
    let table_name = rest.split('"').next()?;
    registry
        .entities()
        .values()
        .find(|entity| {
            entity.hierarchy.is_some()
                && crate::hierarchy::closure_table_name(&entity.id) == table_name
        })
        .map(|entity| entity.id.as_str())
}

/// Checks existing rows of each hierarchy entity inside the caller's
/// transaction, temporarily lifting and restoring `FORCE ROW LEVEL SECURITY`.
/// Returns `(entity_id, closure_rows)` for each checked entity.
pub(crate) async fn check_existing_hierarchies_in(
    transaction: &tokio_postgres::Transaction<'_>,
    registry: &CompiledRegistry,
    entity_ids: &[String],
) -> Result<Vec<(String, u64)>> {
    let mut results = Vec::with_capacity(entity_ids.len());
    for entity_id in entity_ids {
        let Some(entity) = registry.entities().get(entity_id) else {
            continue;
        };
        let table = entity.physical_table.clone();
        set_force_row_security(transaction, std::slice::from_ref(&table), false).await?;
        let check = crate::hierarchy::check_existing_hierarchy(transaction, entity).await;
        let restore = set_force_row_security(transaction, &[table], true).await;
        let check = check.map_err(|_| PostgresKernelError::Connection)?;
        restore?;
        if check.has_cycle {
            return Err(PostgresKernelError::HierarchyCycle {
                entity_id: entity.id.clone(),
            });
        }
        if check.max_depth > i32::from(crate::hierarchy::MAX_HIERARCHY_DEPTH) {
            return Err(PostgresKernelError::HierarchyTooDeep {
                entity_id: entity.id.clone(),
            });
        }
        results.push((
            entity.id.clone(),
            u64::try_from(check.closure_rows.max(0)).unwrap_or(0),
        ));
    }
    Ok(results)
}

async fn fill_existing_hierarchy_in(
    transaction: &tokio_postgres::Transaction<'_>,
    registry: &CompiledRegistry,
    entity_id: &str,
) -> Result<()> {
    let Some(entity) = registry.entities().get(entity_id) else {
        return Ok(());
    };
    let Some(parent_id) = crate::hierarchy::parent_field_id(entity) else {
        return Ok(());
    };
    check_existing_hierarchies_in(transaction, registry, std::slice::from_ref(&entity.id)).await?;
    let table = entity.physical_table.clone();
    let parent_col = entity.fields[parent_id].physical_name.as_str();
    let fill_sql = crate::hierarchy::fill_closure_sql(entity, parent_col);
    set_force_row_security(transaction, std::slice::from_ref(&table), false).await?;
    let filled = transaction.batch_execute(&fill_sql).await;
    let restore = set_force_row_security(transaction, &[table], true).await;
    filled.map_err(|_| PostgresKernelError::Connection)?;
    restore?;
    Ok(())
}

/// Toggle `FORCE ROW LEVEL SECURITY` on entity tables for the duration of one
/// maintenance transaction, so the migration authority that owns the tables can
/// read and write the rows it must reconcile. Non-owner roles keep every policy
/// either way, and the `ALTER TABLE` holds the table exclusively until the
/// caller commits or rolls back.
pub(crate) async fn set_force_row_security(
    transaction: &impl GenericClient,
    tables: &[String],
    forced: bool,
) -> Result<()> {
    let action = if forced { "FORCE" } else { "NO FORCE" };
    for table in tables {
        let table = SqlIdentifier::parse(table)?;
        transaction
            .batch_execute(&format!(
                "ALTER TABLE registry_data.{} {action} ROW LEVEL SECURITY",
                table.quoted()
            ))
            .await
            .map_err(|_| PostgresKernelError::Connection)?;
    }
    Ok(())
}

pub(super) async fn set_local_migration_timeouts(
    transaction: &impl GenericClient,
    lock_timeout_ms: u64,
    statement_timeout_ms: u64,
) -> Result<()> {
    set_local_duration_timeouts(
        transaction,
        Duration::from_millis(lock_timeout_ms),
        Duration::from_millis(statement_timeout_ms),
    )
    .await
}

async fn set_local_duration_timeouts(
    transaction: &impl GenericClient,
    lock_timeout: Duration,
    statement_timeout: Duration,
) -> Result<()> {
    validate_timeout(
        lock_timeout,
        Duration::from_secs(300),
        "reviewed migration lock timeout is outside its bound",
    )?;
    validate_timeout(
        statement_timeout,
        MAX_VERIFIED_DDL_STATEMENT_TIMEOUT,
        "reviewed migration statement timeout is outside its bound",
    )?;
    let lock_timeout = u64::try_from(lock_timeout.as_millis())
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    let statement_timeout = u64::try_from(statement_timeout.as_millis())
        .map_err(|_| PostgresKernelError::RegistryUnavailable)?;
    transaction
        .execute(
            "SELECT pg_catalog.set_config('lock_timeout', $1, true),
                    pg_catalog.set_config('statement_timeout', $2, true)",
            &[
                &format!("{lock_timeout}ms"),
                &format!("{statement_timeout}ms"),
            ],
        )
        .await?;
    Ok(())
}

fn ensure_apply_lock(lock_held: bool) -> Result<()> {
    if !lock_held {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    Ok(())
}

fn ensure_verified_package_session(lock_held: bool, role_verified: bool) -> Result<()> {
    ensure_apply_lock(lock_held)?;
    if !role_verified {
        return Err(PostgresKernelError::RoleInvariant(
            "package apply did not verify the configured migration role",
        ));
    }
    Ok(())
}

/// Whether a failed advisory lock statement means another session holds the
/// lock. The lock statement waits only for the lock, so the lock timeout, or
/// a shorter statement timeout, ending that wait is the only way it fails
/// with either code. Only a statement that waits for nothing but the lock
/// may be read this way.
pub(crate) fn lock_wait_ended(error: &tokio_postgres::Error) -> bool {
    matches!(
        error.code(),
        Some(code)
            if code == &tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE
                || code == &tokio_postgres::error::SqlState::QUERY_CANCELED
    )
}

fn validate_timeout(timeout: Duration, maximum: Duration, message: &'static str) -> Result<()> {
    if timeout < Duration::from_millis(1) || timeout > maximum {
        return Err(PostgresKernelError::Configuration(message));
    }
    Ok(())
}

async fn set_session_timeout(client: &Client, name: &str, timeout: Duration) -> Result<()> {
    let timeout_millis = u64::try_from(timeout.as_millis()).map_err(|_| {
        PostgresKernelError::Configuration("apply timeout is outside PostgreSQL bounds")
    })?;
    client
        .execute(
            "SELECT pg_catalog.set_config($1, $2, false)",
            &[&name, &format!("{timeout_millis}ms")],
        )
        .await?;
    Ok(())
}

async fn set_local_statement_timeout(client: &impl GenericClient, timeout: Duration) -> Result<()> {
    let timeout_millis = u64::try_from(timeout.as_millis()).map_err(|_| {
        PostgresKernelError::Configuration(
            "verified DDL statement timeout is outside PostgreSQL bounds",
        )
    })?;
    client
        .execute(
            "SELECT pg_catalog.set_config('statement_timeout', $1, true)",
            &[&format!("{timeout_millis}ms")],
        )
        .await?;
    Ok(())
}

fn validate_package_ddl(
    statements: &[PackageDdlStatement<'_>],
    statement_timeout: Duration,
) -> Result<()> {
    let sql = statements
        .iter()
        .map(|statement| statement.sql)
        .collect::<Vec<_>>();
    validate_verified_ddl_request(true, &sql, statement_timeout)?;
    if statements
        .iter()
        .any(|statement| statement.checksum != statement_checksum(statement.sql))
    {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    Ok(())
}

fn validate_statement_checksum(statement: &PackageDdlStatement<'_>) -> Result<()> {
    if statement.checksum != statement_checksum(statement.sql) {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    Ok(())
}

async fn verify_initial_resumable_state(
    client: &impl GenericClient,
    target: &ExpectedRegistryIdentity,
) -> Result<()> {
    let row = client
        .query_opt(
            "SELECT 1
             FROM registry_internal.registry_state
             WHERE singleton
               AND maintenance_status IN ('applying', 'failed')
               AND maintenance_target_package_digest = $1
               AND package_id = $2
               AND database_id = $3
               AND active_package_digest = $1
               AND active_activation_id = $4
               AND schema_fingerprint = $5
             FOR UPDATE",
            &[
                &target.package_digest,
                &target.package_id,
                &target.database_id,
                &target.activation_uuid()?,
                &target.schema_fingerprint,
            ],
        )
        .await?;
    if row.is_none() {
        return Err(PostgresKernelError::CatalogInvariant(
            "recorded initial activation does not match this target; inspect bregctl status and retry the exact pinned package, or preserve this database and provision a separate empty database for a rebuilt initial package",
        ));
    }
    Ok(())
}

async fn verify_successor_resumable_state(
    client: &impl GenericClient,
    current: &ExpectedRegistryIdentity,
    target: &ExpectedRegistryIdentity,
) -> Result<()> {
    let row = client
        .query_opt(
            "SELECT 1
             FROM registry_internal.registry_state
             WHERE singleton
               AND maintenance_status IN ('applying', 'failed')
               AND maintenance_target_package_digest = $1
               AND package_id = $2
               AND database_id = $3
               AND active_package_digest = $4
               AND active_activation_id = $5
               AND schema_fingerprint = $6
             FOR UPDATE",
            &[
                &target.package_digest,
                &current.package_id,
                &current.database_id,
                &current.package_digest,
                &current.activation_uuid()?,
                &current.schema_fingerprint,
            ],
        )
        .await?;
    if row.is_none() {
        return Err(PostgresKernelError::RegistryUnavailable);
    }
    Ok(())
}

fn validate_failed_resume_request(
    lock_held: bool,
    current: &ExpectedRegistryIdentity,
    target_package_digest: &str,
) -> Result<()> {
    ensure_apply_lock(lock_held)?;
    current.validate()?;
    if target_package_digest.is_empty() {
        return Err(PostgresKernelError::Configuration(
            "resume target package digest must be non-empty",
        ));
    }
    Ok(())
}

fn validate_verified_ddl_request(
    lock_held: bool,
    statements: &[&str],
    statement_timeout: Duration,
) -> Result<()> {
    ensure_apply_lock(lock_held)?;
    if statement_timeout < Duration::from_millis(1)
        || statement_timeout > MAX_VERIFIED_DDL_STATEMENT_TIMEOUT
    {
        return Err(PostgresKernelError::Configuration(
            "verified DDL statement timeout must be between 1 millisecond and 1 hour",
        ));
    }
    if statements.is_empty() || statements.len() > MAX_VERIFIED_DDL_STATEMENTS {
        return Err(PostgresKernelError::Configuration(
            "verified DDL statement count is outside its bound",
        ));
    }
    if statements.iter().any(|statement| {
        statement.trim().is_empty() || statement.len() > MAX_VERIFIED_DDL_STATEMENT_BYTES
    }) {
        return Err(PostgresKernelError::Configuration(
            "verified DDL statement text is empty or outside its bound",
        ));
    }
    Ok(())
}

impl Drop for DedicatedApplyConnection {
    fn drop(&mut self) {
        if self.locked {
            self.connection_task.abort();
        }
    }
}

/// The activation state the database records, as `bregctl status` reports
/// it: the singleton state row and every ledger entry in apply order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RecordedActivationStatus {
    pub snapshot: MaintenanceSnapshot,
    pub ledger: Vec<RecordedLedgerEntry>,
}

/// One activation ledger entry, without its checksums, artifact bindings,
/// backup references, or operator reference hash.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RecordedLedgerEntry {
    pub posture: registry_platform_config::Posture,
    pub activation_id: String,
    pub apply_order: i64,
    pub package_digest: String,
    pub predecessor_package_digest: Option<String>,
    pub registry_revision: String,
    pub plan_kind: String,
    pub migration_kind: String,
    pub outcome: String,
    pub role_mode: String,
    pub started_at: String,
    pub completed_at: Option<String>,
    pub applied_at: Option<String>,
}

/// The outcome of reading the activation state without the apply lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ActivationStatusRead {
    /// No package was ever applied.
    Uninitialized,
    /// The database holds registry state this release does not recognise.
    Unrecognized,
    Recorded(RecordedActivationStatus),
}

/// Reads the activation state as the migration role in one read-only
/// repeatable-read transaction. It takes no apply lock, so it answers while
/// an apply holds that lock, and it writes nothing.
pub(crate) async fn read_activation_status(
    config: &ConnectionConfig,
    migration_role: &SqlIdentifier,
    statement_timeout: Duration,
) -> Result<ActivationStatusRead> {
    validate_timeout(
        statement_timeout,
        MAX_VERIFIED_DDL_STATEMENT_TIMEOUT,
        "status statement timeout must be between 1 millisecond and 1 hour",
    )?;
    let (mut client, connection_task) = connect_dedicated(config).await?;
    let result = async {
        verify_migration_role(&client, migration_role).await?;
        client
            .execute(
                "SELECT pg_catalog.set_config('search_path',
                         'pg_catalog, registry_internal, registry_data, pg_temp', false)",
                &[],
            )
            .await?;
        set_session_timeout(&client, "statement_timeout", statement_timeout).await?;
        let transaction = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await?;
        let status = read_activation_status_in(&transaction).await?;
        transaction.rollback().await?;
        Ok(status)
    }
    .await;
    connection_task.abort();
    result
}

async fn read_activation_status_in(
    transaction: &tokio_postgres::Transaction<'_>,
) -> Result<ActivationStatusRead> {
    match registry_state_shape(transaction).await? {
        RegistryStateShape::Absent => return Ok(ActivationStatusRead::Uninitialized),
        RegistryStateShape::Unrecognized => return Ok(ActivationStatusRead::Unrecognized),
        RegistryStateShape::Ledger => {}
    }
    let Some(row) = transaction
        .query_opt(
            "SELECT package_id, database_id, active_package_digest,
                    active_activation_id::text, schema_fingerprint,
                    maintenance_status, maintenance_target_package_digest,
                    coalesce(to_jsonb(registry_state) ->> 'posture', 'production')
             FROM registry_internal.registry_state
             WHERE singleton",
            &[],
        )
        .await?
    else {
        return Ok(ActivationStatusRead::Uninitialized);
    };
    let snapshot = MaintenanceSnapshot {
        identity: ExpectedRegistryIdentity {
            package_id: row.try_get(0)?,
            database_id: row.try_get(1)?,
            package_digest: row.try_get(2)?,
            activation_id: row.try_get(3)?,
            schema_fingerprint: row.try_get(4)?,
        },
        maintenance_status: row.try_get(5)?,
        maintenance_target_package_digest: row.try_get(6)?,
        posture: super::catalog::recorded_posture(row.try_get(7)?)?,
    };
    let rows = transaction
        .query(
            "SELECT activation_id::text, apply_order, package_digest,
                    predecessor_package_digest, registry_revision, plan_kind,
                    migration_kind, outcome, role_mode,
                    to_char(started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(completed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(applied_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    coalesce(to_jsonb(m) ->> 'posture', 'production')
             FROM registry_internal.registry_migrations m
             ORDER BY apply_order",
            &[],
        )
        .await?;
    let ledger = rows
        .iter()
        .map(|row| {
            let plan_kind: String = row.try_get(5)?;
            if !matches!(plan_kind.as_str(), "initial" | "successor") {
                return Err(PostgresKernelError::RegistryUnavailable);
            }
            Ok(RecordedLedgerEntry {
                posture: super::catalog::recorded_posture(row.try_get(12)?)?,
                activation_id: row.try_get(0)?,
                apply_order: row.try_get(1)?,
                package_digest: row.try_get(2)?,
                predecessor_package_digest: row.try_get(3)?,
                registry_revision: row.try_get(4)?,
                plan_kind,
                migration_kind: row.try_get(6)?,
                outcome: row.try_get(7)?,
                role_mode: row.try_get(8)?,
                started_at: row.try_get(9)?,
                completed_at: row.try_get(10)?,
                applied_at: row.try_get(11)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(ActivationStatusRead::Recorded(RecordedActivationStatus {
        snapshot,
        ledger,
    }))
}

async fn connect_dedicated(config: &ConnectionConfig) -> Result<(Client, JoinHandle<()>)> {
    match config.tls_connector() {
        ConnectionTls::Rustls(connector) => {
            let (client, connection) = config.postgres().connect(connector).await?;
            let task = tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok((client, task))
        }
        ConnectionTls::Plaintext => {
            let (client, connection) = config.postgres().connect(NoTls).await?;
            let task = tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok((client, task))
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "postgres-test")]
    use std::{env, str::FromStr};

    use serde_json::json;
    #[cfg(feature = "postgres-test")]
    use tokio_postgres::Config;

    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::parse_project_json;
    use crate::migration_plan::ChunkCursorProtocol;
    #[cfg(feature = "postgres-test")]
    use crate::postgres::PoolBounds;

    use super::*;

    #[test]
    fn advisory_lock_key_is_deterministic_and_registry_scoped() {
        let first = RegistryLockKey::derive("registry-a").expect("Registry id is valid");
        let repeated = RegistryLockKey::derive("registry-a").expect("Registry id is valid");
        let other = RegistryLockKey::derive("registry-b").expect("Registry id is valid");
        assert_eq!(first, repeated);
        assert_ne!(first, other);
        assert!(RegistryLockKey::derive("").is_err());
    }

    #[test]
    fn verified_ddl_requires_the_apply_lock_and_bounded_nonempty_statements() {
        assert!(matches!(
            validate_verified_ddl_request(
                false,
                &["CREATE TABLE registry_data.probe (id int)"],
                Duration::from_secs(1),
            ),
            Err(PostgresKernelError::RegistryUnavailable)
        ));
        assert!(matches!(
            validate_verified_ddl_request(true, &[], Duration::from_secs(1)),
            Err(PostgresKernelError::Configuration(_))
        ));
        assert!(matches!(
            validate_verified_ddl_request(true, &[" \n\t"], Duration::from_secs(1)),
            Err(PostgresKernelError::Configuration(_))
        ));

        let excessive_count =
            vec!["CREATE TABLE registry_data.probe (id int)"; MAX_VERIFIED_DDL_STATEMENTS + 1];
        assert!(matches!(
            validate_verified_ddl_request(true, &excessive_count, Duration::from_secs(1)),
            Err(PostgresKernelError::Configuration(_))
        ));
        let oversized = "x".repeat(MAX_VERIFIED_DDL_STATEMENT_BYTES + 1);
        assert!(matches!(
            validate_verified_ddl_request(true, &[oversized.as_str()], Duration::from_secs(1)),
            Err(PostgresKernelError::Configuration(_))
        ));
        assert!(validate_verified_ddl_request(
            true,
            &["CREATE TABLE registry_data.probe (id int)"],
            Duration::from_millis(1),
        )
        .is_ok());
        assert!(validate_verified_ddl_request(
            true,
            &["CREATE TABLE registry_data.probe (id int)"],
            MAX_VERIFIED_DDL_STATEMENT_TIMEOUT,
        )
        .is_ok());
        assert!(matches!(
            validate_verified_ddl_request(
                true,
                &["CREATE TABLE registry_data.probe (id int)"],
                Duration::from_nanos(1),
            ),
            Err(PostgresKernelError::Configuration(_))
        ));
        assert!(matches!(
            validate_verified_ddl_request(
                true,
                &["CREATE TABLE registry_data.probe (id int)"],
                MAX_VERIFIED_DDL_STATEMENT_TIMEOUT + Duration::from_millis(1),
            ),
            Err(PostgresKernelError::Configuration(_))
        ));
    }

    #[test]
    fn deferred_requiredness_runs_after_the_reviewed_steps() {
        let statement = |sql, kind| PackageDdlStatement {
            sql,
            checksum: "",
            kind,
            pattern_field: None,
            membership_source: None,
            ordinal: 0,
        };
        assert!(compiler_statement_runs_after_reviewed_steps(&statement(
            "ALTER TABLE registry_data.\"breg_e_asset\" ALTER COLUMN \"breg_f_batch\" SET NOT NULL",
            DdlStatementKind::Column,
        )));
        assert!(!compiler_statement_runs_after_reviewed_steps(&statement(
            "ALTER TABLE registry_data.\"breg_e_asset\" ADD COLUMN \"breg_f_batch\" varchar(16)",
            DdlStatementKind::Column,
        )));
        assert!(!compiler_statement_runs_after_reviewed_steps(&statement(
            "ALTER TABLE registry_data.\"breg_e_asset\" ALTER COLUMN \"breg_f_batch\" DROP NOT NULL",
            DdlStatementKind::Column,
        )));
        assert!(compiler_statement_runs_after_reviewed_steps(&statement(
            "INSERT INTO registry_internal.registry_generated_identifier_reservations SELECT 1",
            DdlStatementKind::Constraint,
        )));
        assert!(compiler_statement_runs_after_reviewed_steps(&statement(
            "ALTER TABLE registry_data.\"breg_e_asset\" ADD CONSTRAINT \"breg_generated_number\" UNIQUE (\"breg_f_number\")",
            DdlStatementKind::Constraint,
        )));
        assert!(compiler_statement_runs_after_reviewed_steps(&statement(
            "ALTER TABLE registry_data.\"breg_e_asset\" NO FORCE ROW LEVEL SECURITY;\n\
             ALTER TABLE registry_data.\"breg_e_site\" NO FORCE ROW LEVEL SECURITY;\n\
             ALTER TABLE registry_data.\"breg_e_asset\" ADD CONSTRAINT \"breg_ar_site\" FOREIGN KEY (\"breg_f_site\", record_reference_lifecycle) REFERENCES registry_data.\"breg_e_site\" (record_id, record_lifecycle) MATCH SIMPLE ON UPDATE NO ACTION ON DELETE RESTRICT;\n\
             ALTER TABLE registry_data.\"breg_e_asset\" FORCE ROW LEVEL SECURITY;\n\
             ALTER TABLE registry_data.\"breg_e_site\" FORCE ROW LEVEL SECURITY",
            DdlStatementKind::Reference,
        )));
        assert!(!compiler_statement_runs_after_reviewed_steps(&statement(
            "ALTER TABLE registry_data.\"breg_e_asset\" DROP CONSTRAINT \"breg_ar_site\"",
            DdlStatementKind::Reference,
        )));
    }

    #[test]
    fn catalog_activation_requires_the_dedicated_apply_lock() {
        assert!(matches!(
            ensure_apply_lock(false),
            Err(PostgresKernelError::RegistryUnavailable)
        ));
        assert!(ensure_apply_lock(true).is_ok());
    }

    #[test]
    fn exact_catalog_reconciliation_requires_a_verified_apply_session() {
        assert!(matches!(
            ensure_verified_package_session(false, true),
            Err(PostgresKernelError::RegistryUnavailable)
        ));
        assert!(matches!(
            ensure_verified_package_session(true, false),
            Err(PostgresKernelError::RoleInvariant(_))
        ));
        assert!(ensure_verified_package_session(true, true).is_ok());
    }

    #[test]
    fn field_encryption_scan_keys_preserve_predecessor_api_name_and_logical_id() {
        fn compile(api_name: &str, encrypted: bool) -> CompiledRegistry {
            let mut secret = json!({
                "id": "secret",
                "apiName": api_name,
                "type": "string",
                "maximumLength": 256,
                "classification": "restricted"
            });
            if encrypted {
                secret["encrypted"] = json!(true);
            }
            let source = json!({
                "apiVersion": "id.registrystack.org/formats/breg/project/v1",
                "kind": "BRegProject",
                "project": {
                    "id": "field-encryption-scan-keys",
                    "version": "1",
                    "defaultLanguage": "en",
                    "canonicalBaseIri": "https://scan-keys.example.test"
                },
                "datasets":{"test-dataset": {}},"recordTypes":{"case": {
                    "primaryDataset": "test-dataset",
                    "route": "cases",
                    "mutationMode": "mutable",
                    "fields": [secret]
                }},
                "accessProfiles": {"caseworker": {
                    "default": true,
                    "principalClaim": "principal",
                    "requiredScopes": ["records:write"],
                    "permissions": {"records": [{
                        "recordType": "case",
                        "rowBoundaries": "unrestricted",
                        "operations": ["get", "list", "create", "patch"],
                        "readableFields": ["secret"],
                        "writableFields": ["secret"]
                    }]}
                }}
            });
            let project = parse_project_json(&serde_json::to_vec(&source).unwrap())
                .expect("scan-key fixture parses");
            compile_project(&project, &[], CompileProfile::Authoring)
                .expect("scan-key fixture compiles")
        }

        let prior = compile("legacySecret", false);
        let candidate = compile("renamedSecret", true);
        let baseline = CompiledRegistryMigrationBaseline::from_compiled("prior", &prior);
        let entity = &candidate.entities()["case"];
        let field = &entity.fields["secret"];
        let step = ValidatedReviewedMigrationStep {
            descriptor: ReviewedMigrationStepDescriptor::FieldEncryptionBackfill {
                id: "seal-secret".to_owned(),
                entity_id: "case".to_owned(),
                objects: vec![ReviewedMigrationObject {
                    schema: "registry_data".to_owned(),
                    table: entity.physical_table.clone(),
                    entity_id: "case".to_owned(),
                    kind: ReviewedMigrationObjectKind::Field,
                    member_id: Some("secret".to_owned()),
                    physical_name: field.physical_name.clone(),
                }],
                cursor: ChunkCursorProtocol::RecordIdUuidArray,
                chunk_size: 2,
                max_total_rows: 10,
                lock_timeout_ms: 50,
                statement_timeout_ms: 5_000,
            },
            sql: String::new(),
            sha256: String::new(),
            reference_validation_tables: Vec::new(),
        };

        let covered = covered_field_encryption_fields(&candidate, Some(&baseline), "case", &step)
            .expect("rename plus encryption resolves one covered field");
        let covered = &covered[0];
        assert_eq!(covered.api_name, "renamedSecret");
        assert_eq!(covered.predecessor_api_name, "legacySecret");
        assert_eq!(covered.logical_field_id, "secret");
    }

    #[cfg(feature = "postgres-test")]
    #[tokio::test]
    async fn failed_resume_and_ddl_timeout_are_fail_closed_on_real_postgres() {
        let database = InterlockTestDatabase::create().await;
        let current = ExpectedRegistryIdentity {
            package_id: "package-under-test".to_owned(),
            database_id: "database-under-test".to_owned(),
            package_digest: format!("sha256:{}", "c".repeat(64)),
            activation_id: "7b0c2b1e-4a1f-4c55-9f0e-2d5f1c1a9b01".to_owned(),
            schema_fingerprint: "fingerprint-current".to_owned(),
        };
        let target_revision = &format!("sha256:{}", "d".repeat(64));
        database
            .install_failed_state(&current, target_revision)
            .await;
        let initial_state = database.state_snapshot().await;

        let lock_key = RegistryLockKey::derive(database.database.as_str())
            .expect("isolated database name is a valid Registry lock scope");
        let mut apply = DedicatedApplyConnection::acquire(
            &database.migration_config,
            lock_key,
            Duration::from_secs(1),
        )
        .await
        .expect("isolated migration role can acquire the apply lock");

        assert!(matches!(
            apply.resume_failed(&current, "wrong-target").await,
            Err(PostgresKernelError::RegistryUnavailable)
        ));
        let mut wrong_current = current.clone();
        wrong_current.activation_id = "7b0c2b1e-4a1f-4c55-9f0e-2d5f1c1a9b02".to_owned();
        assert!(matches!(
            apply.resume_failed(&wrong_current, target_revision).await,
            Err(PostgresKernelError::RegistryUnavailable)
        ));
        assert_eq!(database.state_snapshot().await, initial_state);
        apply
            .resume_failed(&current, target_revision)
            .await
            .expect("the exact durable failed apply can be resumed");
        assert_eq!(database.state_snapshot().await, initial_state);

        let timed_out = apply
            .execute_verified_ddl(
                &[
                    "CREATE TEMP TABLE verified_ddl_timeout_probe (id integer)",
                    "SELECT pg_sleep(0.2)",
                ],
                Duration::from_millis(20),
            )
            .await;
        assert!(
            matches!(
                &timed_out,
                Err(PostgresKernelError::Statement(failure))
                    if failure.sqlstate.as_deref() == Some("57014")
            ),
            "a statement timeout is a refused statement, as on the package DDL path: {timed_out:?}"
        );
        assert_eq!(database.state_snapshot().await, initial_state);
        apply
            .resume_failed(&current, target_revision)
            .await
            .expect("a timed-out DDL transaction leaves failed recovery state intact");

        let competing_lock = DedicatedApplyConnection::acquire(
            &database.migration_config,
            lock_key,
            Duration::from_millis(20),
        )
        .await;
        assert!(matches!(
            competing_lock,
            Err(PostgresKernelError::MigrationLockHeld)
        ));

        apply
            .execute_verified_ddl(
                &[
                    "CREATE TEMP TABLE verified_ddl_timeout_probe (id integer)",
                    "DROP TABLE verified_ddl_timeout_probe",
                ],
                Duration::from_secs(1),
            )
            .await
            .expect("the timed-out transaction rolls back and the locked session remains usable");
        apply
            .release()
            .await
            .expect("the original apply connection releases its lock");

        let mut reacquired = DedicatedApplyConnection::acquire(
            &database.migration_config,
            lock_key,
            Duration::from_secs(1),
        )
        .await
        .expect("the released apply lock can be acquired again");
        reacquired
            .resume_failed(&current, target_revision)
            .await
            .expect("failed recovery remains exact after lock handoff");
        reacquired
            .release()
            .await
            .expect("the replacement apply connection releases its lock");
        assert_eq!(database.state_snapshot().await, initial_state);
        database.cleanup().await;
    }

    #[cfg(feature = "postgres-test")]
    #[tokio::test]
    async fn live_reference_validation_resolves_the_current_target_and_skips_retired_tables() {
        const SOURCE: &str = "breg_e_source";
        const ACTUAL_TARGET: &str = "breg_e_actual_target";
        const CANDIDATE_TARGET: &str = "breg_e_candidate_target";
        const RETIRED_TARGET: &str = "breg_e_retired_target";
        const RAW_REFERENCE: &str = "breg_r_source_target";

        let database = InterlockTestDatabase::create().await;
        assert!(
            !database
                .admin
                .query_one(
                    "SELECT rolbypassrls FROM pg_catalog.pg_roles WHERE rolname = $1",
                    &[&database.migration_role.as_str()],
                )
                .await
                .expect("migration role attributes read")
                .get::<_, bool>(0),
            "the migration owner does not bypass row security"
        );
        database
            .admin
            .batch_execute(&format!(
                "CREATE SCHEMA registry_data AUTHORIZATION {}",
                database.migration_role.quoted(),
            ))
            .await
            .expect("test administrator provisions the migration-owned data schema");
        let (mut migration, migration_task) =
            connect_plaintext(database.migration_raw.clone()).await;
        migration
            .batch_execute(&format!(
                "CREATE TABLE registry_data.{source} (
                     record_id uuid PRIMARY KEY,
                     target_id uuid NOT NULL
                 );
                 CREATE TABLE registry_data.{actual_target} (record_id uuid PRIMARY KEY);
                 CREATE TABLE registry_data.{candidate_target} (record_id uuid PRIMARY KEY);
                 INSERT INTO registry_data.{actual_target}
                     VALUES ('00000000-0000-0000-0000-000000000001');
                 INSERT INTO registry_data.{source}
                     VALUES (
                         '00000000-0000-0000-0000-000000000002',
                         '00000000-0000-0000-0000-000000000001'
                     );
                 ALTER TABLE registry_data.{source}
                     ADD CONSTRAINT {raw_reference}
                     FOREIGN KEY (target_id)
                     REFERENCES registry_data.{actual_target} (record_id)
                     NOT VALID;
                 ALTER TABLE registry_data.{source} ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE registry_data.{source} FORCE ROW LEVEL SECURITY;
                 ALTER TABLE registry_data.{actual_target} ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE registry_data.{actual_target} FORCE ROW LEVEL SECURITY;
                 ALTER TABLE registry_data.{candidate_target} ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE registry_data.{candidate_target} FORCE ROW LEVEL SECURITY;",
                source = crate::generated_ddl::quote_identifier(SOURCE),
                actual_target = crate::generated_ddl::quote_identifier(ACTUAL_TARGET),
                candidate_target = crate::generated_ddl::quote_identifier(CANDIDATE_TARGET),
                raw_reference = crate::generated_ddl::quote_identifier(RAW_REFERENCE),
            ))
            .await
            .expect("migration owner installs the current raw reference fixture");

        let object = ReviewedMigrationObject {
            schema: "registry_data".to_owned(),
            table: SOURCE.to_owned(),
            entity_id: "source".to_owned(),
            kind: ReviewedMigrationObjectKind::Constraint,
            member_id: Some("reference:target".to_owned()),
            physical_name: RAW_REFERENCE.to_owned(),
        };
        let validate_sql = format!(
            "ALTER TABLE registry_data.{} VALIDATE CONSTRAINT {}",
            crate::generated_ddl::quote_identifier(SOURCE),
            crate::generated_ddl::quote_identifier(RAW_REFERENCE),
        );
        let step = ValidatedReviewedMigrationStep {
            descriptor: ReviewedMigrationStepDescriptor::TransactionalSql {
                id: "validate-current-reference".to_owned(),
                sql_path: "validate-current-reference.sql".to_owned(),
                objects: vec![object.clone()],
                affected_rows: None,
            },
            sql: validate_sql.clone(),
            sha256: statement_checksum(&validate_sql),
            reference_validation_tables: vec![
                SOURCE.to_owned(),
                CANDIDATE_TARGET.to_owned(),
                RETIRED_TARGET.to_owned(),
            ],
        };

        let transaction = migration
            .transaction()
            .await
            .expect("reference validation transaction starts");
        let tables = live_reference_validation_tables(&transaction, &step, &[object])
            .await
            .expect("current reference validation tables resolve");
        assert_eq!(tables.len(), 3);
        assert!(tables.iter().any(|table| table == SOURCE));
        assert!(tables.iter().any(|table| table == ACTUAL_TARGET));
        assert!(tables.iter().any(|table| table == CANDIDATE_TARGET));
        assert!(!tables.iter().any(|table| table == RETIRED_TARGET));

        set_force_row_security(&transaction, &tables, false)
            .await
            .expect("validation tables become visible to their owner");
        transaction
            .batch_execute(&validate_sql)
            .await
            .expect("populated valid rows pass explicit reference validation");
        set_force_row_security(&transaction, &tables, true)
            .await
            .expect("validation restores FORCE ROW LEVEL SECURITY");
        transaction
            .commit()
            .await
            .expect("validated reference commits");

        assert!(database
            .admin
            .query_one(
                "SELECT convalidated
                       FROM pg_catalog.pg_constraint
                      WHERE connamespace = 'registry_data'::regnamespace AND conname = $1",
                &[&RAW_REFERENCE],
            )
            .await
            .expect("raw reference validation state reads")
            .get::<_, bool>(0));
        let forced: Vec<String> = database
            .admin
            .query(
                "SELECT class.relname::text
                   FROM pg_catalog.pg_class class
                   JOIN pg_catalog.pg_namespace namespace ON namespace.oid = class.relnamespace
                  WHERE namespace.nspname = 'registry_data'
                    AND class.relname = ANY($1::text[])
                    AND class.relforcerowsecurity
                  ORDER BY class.relname",
                &[&tables],
            )
            .await
            .expect("restored row-security state reads")
            .into_iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(forced, tables);

        migration_task.abort();
        database.cleanup().await;
    }

    #[cfg(feature = "postgres-test")]
    struct InterlockTestDatabase {
        admin_root: Config,
        admin: Client,
        admin_task: JoinHandle<()>,
        migration_config: ConnectionConfig,
        migration_raw: Config,
        database: SqlIdentifier,
        migration_role: SqlIdentifier,
    }

    #[cfg(feature = "postgres-test")]
    impl InterlockTestDatabase {
        async fn create() -> Self {
            let url = env::var("BREG_TEST_DATABASE_URL")
                .expect("BREG_TEST_DATABASE_URL is required for the real interlock test");
            let admin_root = Config::from_str(&url)
                .expect("BREG_TEST_DATABASE_URL must be a valid PostgreSQL URL");
            let suffix = format!("{}_{}", std::process::id(), Uuid::new_v4().simple());
            let database = SqlIdentifier::parse(&format!("breg_interlock_{suffix}"))
                .expect("generated database identifier is valid");
            let migration_role = SqlIdentifier::parse(&format!("breg_il_migration_{suffix}"))
                .expect("generated migration role identifier is valid");
            let password = format!("rs{suffix}password");

            let (root, root_task) = connect_plaintext(admin_root.clone()).await;
            root.batch_execute(&format!(
                "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{}';",
                migration_role.quoted(),
                password,
            ))
            .await
            .expect("test administrator can create an isolated migration role");
            root.batch_execute(&format!("CREATE DATABASE {};", database.quoted()))
                .await
                .expect("test administrator can create an isolated database");
            root_task.abort();

            let mut database_admin = admin_root.clone();
            database_admin.dbname(database.as_str());
            let (admin, admin_task) = connect_plaintext(database_admin).await;
            admin
                .batch_execute(&format!(
                    "REVOKE ALL ON DATABASE {} FROM PUBLIC;
                     GRANT CONNECT, TEMPORARY ON DATABASE {} TO {};
                     CREATE SCHEMA registry_internal AUTHORIZATION {};",
                    database.quoted(),
                    database.quoted(),
                    migration_role.quoted(),
                    migration_role.quoted(),
                ))
                .await
                .expect("test administrator can constrain and provision the isolated database");

            let mut migration_raw = admin_root.clone();
            migration_raw.dbname(database.as_str());
            migration_raw.user(migration_role.as_str());
            migration_raw.password(password);
            let bounds = PoolBounds::new(
                1,
                Duration::from_secs(2),
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .expect("interlock test pool bounds are valid");
            let migration_config =
                ConnectionConfig::from_test_config(migration_raw.clone(), bounds)
                    .expect("interlock test migration configuration is valid");
            Self {
                admin_root,
                admin,
                admin_task,
                migration_config,
                migration_raw,
                database,
                migration_role,
            }
        }

        async fn install_failed_state(
            &self,
            current: &ExpectedRegistryIdentity,
            target_revision: &str,
        ) {
            let (migration, migration_task) = connect_plaintext(self.migration_raw.clone()).await;
            migration
                .batch_execute(
                    "CREATE TABLE registry_internal.registry_state (
                         singleton boolean PRIMARY KEY CHECK (singleton),
                         package_id text NOT NULL,
                         database_id text NOT NULL,
                         active_package_digest text NOT NULL,
                         active_activation_id uuid NOT NULL,
                         schema_fingerprint text NOT NULL,
                         maintenance_status text NOT NULL,
                         maintenance_target_package_digest text,
                         updated_at timestamptz NOT NULL DEFAULT transaction_timestamp()
                     );",
                )
                .await
                .expect("isolated migration role can install the state fixture");
            migration
                .execute(
                    "INSERT INTO registry_internal.registry_state (
                         singleton, package_id, database_id, active_package_digest,
                         active_activation_id, schema_fingerprint,
                         maintenance_status, maintenance_target_package_digest
                     ) VALUES (true, $1, $2, $3, $4, $5, 'failed', $6)",
                    &[
                        &current.package_id,
                        &current.database_id,
                        &current.package_digest,
                        &current
                            .activation_uuid()
                            .expect("the fixture activation id is a canonical UUID"),
                        &current.schema_fingerprint,
                        &target_revision,
                    ],
                )
                .await
                .expect("isolated migration role can seed durable failed state");
            migration_task.abort();
        }

        async fn state_snapshot(
            &self,
        ) -> (
            String,
            String,
            String,
            String,
            String,
            String,
            Option<String>,
        ) {
            let row = self
                .admin
                .query_one(
                    "SELECT package_id, database_id, active_package_digest,
                            active_activation_id::text, schema_fingerprint,
                            maintenance_status, maintenance_target_package_digest
                     FROM registry_internal.registry_state
                     WHERE singleton",
                    &[],
                )
                .await
                .expect("isolated failed state remains queryable");
            (
                row.get(0),
                row.get(1),
                row.get(2),
                row.get(3),
                row.get(4),
                row.get(5),
                row.get(6),
            )
        }

        async fn cleanup(self) {
            self.admin_task.abort();
            let (root, root_task) = connect_plaintext(self.admin_root).await;
            root.batch_execute(&format!(
                "DROP DATABASE {} WITH (FORCE);",
                self.database.quoted(),
            ))
            .await
            .expect("isolated interlock test database can be removed");
            root.batch_execute(&format!("DROP ROLE {};", self.migration_role.quoted()))
                .await
                .expect("isolated interlock test role can be removed");
            root_task.abort();
        }
    }

    #[cfg(feature = "postgres-test")]
    async fn connect_plaintext(config: Config) -> (Client, JoinHandle<()>) {
        let (client, connection) = config
            .connect(NoTls)
            .await
            .expect("real PostgreSQL interlock test connection succeeds");
        let task = tokio::spawn(async move {
            let _ = connection.await;
        });
        (client, task)
    }

    #[cfg(feature = "postgres-test")]
    mod trial_installations {
        use std::{fs, path::Path, sync::Arc};

        use tokio::{
            io::{AsyncRead, AsyncWrite},
            net::{TcpListener, TcpStream},
            sync::Notify,
        };
        use tokio_postgres::config::Host;

        use super::*;
        use crate::{
            compiler::compile_project_with_assets,
            contract::{parse_module_yaml, parse_project_yaml, ModuleAssetSource},
            postgres::{
                initialize_compiled_registry_state_for_test, install_compiled_schema,
                migration_ledger::RoleMode, posture_test_support::TestDatabase,
                RegistryStateTestIdentity,
            },
        };

        /// An engine table that nothing else in the catalog depends on. A
        /// registry without it stands for one an older version installed.
        const ENGINE_TABLE: &str = "registry_internal.registry_subject_access_log";

        struct Installed {
            database: TestDatabase,
            registry: CompiledRegistry,
            catalog: ExpectedManagedCatalog,
            current: ExpectedRegistryIdentity,
            target: ExpectedRegistryIdentity,
            ledger: MigrationLedgerEntry,
            /// The digest of the engine table as this version installs it.
            definition: String,
            /// The table of the first Record type.
            records: String,
        }

        impl Installed {
            async fn create() -> Self {
                Self::create_from(&one_record_type()).await
            }

            /// A registry whose first Record type has only text fields and
            /// holds one row.
            async fn create_from(project: &Value) -> Self {
                let installed = Self::install(compile(project)).await;
                let entity = installed.registry.entities().values().next().unwrap();
                installed
                    .administer(&format!(
                        "INSERT INTO {records} (record_id, active_package_revision{columns})
                         SELECT pg_catalog.gen_random_uuid(), '{revision}'{values}",
                        records = installed.records,
                        columns = entity
                            .fields
                            .values()
                            .map(|field| format!(", {}", field.physical_name))
                            .collect::<String>(),
                        revision = installed.current.activation_id,
                        values = ", 'value'".repeat(entity.fields.len()),
                    ))
                    .await;
                installed
            }

            async fn install(registry: CompiledRegistry) -> Self {
                let database = TestDatabase::create(1).await;
                if registry.ddl().requires_btree_gist {
                    database
                        .admin
                        .batch_execute("CREATE EXTENSION btree_gist")
                        .await
                        .expect("the administrator installs the extension");
                }
                let (mut migration, migration_task) = database.connect_migration().await;
                database.provision_policy_roles(&registry).await;
                install_compiled_schema(&migration, &registry, &database.runtime_role)
                    .await
                    .expect("the migration role installs the compiled schema");
                let current = initialize_compiled_registry_state_for_test(
                    &migration,
                    &database.runtime_role,
                    &registry,
                    RegistryStateTestIdentity {
                        package_id: "trial",
                        database_id: "trial-database",
                        label: "active",
                    },
                )
                .await
                .expect("the registry becomes ready");
                let transaction = migration.transaction().await.unwrap();
                let definition =
                    table_definition(&transaction, ENGINE_TABLE, &database.runtime_role)
                        .await
                        .unwrap()
                        .expect("this version installs the engine table");
                transaction.rollback().await.unwrap();
                migration_task.abort();

                database
                    .admin
                    .batch_execute(&format!("DROP TABLE {ENGINE_TABLE}"))
                    .await
                    .expect("the administrator prepares the older registry");
                let entity = registry.entities().values().next().unwrap();
                let records = format!("registry_data.{}", entity.physical_table);

                // The full catalog was measured before the table was dropped,
                // so its fingerprint is the one a successor package seals.
                let target = ExpectedRegistryIdentity {
                    package_digest: statement_checksum("target"),
                    activation_id: Uuid::from_u128(7).to_string(),
                    ..current.clone()
                };
                let ledger = MigrationLedgerEntry {
                    posture: registry_platform_config::Posture::Production,
                    activation_id: Uuid::from_u128(7),
                    package_digest: target.package_digest.clone(),
                    predecessor_package_digest: Some(current.package_digest.clone()),
                    registry_revision: "1".to_owned(),
                    plan_kind: ActivationPlanKind::Successor,
                    migration_kind: MigrationKind::MetadataOnly,
                    role_mode: RoleMode::Split,
                    runtime_role: database.runtime_role.as_str().to_owned(),
                    operator_reference_hash: None,
                    statement_checksums: Vec::new(),
                    artifact_bindings: Vec::new(),
                    backup_references: Vec::new(),
                    steps: Vec::new(),
                };
                Self {
                    catalog: ExpectedManagedCatalog::compiled(&registry),
                    database,
                    registry,
                    current,
                    target,
                    ledger,
                    definition,
                    records,
                }
            }

            fn engine_table(&self) -> EngineTable<'_> {
                EngineTable {
                    name: ENGINE_TABLE,
                    definition: &self.definition,
                }
            }

            fn transition(&self) -> MaintenanceTransition<'_> {
                MaintenanceTransition {
                    ledger: &self.ledger,
                    expected_catalog: &self.catalog,
                    migration_role: &self.database.migration_role,
                    runtime_role: &self.database.runtime_role,
                }
            }

            /// The apply connection. It fails when another session holds the
            /// registry lock.
            async fn acquire(&self, config: &ConnectionConfig) -> DedicatedApplyConnection {
                DedicatedApplyConnection::acquire_for_verified_package(
                    config,
                    RegistryLockKey::derive("trial").unwrap(),
                    &self.database.migration_role,
                    Duration::from_secs(1),
                    Duration::from_secs(60),
                )
                .await
                .expect("the registry lock is free")
            }

            async fn administer(&self, statements: &str) {
                self.database
                    .admin
                    .batch_execute(statements)
                    .await
                    .unwrap_or_else(|error| panic!("{statements}: {error:?}"));
            }

            /// Makes `statement` a part of the engine installation, right after
            /// it granted the engine table.
            async fn also_install(&self, statement: &str) {
                self.administer(&format!(
                    "DROP EVENT TRIGGER IF EXISTS also_install;
                     CREATE OR REPLACE FUNCTION public.also_install() RETURNS event_trigger
                         LANGUAGE plpgsql SECURITY DEFINER AS $also$
                     BEGIN
                         IF EXISTS (
                             SELECT 1 FROM pg_catalog.pg_event_trigger_ddl_commands()
                              WHERE command_tag = 'CREATE FUNCTION'
                                AND object_identity =
                                    'registry_internal.expire_subject_access_log()'
                         ) THEN
                             {statement};
                         END IF;
                     END $also$;
                     CREATE EVENT TRIGGER also_install ON ddl_command_end
                         EXECUTE FUNCTION public.also_install();"
                ))
                .await;
            }

            /// What a trial has to leave as it was: the catalog with every
            /// storage file, and the state, ledger, and Record rows.
            async fn state(&self) -> (CatalogSnapshot, Vec<String>) {
                let admin = &self.database.admin;
                admin.batch_execute("BEGIN").await.unwrap();
                let catalog = snapshot(
                    admin,
                    &self.database.runtime_role,
                    &self.catalog,
                    &BTreeSet::new(),
                )
                .await
                .unwrap();
                let rows = admin
                    .query(
                        &format!(
                            "SELECT to_jsonb(s)::text FROM registry_internal.registry_state s
                             UNION ALL
                             SELECT to_jsonb(m)::text FROM registry_internal.registry_migrations m
                             UNION ALL
                             SELECT to_jsonb(r)::text FROM {} r
                             ORDER BY 1",
                            self.records
                        ),
                        &[],
                    )
                    .await
                    .unwrap();
                admin.batch_execute("ROLLBACK").await.unwrap();
                (catalog, rows.iter().map(|row| row.get(0)).collect())
            }

            /// Begins the successor and installs the engine objects, as an
            /// activation does.
            async fn activate(&self) {
                let mut apply = self.acquire(&self.database.migration_config).await;
                apply
                    .begin_successor_package(
                        &self.registry,
                        None,
                        &self.current,
                        &self.target,
                        &self.ledger,
                        None,
                        None,
                        &self.catalog,
                    )
                    .await
                    .expect("the successor begins");
                apply
                    .reconcile_exact_target_catalog(
                        &self.registry,
                        &self.target,
                        self.transition(),
                        Duration::from_secs(60),
                    )
                    .await
                    .expect("the successor installs the engine objects");
                apply.release().await.unwrap();
            }

            async fn trial(&self) -> (TrialInstallation, Duration) {
                self.trial_of(&self.target, &[self.engine_table()]).await
            }

            async fn trial_of(
                &self,
                target: &ExpectedRegistryIdentity,
                engine_tables: &[EngineTable<'_>],
            ) -> (TrialInstallation, Duration) {
                self.trial_over(&self.database.migration_config, target, engine_tables)
                    .await
            }

            /// Runs one trial. Whatever its outcome is, the registry is as it
            /// was and its lock is free again.
            async fn trial_over(
                &self,
                config: &ConnectionConfig,
                target: &ExpectedRegistryIdentity,
                engine_tables: &[EngineTable<'_>],
            ) -> (TrialInstallation, Duration) {
                let (catalog, rows) = self.state().await;
                let mut apply = self.acquire(config).await;
                let started = Instant::now();
                let outcome = apply
                    .try_successor_installation(
                        &self.registry,
                        None,
                        &self.current,
                        target,
                        self.transition(),
                        None,
                        None,
                        engine_tables,
                    )
                    .await
                    .expect("the arguments belong together");
                let elapsed = started.elapsed();
                if matches!(outcome, TrialInstallation::NotRun(TrialNotRun::Deadline)) {
                    // Nobody has released it yet.
                    self.acquire(&self.database.migration_config)
                        .await
                        .release()
                        .await
                        .unwrap();
                }
                apply.release().await.expect("the registry lock is freed");
                self.acquire(&self.database.migration_config)
                    .await
                    .release()
                    .await
                    .unwrap();
                let (catalog_after, rows_after) = self.state().await;
                assert_eq!(catalog.difference(&catalog_after), BTreeSet::new());
                assert_eq!(rows, rows_after);
                (outcome, elapsed)
            }
        }

        fn one_record_type() -> Value {
            json!({
                "apiVersion": crate::compiler::AUTHORING_API_VERSION,
                "kind": "BRegProject",
                "project": {"id": "trial", "version": "1", "defaultLanguage": "en",
                    "canonicalBaseIri": "https://authoring.example.test"},
                "datasets": {"entries": {}},
                "recordTypes": {"entry": {"primaryDataset": "entries", "route": "entries",
                    "mutationMode": "mutable", "fields": [{"id": "label", "type": "string",
                        "maximumLength": 64, "classification": "internal"}]}},
                "accessProfiles": {"operator": {"default": true, "principalClaim": "principal",
                    "requiredScopes": "unrestricted", "permissions": {"records": [
                        {"recordType": "entry", "operations": ["get"],
                         "readableFields": ["label"], "rowBoundaries": "unrestricted"}]}}},
            })
        }

        /// A project with `count` Record types. Each has ten fields and an
        /// index, and two access profiles reach it.
        fn record_types(count: usize) -> Value {
            let fields = json!([
                {"id": "tenant", "type": "string", "maximumLength": 40, "required": true,
                    "classification": "internal"},
                {"id": "label", "type": "string", "maximumLength": 64, "required": true,
                    "classification": "internal"},
                {"id": "notes", "type": "text", "maximumLength": 500, "classification": "internal"},
                {"id": "amount", "type": "int64", "classification": "internal"},
                {"id": "price", "type": "decimal", "precision": 8, "scale": 2,
                    "minimum": "0.00", "maximum": "999999.99", "classification": "internal"},
                {"id": "opened-on", "type": "date", "classification": "internal"},
                {"id": "observed-at", "type": "timestamp", "classification": "internal"},
                {"id": "enabled", "type": "boolean", "classification": "internal"},
                {"id": "color", "type": "vocabulary-code", "vocabulary": "colors",
                    "classification": "internal"},
                {"id": "parent", "type": "reference", "target": "entry-0",
                    "classification": "internal"},
            ]);
            let names: Vec<&str> = fields
                .as_array()
                .unwrap()
                .iter()
                .map(|field| field["id"].as_str().unwrap())
                .collect();
            let entries = |operations: &[&str], writable: &[&str]| -> Vec<Value> {
                (0..count)
                    .map(|index| {
                        json!({"recordType": format!("entry-{index}"), "operations": operations,
                            "readableFields": names, "writableFields": writable,
                            "filterableFields": ["label"], "sortableFields": ["label"],
                            "rowBoundaries": [
                                {"field": "tenant", "claim": "tenant", "operator": "equals"}]})
                    })
                    .collect()
            };
            let editor = entries(&["create", "get", "list", "patch"], &names);
            let reader = entries(&["get", "list"], &[]);
            let mut project = one_record_type();
            project["vocabularies"] = json!({"colors": {"values": ["red", "blue"]}});
            project["recordTypes"] = (0..count)
                .map(|index| {
                    let name = format!("entry-{index}");
                    let entity = json!({"primaryDataset": "entries", "route": name,
                        "mutationMode": "mutable", "fields": fields,
                        "indexes": [{"id": "by-label", "fields": ["label"]}]});
                    (name, entity)
                })
                .collect();
            project["accessProfiles"] = json!({
                "editor": {"default": true, "principalClaim": "principal",
                    "requiredScopes": ["entries:write"], "permissions": {"records": editor}},
                "reader": {"principalClaim": "principal",
                    "requiredScopes": ["entries:read"], "permissions": {"records": reader}},
            });
            project
        }

        fn compile(project: &Value) -> CompiledRegistry {
            let project = parse_project_json(&serde_json::to_vec(project).unwrap())
                .expect("the project parses");
            compile_project(&project, &[], CompileProfile::Authoring).expect("the project compiles")
        }

        /// Compiles the project at `path` in this repository, with its modules
        /// and their plans. A project with a package identity compiles as the
        /// package of an operator does.
        fn compile_directory(path: &str) -> CompiledRegistry {
            let project = parse_project_yaml(&read(&format!("{path}/registry.yaml"))).unwrap();
            let mut assets = plans(path, None);
            let mut modules = Vec::new();
            for name in names_in(&format!("{path}/modules")) {
                let path = format!("{path}/modules/{name}");
                let module = parse_module_yaml(&read(&format!("{path}/module.yaml"))).unwrap();
                assets.extend(plans(&path, Some(&module.id)));
                modules.push(module);
            }
            let profile = match project.package {
                Some(_) => CompileProfile::Production,
                None => CompileProfile::Authoring,
            };
            compile_project_with_assets(&project, &modules, &assets, profile)
                .unwrap_or_else(|error| panic!("{path}: {error}"))
        }

        fn plans(path: &str, module: Option<&str>) -> Vec<ModuleAssetSource> {
            names_in(&format!("{path}/plans"))
                .into_iter()
                .map(|name| ModuleAssetSource {
                    module: module.map(str::to_owned),
                    path: format!("plans/{name}"),
                    bytes: read(&format!("{path}/plans/{name}")),
                })
                .collect()
        }

        fn in_repository(path: &str) -> std::path::PathBuf {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(path)
        }

        fn read(path: &str) -> Vec<u8> {
            fs::read(in_repository(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
        }

        /// The sorted names in a directory, none if it does not exist.
        fn names_in(path: &str) -> Vec<String> {
            let directory = in_repository(path);
            if !directory.exists() {
                return Vec::new();
            }
            let mut names: Vec<String> = fs::read_dir(directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }

        /// Each failure as one line, in the order the trial reports them.
        fn failures(outcome: &TrialInstallation) -> Vec<String> {
            let TrialInstallation::Failed(failures) = outcome else {
                panic!("the trial failed: {outcome:?}");
            };
            failures
                .iter()
                .map(|failure| match failure {
                    TrialFailure::Refused(_) => "refused".to_owned(),
                    TrialFailure::TablesExist { tables } => format!("exist {}", tables.join(" ")),
                    TrialFailure::TableDefinition { table, measured } => match measured {
                        Some(_) => format!("definition {table}"),
                        None => format!("missing {table}"),
                    },
                    TrialFailure::RowsWritten { table } => format!("rows {table}"),
                    TrialFailure::TableInUse { table } => format!("in use {table}"),
                    TrialFailure::Changed(changed) => {
                        format!("changed {}: {}", changed.part, changed.object)
                    }
                })
                .collect()
        }

        fn assert_not_run(outcome: &TrialInstallation, expected: TrialNotRun) {
            assert!(
                matches!(outcome, TrialInstallation::NotRun(reason) if *reason == expected),
                "{outcome:?}"
            );
        }

        #[tokio::test]
        async fn a_trial_passes_when_the_installation_adds_only_the_engine_table() {
            for installed in [
                Installed::create().await,
                // External Records and a projection index of their own.
                Installed::create_from(&crate::postgres::external_view_query::tests::project())
                    .await,
            ] {
                let (outcome, _) = installed.trial().await;
                assert!(matches!(outcome, TrialInstallation::Passed), "{outcome:?}");

                // The activation accepts the same target.
                installed.activate().await;
                installed.database.cleanup().await;
            }
        }

        /// Runs a trial and then the activation for each project, and names
        /// every project whose trial does not pass.
        async fn assert_trials_pass(projects: Vec<(String, CompiledRegistry)>) {
            let mut others = Vec::new();
            for (name, registry) in projects {
                let installed = Installed::install(registry).await;
                match installed.trial().await {
                    (TrialInstallation::Passed, _) => installed.activate().await,
                    (outcome, _) => others.push(format!("{name}: {outcome:#?}")),
                }
                installed.database.cleanup().await;
            }
            assert!(others.is_empty(), "{}", others.join("\n"));
        }

        #[tokio::test]
        async fn a_trial_passes_for_every_project_with_rebuild_requests() {
            let path = "products/breg/contracts/rebuild-requests.yaml";
            let requests = registry_platform_yaml::Reader::new(path)
                .scan(&read(path))
                .expect("the file is YAML")
                .expect("the file is not empty")
                .to_json_value();
            let projects = requests["projects"].as_array().unwrap();
            assert!(!projects.is_empty());
            assert_trials_pass(
                projects
                    .iter()
                    .map(|project| project["path"].as_str().unwrap())
                    .map(|path| (path.to_owned(), compile_directory(path)))
                    .collect(),
            )
            .await;
        }

        #[tokio::test]
        async fn a_trial_passes_for_imports_attachments_timers_and_generated_identifiers() {
            let mut imports = one_record_type();
            imports["recordTypes"]["entry"]["batch"] =
                json!({"maximumItems": 3, "maximumBytes": 8192});
            let entries = &mut imports["accessProfiles"]["operator"]["permissions"]["records"][0];
            entries["operations"] = json!(["get", "import"]);
            entries["writableFields"] = json!(["label"]);
            let mut projects = vec![("imports".to_owned(), compile(&imports))];
            projects.extend(
                [
                    "products/breg/examples/required-attachment",
                    "products/breg/examples/future-activation",
                    "products/breg/acceptance/generated-identifiers",
                ]
                .map(|path| (path.to_owned(), compile_directory(path))),
            );
            assert_trials_pass(projects).await;
        }

        #[tokio::test]
        async fn a_trial_passes_for_one_ten_and_fifty_record_types() {
            assert_trials_pass(
                [1, 10, 50]
                    .map(|count| {
                        (
                            format!("{count} Record types"),
                            compile(&record_types(count)),
                        )
                    })
                    .into(),
            )
            .await;
        }

        #[tokio::test]
        async fn a_trial_names_the_list_of_prepared_indexes_when_it_adopts_one() {
            let installed = Installed::create().await;
            let index = crate::mutation::INDEXES[0];
            let recorded = installed
                .database
                .admin
                .execute(
                    "INSERT INTO registry_internal.registry_prepared_indexes
                         (index_name, table_name, package_digest, statement_sha256, definition, state)
                     SELECT i.indexrelid::regclass::text, i.indrelid::regclass::text, $2, $3,
                            pg_catalog.pg_get_indexdef(i.indexrelid), 'prepared'
                       FROM pg_catalog.pg_index i
                      WHERE i.indexrelid = $1::text::regclass",
                    &[
                        &format!("{}.{}", index.schema, index.name),
                        &installed.target.package_digest,
                        &statement_checksum(index.statement),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(recorded, 1);
            let (outcome, _) = installed.trial().await;
            assert_eq!(
                failures(&outcome),
                ["rows registry_internal.registry_prepared_indexes"]
            );
            installed.database.cleanup().await;
        }

        #[tokio::test]
        async fn a_trial_names_everything_else_the_installation_changes() {
            let installed = Installed::create().await;
            let runtime = installed.database.runtime_role.as_str().to_owned();
            let intruder = installed.database.intruder_role.as_str().to_owned();
            let records = installed.records.clone();
            installed
                .administer(
                    "CREATE FUNCTION public.keep() RETURNS trigger LANGUAGE plpgsql
                         AS 'BEGIN RETURN NEW; END'",
                )
                .await;
            let definition = format!("definition {ENGINE_TABLE}");
            let own_table = vec!["refused".to_owned(), definition];
            for (statement, expected) in [
                (
                    format!("ALTER TABLE {ENGINE_TABLE} ADD COLUMN extra text"),
                    own_table.clone(),
                ),
                (
                    format!(
                        "CREATE TRIGGER keep BEFORE UPDATE ON {ENGINE_TABLE}
                             FOR EACH ROW EXECUTE FUNCTION public.keep()"
                    ),
                    own_table.clone(),
                ),
                (
                    format!("CREATE POLICY keep ON {ENGINE_TABLE} USING (true)"),
                    own_table.clone(),
                ),
                (
                    format!(
                        "ALTER TABLE {ENGINE_TABLE} ADD CONSTRAINT keep
                             FOREIGN KEY (event_id) REFERENCES {ENGINE_TABLE}"
                    ),
                    own_table.clone(),
                ),
                (
                    format!("GRANT DELETE ON {ENGINE_TABLE} TO \"{runtime}\""),
                    own_table.clone(),
                ),
                // Once by the check of the catalog, once by the definition.
                (
                    format!("GRANT SELECT ON {ENGINE_TABLE} TO \"{intruder}\""),
                    vec!["refused".to_owned(); 2],
                ),
                (
                    format!(
                        "CREATE VIEW public.reader AS SELECT event_id FROM {ENGINE_TABLE}"
                    ),
                    vec![format!("in use {ENGINE_TABLE}")],
                ),
                (
                    format!("UPDATE {records} SET updated_at = updated_at"),
                    vec![format!("rows {records}")],
                ),
                // The database did not name that role before.
                (
                    format!("GRANT CREATE ON SCHEMA public TO \"{intruder}\""),
                    vec![
                        "changed grant: schema public".to_owned(),
                        format!("changed role: role {intruder}"),
                    ],
                ),
                (
                    format!("GRANT \"{intruder}\" TO \"{runtime}\""),
                    vec![
                        format!(
                            "changed membership: role membership membership of role {runtime} in role {intruder}"
                        ),
                        format!("changed role: role {intruder}"),
                    ],
                ),
                (
                    "CREATE TABLE public.extra (id integer)".to_owned(),
                    vec![
                        "changed column: table column public.extra.id".to_owned(),
                        "changed grant: table public.extra".to_owned(),
                        "changed object: table public.extra".to_owned(),
                        "changed owner: table public.extra".to_owned(),
                        "changed relation: table public.extra".to_owned(),
                        "changed storage file: table public.extra".to_owned(),
                    ],
                ),
            ] {
                installed.also_install(&statement).await;
                let (outcome, _) = installed.trial().await;
                assert_eq!(failures(&outcome), expected, "{statement}: {outcome:?}");
            }
            installed
                .administer("DROP EVENT TRIGGER also_install")
                .await;

            // The sealed target names another catalog.
            let target = ExpectedRegistryIdentity {
                schema_fingerprint: statement_checksum("another catalog"),
                ..installed.target.clone()
            };
            let (outcome, _) = installed
                .trial_of(&target, &[installed.engine_table()])
                .await;
            assert!(
                matches!(
                    &outcome,
                    TrialInstallation::Failed(failures) if matches!(
                        failures[..],
                        [TrialFailure::Refused(
                            PostgresKernelError::SchemaFingerprintMismatch { .. }
                        )]
                    )
                ),
                "{outcome:?}"
            );
            // A named table the installation does not create, and one that it
            // creates without being named.
            let absent = EngineTable {
                name: "registry_internal.absent",
                definition: &installed.definition,
            };
            let (outcome, _) = installed
                .trial_of(&installed.target, &[installed.engine_table(), absent])
                .await;
            assert_eq!(failures(&outcome), ["missing registry_internal.absent"]);
            let (outcome, _) = installed.trial_of(&installed.target, &[]).await;
            let unnamed = failures(&outcome);
            assert!(
                unnamed.contains(&format!("changed relation: table {ENGINE_TABLE}")),
                "{unnamed:?}"
            );
            installed.database.cleanup().await;
        }

        #[tokio::test]
        async fn a_trial_names_what_the_registry_had_before_the_installation() {
            let installed = Installed::create().await;
            let runtime = installed.database.runtime_role.as_str().to_owned();
            // A runtime privilege granted by hand, which the installation
            // takes away again.
            installed
                .administer(&format!(
                    "GRANT DELETE ON registry_internal.registry_revisions TO \"{runtime}\""
                ))
                .await;
            let (outcome, _) = installed.trial().await;
            assert_eq!(
                failures(&outcome),
                ["changed grant: table registry_internal.registry_revisions"]
            );
            installed
                .administer(&format!(
                    "REVOKE DELETE ON registry_internal.registry_revisions FROM \"{runtime}\""
                ))
                .await;

            installed
                .administer(&format!("CREATE TABLE {ENGINE_TABLE} (id integer)"))
                .await;
            let (outcome, _) = installed.trial().await;
            assert_eq!(failures(&outcome), [format!("exist {ENGINE_TABLE}")]);
            installed
                .administer(&format!("DROP TABLE {ENGINE_TABLE}"))
                .await;

            // The begin itself adds these columns to an older database.
            installed
                .administer(
                    "ALTER TABLE registry_internal.registry_state DROP COLUMN policy_layout;
                     ALTER TABLE registry_internal.registry_migrations DROP COLUMN policy_layout;",
                )
                .await;
            let (outcome, _) = installed.trial().await;
            let added = failures(&outcome);
            assert!(
                added.contains(
                    &"changed column: table column registry_internal.registry_state.policy_layout"
                        .to_owned()
                ),
                "{added:?}"
            );
            installed.database.cleanup().await;
        }

        #[tokio::test]
        async fn a_trial_without_counted_rows_or_without_its_session_does_not_pass() {
            let installed = Installed::create().await;
            installed
                .also_install("PERFORM pg_catalog.pg_terminate_backend(pg_backend_pid())")
                .await;
            let (outcome, _) = installed.trial().await;
            assert_not_run(&outcome, TrialNotRun::SessionLost);
            installed
                .also_install("PERFORM pg_catalog.set_config('track_counts', 'off', false)")
                .await;
            let (outcome, _) = installed.trial().await;
            assert_not_run(&outcome, TrialNotRun::RowsNotCounted);
            installed
                .administer(&format!(
                    "DROP EVENT TRIGGER also_install;
                     ALTER ROLE \"{}\" SET track_counts = off;",
                    installed.database.migration_role.as_str()
                ))
                .await;
            let (outcome, _) = installed.trial().await;
            assert_not_run(&outcome, TrialNotRun::RowsNotCounted);
            installed.database.cleanup().await;
        }

        #[tokio::test]
        async fn a_trial_gives_up_soon_when_another_session_holds_a_table() {
            let installed = Installed::create().await;
            let (reader, reader_task) = installed.database.connect_admin().await;
            let tables: String = reader
                .query_one(
                    "SELECT string_agg(format('%I.%I', schemaname, tablename), ', ')
                       FROM pg_catalog.pg_tables WHERE schemaname LIKE 'registry\\_%'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            // The locks a running `pg_dump` holds.
            reader
                .batch_execute(&format!("BEGIN; LOCK TABLE {tables} IN ACCESS SHARE MODE"))
                .await
                .unwrap();
            let (outcome, elapsed) = installed.trial().await;
            assert_not_run(&outcome, TrialNotRun::LockWait);
            assert!(elapsed >= TRIAL_LOCK_TIMEOUT, "{elapsed:?}");
            assert!(elapsed < TRIAL_DEADLINE, "{elapsed:?}");
            reader.batch_execute("ROLLBACK").await.unwrap();
            reader_task.abort();
            let (outcome, _) = installed.trial().await;
            assert!(matches!(outcome, TrialInstallation::Passed), "{outcome:?}");
            installed.database.cleanup().await;
        }

        #[tokio::test]
        async fn a_trial_ends_at_its_deadline() {
            let installed = Installed::create().await;
            installed
                .also_install("PERFORM pg_catalog.pg_sleep(60)")
                .await;
            let (outcome, elapsed) = installed.trial().await;
            assert_not_run(&outcome, TrialNotRun::Deadline);
            assert!(elapsed >= TRIAL_DEADLINE, "{elapsed:?}");
            assert!(
                elapsed < TRIAL_DEADLINE + TRIAL_ANSWER_MARGIN,
                "PostgreSQL ends the session, not the client: {elapsed:?}"
            );
            installed.database.cleanup().await;
        }

        #[tokio::test]
        async fn a_trial_ends_when_the_connection_stops_answering() {
            let installed = Installed::create().await;
            installed
                .also_install("PERFORM pg_catalog.pg_sleep(2)")
                .await;
            let direct = installed.database.migration_config.postgres();
            let Host::Tcp(host) = &direct.get_hosts()[0] else {
                panic!("the test server is reached over TCP");
            };
            let server = (host.clone(), direct.get_ports()[0]);
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let mut config = Config::new();
            config
                .host("127.0.0.1")
                .port(listener.local_addr().unwrap().port())
                .user(direct.get_user().unwrap())
                .password(direct.get_password().unwrap())
                .dbname(direct.get_dbname().unwrap());
            let second = Duration::from_secs(1);
            let config = ConnectionConfig::from_test_config(
                config,
                PoolBounds::new(1, second, second, second).unwrap(),
            )
            .unwrap();
            let stall = Arc::new(Notify::new());
            let stalled = Arc::clone(&stall);
            let proxy = tokio::spawn(async move {
                let (client, _) = listener.accept().await.unwrap();
                let server = TcpStream::connect(server).await.unwrap();
                let (from_client, to_client) = client.into_split();
                let (from_server, to_server) = server.into_split();
                tokio::join!(
                    forward(from_client, to_server, &stalled),
                    forward(from_server, to_client, &stalled),
                );
            });
            let stall_during_the_installation = async {
                while installed
                    .database
                    .admin
                    .query_opt(
                        "SELECT 1 FROM pg_catalog.pg_stat_activity
                          WHERE datname = current_database() AND wait_event = 'PgSleep'",
                        &[],
                    )
                    .await
                    .unwrap()
                    .is_none()
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                stall.notify_waiters();
            };
            let engine_tables = [installed.engine_table()];
            let ((outcome, elapsed), ()) = tokio::join!(
                installed.trial_over(&config, &installed.target, &engine_tables),
                stall_during_the_installation,
            );
            assert_not_run(&outcome, TrialNotRun::Deadline);
            assert!(
                (TRIAL_DEADLINE + TRIAL_ANSWER_MARGIN..TRIAL_DEADLINE * 2).contains(&elapsed),
                "{elapsed:?}"
            );
            proxy.abort();
            installed.database.cleanup().await;
        }

        /// Copies one direction until the connection stalls. Then it keeps both
        /// ends open and moves nothing more.
        async fn forward(
            mut from: impl AsyncRead + Unpin,
            mut to: impl AsyncWrite + Unpin,
            stalled: &Notify,
        ) {
            tokio::select! {
                _ = tokio::io::copy(&mut from, &mut to) => {}
                () = stalled.notified() => std::future::pending().await,
            }
        }
    }
}
