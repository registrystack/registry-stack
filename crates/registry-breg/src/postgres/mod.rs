// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL-only runtime and migration safety kernel.

pub(crate) mod availability;
mod baseline;
pub(crate) mod cancellation;
pub(crate) mod catalog;
mod config;
mod context;
pub(crate) mod dropped_dependents;
pub(crate) mod external_label_acquisition;
pub(crate) mod external_projection;
pub(crate) mod external_refresh_queue;
pub(crate) mod external_runtime;
pub(crate) mod external_view_query;
mod failure;
mod history_read;
mod hook_retention;
mod interlock;
mod migration_ledger;
mod mutation;
pub(crate) mod prepared_indexes;
mod read;
#[cfg(all(feature = "runtime", feature = "tooling"))]
mod rehearsal;
#[cfg(feature = "tooling")]
mod restored_definitions;
mod revision_read;
mod roles;
mod schema;
mod statistics;
mod timer;
mod timer_activation_preview;
mod timer_operator_read;
mod timer_operator_store;
mod timer_operator_transition;
mod timer_retention;

pub use baseline::{
    advise, inspect_baseline, AdvisorySeverity, BaselineAdvisory, BaselineSettings,
};
pub use catalog::{
    catalog_drift_objects, managed_schema_fingerprint, verify_catalog_identity_for_catalog,
    CatalogIdentity, ExpectedManagedCatalog, ExpectedRegistryIdentity, PolicyLayout,
    MANAGED_SCHEMAS,
};
pub(crate) use catalog::{
    catalog_finding_with_grants, engine_state_grants_missing,
    pre_1_0_attachment_verification_present, registry_state_shape, runtime_grants_missing,
    RegistryStateShape,
};
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub use catalog::{
    initialize_compiled_registry_state_for_test,
    initialize_compiled_registry_state_with_posture_for_test,
    initialize_registry_state_for_catalog_test, test_activation_id, test_package_digest,
    RegistryStateTestIdentity,
};
#[cfg(feature = "tooling")]
pub(crate) use catalog::{outdated_text_sorting, CatalogDifference};
pub(crate) use config::MAX_POOL_TIMEOUT;
pub use config::{
    set_application_name, ConnectionConfig, DatabaseConnectionCause, PoolBounds, RuntimePool,
    TlsPolicy,
};
#[cfg(feature = "postgres-test")]
pub use context::begin_record_transaction_as_role_for_test;
pub(crate) use context::{
    begin_action_transaction, begin_action_transaction_for_write,
    begin_record_transaction_for_write, begin_timer_action_transaction,
    create_row_matches_request_boundaries, snapshot_matches_boundaries,
    validate_invoke_target_boundaries, ActionClaimContext, ImmediateActionLinkBinding,
    ImmediateActionLinkContext, ImmediateActionTargetBinding, ImmediateActionTargetContext,
};
pub(crate) use context::{
    begin_proposal_transaction, ProposalAuthority, ProposalAuthorityOperation, ProposalTargetPhase,
};
pub use context::{
    begin_record_transaction, ClaimContext, GuardedTransaction, RowBoundaryContext,
    RowBoundaryOperator,
};
pub(crate) use context::{
    begin_registry_read_transaction_with_reason, begin_registry_transaction,
    begin_registry_transaction_with_reason, set_transaction_statement_budget,
    verify_registry_transaction_identity, RegistryLockFailure, RegistryTransactionError,
};
pub(crate) use context::{
    install_spatial_bbox_context, validate_field_value, verify_boundaries_acting_for_held,
    verify_record_acting_for_held, verify_target_acting_for_held, SpatialBboxContext,
};
pub use failure::PostgresFailure;
pub use history_read::PostgresSnapshotReadService;
#[cfg(feature = "postgres-test")]
pub use history_read::SnapshotReadFaultPoint;
pub(crate) use hook_retention::{
    install as install_hook_retention, prune_terminal_hook_deliveries,
};
pub(crate) use interlock::{retained_local_hook_deliveries, SCHEMA_FINGERPRINT_FINDING};
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub use interlock::{settle_import_work_for_test, DedicatedApplyConnection};
#[cfg(feature = "postgres-test")]
pub async fn set_force_row_security_for_test(
    client: &impl tokio_postgres::GenericClient,
    tables: &[String],
    forced: bool,
) -> Result<()> {
    interlock::set_force_row_security(client, tables, forced).await
}
#[cfg(feature = "postgres-test")]
pub fn compiled_membership_source_for_test<'a>(
    registry: &'a crate::model::CompiledRegistry,
    statement_id: &str,
) -> Option<&'a str> {
    schema::compiled_membership_source(registry, statement_id)
}
#[cfg(feature = "postgres-test")]
pub async fn execute_compiled_ddl_statement_for_test(
    client: &impl tokio_postgres::GenericClient,
    sql: &str,
    kind: crate::generated_ddl::DdlStatementKind,
    pattern_field: Option<(&str, &str)>,
    membership_source: Option<&str>,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    schema::execute_compiled_ddl_statement(
        client,
        sql,
        kind,
        pattern_field,
        membership_source,
        runtime_role,
    )
    .await
}
pub(crate) use interlock::{
    check_existing_hierarchies_in, compiler_statement_runs_after_reviewed_steps,
    covered_field_encryption_fields, field_plaintext_string, hierarchy_fill_entities,
    lock_wait_ended, prepare_unique_blind_index_preflight, prior_plaintext_projection,
    read_activation_status, record_unique_blind_index_page, recursive_member_path,
    reindexed_blind_index_fields, scan_blind_index_reindex, set_force_row_security,
    ActivationStatusRead, DedicatedApplyConnection as VerifiedPackageApplyConnection,
    FieldEncryptionCoveredField, MaintenanceSnapshot, MaintenanceTransition, PackageDdlStatement,
    ReviewedExecutionOutcome, ReviewedFieldEncryptionContext, ReviewedMigrationProgress,
    ReviewedPackageExecutionRequest, SettledOpenWork, SuccessorCatalogCheck,
};
#[cfg(feature = "tooling")]
pub(crate) use interlock::{EngineTable, TrialFailure, TrialInstallation, TrialNotRun};
pub use interlock::{RegistryLockKey, RetainedHookDestinations, RetainedLocalHookDeliveries};
pub(crate) use migration_ledger::{
    statement_checksum, BackupReference, MigrationArtifactBinding, MigrationKind,
    MigrationLedgerEntry, MigrationLedgerStep, MigrationLedgerStepKind,
};
pub use migration_ledger::{ActivationPlanKind, RoleMode};
pub(crate) use prepared_indexes::unactivated_unique_indexes;
pub use prepared_indexes::{
    drop_index_statement, IndexPreparationEvent, IndexPreparationStatus, PlannedIndexPreparation,
};
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn prepare_successor_indexes_for_test(
    config: &ConnectionConfig,
    registry: &crate::model::CompiledRegistry,
    package_digest: &str,
    statements: &[crate::generated_ddl::DdlStatement],
    migration_role: &SqlIdentifier,
    lock_timeout: std::time::Duration,
    on_event: Option<std::sync::Arc<dyn Fn(IndexPreparationEvent) + Send + Sync>>,
) -> Result<()> {
    let prep = prepared_indexes::PreparationConnection::acquire(
        config,
        registry.registry_id(),
        migration_role,
        lock_timeout,
    )
    .await?;
    let rewritten = std::collections::BTreeSet::new();
    let res = async {
        let plan = prepared_indexes::classify_successor_indexes(
            prep.client(),
            registry,
            statements,
            &rewritten,
        )
        .await?;
        prepared_indexes::prepare_successor_indexes(
            config,
            &prep,
            registry,
            package_digest,
            &plan,
            lock_timeout,
            on_event,
        )
        .await
    }
    .await;
    let _ = prep.release().await;
    res
}
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub fn index_preparation_lock_key_for_test(registry_id: &str) -> Result<i64> {
    Ok(RegistryLockKey::derive_index_preparation(registry_id)?.get())
}
pub(crate) use dropped_dependents::{dependent_objects_message, DroppedObjects};
pub(crate) use mutation::{api_boundary, ActionTargetMembershipObservation};
pub use mutation::{
    IngestionChunkSubmitInput, IngestionRunCreateInput, IngestionRunListQuery,
    IngestionServiceError, PostgresRecordMutationService,
};
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub fn timer_create_target_id_for_test(
    occurrence_id: uuid::Uuid,
    action_revision: &str,
    effect_id: &str,
    target_entity_id: &str,
) -> uuid::Uuid {
    crate::mutation::timer_create_target_id(
        occurrence_id,
        action_revision,
        effect_id,
        target_entity_id,
    )
}
pub use read::PostgresRecordReadService;
#[cfg(feature = "postgres-test")]
pub use read::ReadFaultPoint;
pub(crate) use read::{compiled_api_name, install_read_path_context};
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub use rehearsal::{
    rehearse_successor_migration, BaselineFingerprintDrift, MigrationRehearsalError,
    RehearsalAssertionPhase, RehearsalOutcome, SuccessorMigrationRehearsal,
};
pub use revision_read::PostgresRevisionReadService;
#[cfg(feature = "postgres-test")]
pub use revision_read::RevisionReadFaultPoint;
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub use roles::find_runtime_write_authority as find_runtime_write_authority_for_test;

/// The index declarations a store module names, for test targets that compile
/// one store module from its source file.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub mod store_indexes_for_test {
    pub use super::prepared_indexes::{
        ensure_static_internal_indexes, InternalIndexSpec, StaticInternalIndexSpec,
    };
}
#[doc(hidden)]
pub use roles::RuntimeRevoke;
pub(crate) use roles::{
    find_runtime_write_authority, runtime_role_attribute_finding, verify_postgis_prerequisites,
};
pub(crate) use timer_activation_preview::read_timer_activation_previews;

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn install_statistics_store_for_test(
    migration: &impl tokio_postgres::GenericClient,
    runtime_role: &SqlIdentifier,
) -> std::result::Result<(), tokio_postgres::Error> {
    crate::statistics_store::install(migration, runtime_role).await
}
/// Index fixture revisions through the same allocator the runtime uses.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn index_revisions_for_test(
    transaction: &tokio_postgres::Transaction<'_>,
    package_revision: &str,
    revisions: &[(&str, uuid::Uuid, i64)],
) -> Result<i64> {
    let members = revisions
        .iter()
        .map(|(entity_id, record_id, record_revision)| {
            crate::history_commit::RevisionCommitMember {
                entity_id,
                record_id: *record_id,
                record_revision: *record_revision,
            }
        })
        .collect::<Vec<_>>();
    crate::history_commit::allocate_revision_commit(
        transaction,
        crate::history_commit::CommitAllocation {
            package_revision,
            origin: crate::history_context::CommitOrigin::Mutation {
                actor_reference: "fixture-actor",
                request_reference: "fixture-request",
            },
            change_context: None,
            members: &members,
        },
    )
    .await
    .map(|committed| committed.position)
    .map_err(|_| PostgresKernelError::RegistryUnavailable)
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn prune_record_timer_retention_batch_for_test(
    pool: &RuntimePool,
    expected: &ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    lock_timeout: std::time::Duration,
    limit: u32,
) -> Result<(u64, u64)> {
    let mut client = pool.get().await.map_err(|_| PostgresKernelError::Pool)?;
    let transaction =
        begin_registry_transaction(&mut client, lock_key, lock_timeout, expected).await?;
    transaction
        .set_statement_budget(std::time::Duration::from_secs(10))
        .await?;
    let removed = timer_retention::prune_timer_retention_batch(&transaction, limit).await?;
    transaction.commit().await?;
    Ok((removed.attempts_pruned, removed.generations_pruned))
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub fn strong_record_etag_for_test(
    profile: &registry_platform_audit::AuditProfile,
    claims: &crate::postgres::ClaimContext,
    package_revision: &str,
    record_id: &str,
    record_revision: i64,
    response_fields: &std::collections::BTreeSet<String>,
) -> std::result::Result<String, crate::mutation::MutationError> {
    crate::mutation::strong_record_etag(
        profile,
        claims,
        package_revision,
        record_id,
        record_revision,
        response_fields,
    )
}

#[cfg(feature = "tooling")]
pub(crate) use restored_definitions::verify_catalog_after_restore;
#[cfg(feature = "tooling")]
pub use restored_definitions::RewrittenDefinition;
pub use roles::{
    grant_policy_roles_postgis_usage, is_derived_policy_role_name, list_derived_policy_roles,
    policy_role_name, provision_managed_schemas, provision_policy_roles,
    provision_postgis_prerequisites, provision_spatial_bbox_role, required_policy_roles,
    revoke_retired_policy_roles, spatial_bbox_role, verify_btree_gist, verify_migration_role,
    verify_policy_roles, verify_postgis, PolicyRoleKey, PolicyRoleKind, RuntimeWriteAuthority,
    SqlIdentifier, MIN_POSTGIS_MAJOR, MIN_POSTGIS_MINOR,
};
pub use schema::install_compiled_schema;
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub use schema::reconcile_compiled_runtime_acl_for_test;
pub(crate) use schema::verify_postgres_17_or_newer;
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub(crate) use schema::PreparedSchemaTestCatalogVerifier;
pub(crate) use schema::{
    compiled_membership_source, compiled_pattern_field, is_spatial_candidate_view_sql,
    map_pattern_database_error,
};
#[cfg(feature = "runtime")]
pub(crate) use schema::{outdated_policies, postgres_major, RecordPolicy};
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub use schema::{
    prepare_schema_test_database_with_connections, PreparedSchemaTestDatabase, SchemaMeasurement,
    SchemaTestDatabaseIdentity,
};
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub(crate) use schema::{rehearse_schema_fingerprint_with_connection, SchemaRehearsalError};
pub use statistics::{
    PostgresStatisticsService, StatisticsDryRunOutcome, StatisticsDryRunRequest,
    StatisticsExactRequest, StatisticsLiveRequest, StatisticsMutationOutcome,
    StatisticsPublishRequest, StatisticsReleaseDefinitionsRequest, StatisticsReleaseListCursor,
    StatisticsReleaseListRequest, StatisticsReleasePage, StatisticsReleaseRefusal,
    StatisticsReleaseSelection, StatisticsSeriesRequest, StatisticsServiceError,
    StatisticsStoredDocument, StatisticsVersionReadRequest, StatisticsWithdrawalRequest,
};
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub use statistics::{StatisticsPublishPause, StatisticsWithdrawalPause};
#[cfg(not(feature = "postgres-test"))]
pub(crate) use timer::RecordTimerWorker;
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub use timer::{
    install_record_timer_clock_fixture_for_test, reconcile_record_timer_runtime_acl_for_test,
    set_record_timer_clock_for_test, RecordTimerWorker,
};
pub(crate) use timer::{
    production_timer_limits, read_timer_protocol, retained_record_timer_state_exists,
    SUPPORTED_TIMER_PROTOCOL_VERSION,
};
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn retained_record_timer_state_exists_for_test(
    pool: &RuntimePool,
    expected: &ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    lock_timeout: std::time::Duration,
) -> Result<bool> {
    timer::retained_record_timer_state_exists(pool, expected, lock_key, lock_timeout).await
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn record_timer_operator_detail_for_test(
    pool: &RuntimePool,
    expected: &ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    lock_timeout: std::time::Duration,
    occurrence_id: uuid::Uuid,
    audit: &registry_platform_audit::AuditProfile,
) -> std::result::Result<
    crate::timer_operator::TimerOccurrenceDetail,
    crate::timer_operator::TimerOperatorError,
> {
    let store = TimerOperatorStore::new(
        pool.clone(),
        expected.clone(),
        lock_key,
        lock_timeout,
        operator_read_statement_budget(),
        production_timer_limits(),
    )?;
    store
        .show(occurrence_id)
        .await?
        .ok_or(crate::timer_operator::TimerOperatorError::OccurrenceNotFound)?
        .project(audit, &expected.activation_id)
}
pub(crate) use timer_operator_store::{operator_read_statement_budget, TimerOperatorStore};

use thiserror::Error;

use crate::api::ReadServiceError;

/// Classify a failed statement that reads stored snapshot bytes as JSON, for
/// the reader named by `reader`.
///
/// The read cannot answer from a row the JSON reader will not accept. That is
/// the row's own state, so the refusal names it. Reporting it as an outage
/// would hide the corrupted row behind a failure callers retry.
#[must_use]
pub(crate) fn snapshot_read_error(
    error: &tokio_postgres::Error,
    reader: crate::stored_bytes::Reader,
) -> ReadServiceError {
    if crate::stored_bytes::unreadable(error, reader) {
        ReadServiceError::SnapshotUnreadable
    } else {
        ReadServiceError::Unavailable
    }
}

/// A session-private table holding one stored value, so a test can run the
/// expression a read builds over bytes the JSON reader cannot accept.
#[cfg(all(test, feature = "postgres-test"))]
pub(crate) mod stored_bytes_probe {
    use std::env;
    use std::str::FromStr;

    use tokio_postgres::{Config, NoTls};

    /// The two ways stored bytes stop being readable: a sequence no UTF-8
    /// decoder accepts, and text that decodes but is not JSON.
    pub(crate) const UNREADABLE: [&[u8]; 2] = [&[0xf0, 0x28, 0x8c, 0x28], b"{\"unterminated\""];

    /// Hold `stored` in a session-private `revision` row and return the error
    /// `expression` raises over it. Text parameters bind from `$1` in the order
    /// given, matching the numbering the read's own builder emits.
    pub(crate) async fn expression_error(
        expression: &str,
        stored: &[u8],
        text_parameters: &[&str],
    ) -> tokio_postgres::Error {
        let url = env::var("BREG_TEST_DATABASE_URL")
            .expect("BREG_TEST_DATABASE_URL is required for the stored-bytes probe");
        let config =
            Config::from_str(&url).expect("BREG_TEST_DATABASE_URL must be a valid PostgreSQL URL");
        let (client, connection) = config
            .connect(NoTls)
            .await
            .expect("stored-bytes probe connects");
        // The connection ends when the client drops at the end of the probe.
        let task = tokio::spawn(async move {
            let _ = connection.await;
        });
        client
            .batch_execute(
                "CREATE TEMPORARY TABLE revision (
                     snapshot bytea NOT NULL,
                     package_revision text NOT NULL,
                     record_id uuid NOT NULL,
                     record_revision bigint NOT NULL
                 )",
            )
            .await
            .expect("stored-bytes probe creates its session-private table");
        client
            .execute(
                "INSERT INTO revision (snapshot, package_revision, record_id, record_revision)
                 VALUES ($1, 'probe-package', '00000000-0000-4000-8000-000000000001', 1)",
                &[&stored],
            )
            .await
            .expect("stored-bytes probe stores the unreadable row");
        let parameters = text_parameters
            .iter()
            .map(|value| value as &(dyn tokio_postgres::types::ToSql + Sync))
            .collect::<Vec<_>>();
        let error = client
            .query(&format!("SELECT {expression} FROM revision"), &parameters)
            .await
            .expect_err("the expression cannot read the stored bytes");
        task.abort();
        error
    }
}

/// A value-free PostgreSQL kernel error suitable for an operational boundary.
#[derive(Debug, Error)]
pub enum PostgresKernelError {
    #[error("[{}] {}. {}", .0.code(), .0, .0.suggested_action())]
    DatabaseTransport(registry_platform_config::DatabaseTransportError),
    #[error("invalid PostgreSQL configuration: {0}")]
    Configuration(&'static str),
    /// Only authored identifiers are retained; the expression and database error are discarded.
    #[error("a persisted field pattern has invalid PostgreSQL syntax")]
    FieldPatternSyntax { entity_id: String, field_id: String },
    #[error("existing rows do not conform to a persisted field pattern")]
    FieldPatternExistingRows { entity_id: String, field_id: String },
    /// Authored identifiers only; key and principal values never cross this
    /// boundary.
    #[error("existing active membership rows repeat a key and principal")]
    MembershipDuplicateLiveRows { entity_id: String },
    /// Authored identifiers only; timestamp values never cross this boundary.
    #[error("existing active membership rows have a validity start at or after validity end")]
    MembershipInvalidValidityWindow { entity_id: String },
    /// Authored identifiers only; record ids never cross this boundary.
    #[error("existing rows of hierarchy `{entity_id}` contain a cycle")]
    HierarchyCycle { entity_id: String },
    #[error("existing rows of hierarchy `{entity_id}` exceed maximum depth")]
    HierarchyTooDeep { entity_id: String },
    /// Authored record identifiers only; field values never cross this boundary.
    #[error("field-encryption backfill would collide blind indexes of existing records")]
    FieldEncryptionBlindCollision {
        entity_id: String,
        record_ids: Vec<String>,
    },
    #[error(
        "retain-plaintext-history requires clearing retained Proposal snapshots before encrypting the field"
    )]
    FieldEncryptionRetainedProposalSnapshots { entity_id: String, field_id: String },
    /// Authored identifiers and row counts only.
    #[error("blind-index re-index would walk more rows than its reviewed maximum")]
    BlindIndexReindexRowLimit {
        entity_id: String,
        step_id: String,
        row_count: u64,
        maximum_total_rows: u64,
    },
    #[error("PostgreSQL connection failed")]
    Connection,
    #[error("PostgreSQL pool operation failed")]
    Pool,
    #[error("PostgreSQL pool construction failed")]
    PoolBuild,
    #[error("PostgreSQL role invariant failed: {0}")]
    RoleInvariant(&'static str),
    /// A derived policy role the package needs does not have the shape
    /// provisioning gives it.
    #[error("PostgreSQL role invariant failed: {fault} (role `{role}`)")]
    PolicyRole {
        role: String,
        fault: PolicyRoleFault,
    },
    #[error("PostgreSQL catalog invariant failed: {0}")]
    CatalogInvariant(&'static str),
    /// An index in a managed schema is not valid, ready, and live.
    /// `repair` is the SQL statement that makes the catalog usable again.
    #[error("managed index `{index}` is invalid; run `{repair}`")]
    IndexInvalid { index: String, repair: String },
    /// A prepared index exists with a different definition or statement checksum.
    #[error("prepared index `{index}` does not match the expected definition")]
    PreparedIndexMismatch { index: String },
    /// Objects outside the managed schemas depend on objects this activation
    /// drops. `objects` names the first of them and `total` counts them all.
    #[error("{}", dependent_objects_message(.objects, *.total))]
    DependentObjects { objects: Vec<String>, total: usize },
    /// Another session holds the index preparation advisory lock.
    #[error("another session is already preparing indexes for this registry")]
    PreparationInProgress,
    /// Building or dropping a prepared index failed before activation began.
    /// `refuses_duplicates` marks a unique index that build left and that
    /// could not be dropped: PostgreSQL may still enforce it.
    #[error("preparing index `{index}` failed: {failure}")]
    IndexPreparationFailed {
        index: String,
        failure: Box<PostgresFailure>,
        refuses_duplicates: bool,
    },
    #[error(
        "the package declares schema fingerprint {declared}, but the catalog measures {measured}"
    )]
    SchemaFingerprintMismatch { declared: String, measured: String },
    #[error("Registry is unavailable for record operations")]
    RegistryUnavailable,
    /// Another session held the registry's exclusive migration lock until
    /// this session's wait for it timed out: an apply, an instance claim
    /// adoption, or a reconciliation is in progress.
    #[error("another session holds the registry migration lock")]
    MigrationLockHeld,
    /// Retained history coverage does not admit a successor package.
    #[error("retained history coverage does not admit a successor package")]
    HistoryCoverageIncomplete,
    /// Local work must finish under its capturing activation before go-live.
    #[error("retained local hook deliveries prevent activation")]
    RetainedLocalHooks(RetainedLocalHookDeliveries),
    /// Retained deliveries wait for a destination the successor changes.
    #[error("retained hook deliveries wait for a destination this deployment does not have")]
    RetainedHookBindings(RetainedHookDestinations),
    /// More than one retained run occupies the same import authority. The
    /// creators must recover that legacy state before activation can begin.
    #[error("multiple non-terminal import runs share one import authority")]
    ConflictingImportRuns,
    /// PostgreSQL refused a migration statement. Only the SQLSTATE and the
    /// object names the server reported are retained.
    #[error("PostgreSQL refused a migration statement: {0}")]
    Statement(PostgresFailure),
}

/// What is wrong with a derived policy role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyRoleFault {
    Missing,
    Attributes,
    SessionSetting,
    Membership,
    NotGranted,
    PostgisUsage,
}

impl PolicyRoleFault {
    /// The cause and who corrects it: provisioning creates a role and issues
    /// its grants, and an administrator takes back what provisioning never
    /// gives. The text carries no role name.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Missing => "required policy role is missing; run bregctl provision with --package naming this package, or with the project directory before bregctl test",
            Self::Attributes => "required policy role has other attributes than provisioning gives it; as an administrator, run ALTER ROLE on it with NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS",
            Self::SessionSetting => "required policy role has a default for role, search_path or session_authorization; as an administrator, remove it with ALTER ROLE ... RESET",
            Self::Membership => "required policy role has a membership provisioning does not grant; as an administrator, revoke it, with GRANTED BY when another role granted it, then run bregctl provision as for a missing role",
            Self::NotGranted => "required policy role is not granted to the runtime login; run bregctl provision as for a missing role",
            Self::PostgisUsage => "required policy role lacks USAGE on schema registry_spatial_ext; run bregctl provision as the owner of that schema, or run GRANT USAGE ON SCHEMA registry_spatial_ext to the role",
        }
    }
}

impl std::fmt::Display for PolicyRoleFault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.reason())
    }
}

impl PostgresKernelError {
    /// Classifies the error of one migration statement. A server refusal
    /// keeps its SQLSTATE and object names; a lost connection, whether the
    /// client lost it or the server ended the session, stays
    /// [`Self::Connection`].
    pub(crate) fn from_statement_error(error: &tokio_postgres::Error) -> Self {
        match error.as_db_error() {
            Some(db_error) if !sqlstate_ends_the_session(db_error.code().code()) => {
                Self::Statement(PostgresFailure::from_error(error))
            }
            _ => Self::Connection,
        }
    }
}

/// Whether a server-reported SQLSTATE ends the session rather than refusing
/// one statement: a connection exception (class `08`), an administrator or
/// crash shutdown, a server not accepting connections, a dropped database,
/// or an idle-session or idle-in-transaction timeout.
fn sqlstate_ends_the_session(code: &str) -> bool {
    code.starts_with("08")
        || matches!(
            code,
            "57P01" | "57P02" | "57P03" | "57P04" | "57P05" | "25P03"
        )
}

impl From<tokio_postgres::Error> for PostgresKernelError {
    fn from(_error: tokio_postgres::Error) -> Self {
        Self::Connection
    }
}

/// Result returned by PostgreSQL kernel operations.
pub type Result<T> = std::result::Result<T, PostgresKernelError>;

#[derive(Clone, Copy)]
pub(crate) enum RetentionFailureReason {
    RegistryNotReady,
    LockTimeout,
    QueryCancelled,
    Database,
}

impl RetentionFailureReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::RegistryNotReady => "registry-not-ready",
            Self::LockTimeout => "lock-timeout",
            Self::QueryCancelled => "query-cancelled",
            Self::Database => "database",
        }
    }

    pub(crate) fn sqlstate(code: Option<&str>) -> Self {
        match code {
            Some("55P03") => Self::LockTimeout,
            Some("57014") => Self::QueryCancelled,
            _ => Self::Database,
        }
    }

    pub(crate) fn admission(error: crate::postgres::RegistryTransactionError) -> Self {
        use crate::postgres::{PostgresKernelError, RegistryLockFailure, RegistryTransactionError};
        match error {
            RegistryTransactionError::Kernel(PostgresKernelError::RegistryUnavailable) => {
                Self::RegistryNotReady
            }
            RegistryTransactionError::Lock(RegistryLockFailure::Timeout) => Self::LockTimeout,
            RegistryTransactionError::Lock(RegistryLockFailure::QueryCancelled) => {
                Self::QueryCancelled
            }
            _ => Self::Database,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sqlstate_ends_the_session;

    #[test]
    fn a_server_ended_session_is_a_connection_failure_not_a_refused_statement() {
        for code in [
            "08000", "08003", "08006", "57P01", "57P02", "57P03", "57P04", "57P05", "25P03",
        ] {
            assert!(sqlstate_ends_the_session(code), "{code} ends the session");
        }
        for code in [
            "57014", "55P03", "22P02", "23502", "42703", "25P02", "40001",
        ] {
            assert!(
                !sqlstate_ends_the_session(code),
                "{code} refuses one statement"
            );
        }
    }
}

#[cfg(all(test, feature = "postgres-test"))]
pub(crate) mod posture_test_support;
