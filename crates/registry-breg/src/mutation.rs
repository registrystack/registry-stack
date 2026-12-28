// SPDX-License-Identifier: Apache-2.0

//! One product-owned PostgreSQL transaction for a complete record mutation.

mod action;
#[cfg(all(feature = "runtime", feature = "tooling"))]
pub(crate) use action::erase_expired_action_evidence;
pub(crate) use action::validate_action_attachments;
pub(crate) use action::{HookChangeApplication, HookChangeOutcome};
mod commit_audit;
use commit_audit::CommitWitness;
mod membership;
mod reference_reach;
use membership::RecordMembership;
pub(crate) use membership::{action_write_stays_in_reach, probe_action_memberships};
mod proposal;
pub(crate) use proposal::REVIEW_PROGRESS_REFERENCE;
pub(crate) use proposal::{
    additional_form_digest, for_same_request, link_readable, proposal_http_method,
    proposal_operation_name, thread_of, CheckedProposalTaskAuthority, ProposalApplyPreflight,
    ProposalReadDisclosure,
};
mod timer;
pub(crate) use timer::{
    begin_record_timer_staging, lock_timer_control, refreshed_timer_metadata,
    stage_record_timer_rows, timer_create_target_id, timer_create_target_prefix,
    timer_target_binding_prefix, RecordTimerStage, RecordTimerStaging, RefreshedTimerMetadata,
    TimerActionAuthority, TimerActionDisposition, TimerActionExecution, TimerAdmission,
    TimerMutationOrigin, TimerRefusalOutcome, MAX_AUTOMATIC_TIMER_ATTEMPTS, TIMER_ACCESS_PROFILE,
    TIMER_PRINCIPAL,
};
#[cfg(feature = "postgres-test")]
pub(crate) use timer::{
    wait_at_timer_test_barrier, NativeTimerCheckpoint, NativeTimerCheckpointPhase,
};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use deadpool_postgres::Client;
use registry_platform_audit::{AuditEntry, AuditProfile, AuditRequest};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_crypto::field_encryption::{
    envelope_member_json, FieldCryptoError, MAX_FIELD_PLAINTEXT_BYTES,
};
use registry_platform_hooks::HookHandlerKind;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio_postgres::types::ToSql;
use tokio_postgres::{error::SqlState, GenericClient, Transaction};
use uuid::Uuid;

use crate::action_evidence_client::EvidenceRecoveryClass;
use crate::artifacts::event_data_schema_binding;
use crate::audit::{
    action_terminal_entry, batch_terminal_entry, begin_action_pre_io_audit, begin_pre_io_audit,
    profile_is_keyed, record_action_pre_io_audit, record_pre_io_audit, terminal_entry, PreIoAudit,
    PreIoAuditKind, RegistryAudit, RegistryAuditError, TerminalAudit, TerminalAuditOutcome,
};
use crate::compiler::{
    event_classification_ceiling, HookRetrySchedule, HOOK_ATTEMPT_TIMEOUT_MS,
    HOOK_BACKOFF_MULTIPLIER, HOOK_INITIAL_BACKOFF_MS,
};
use crate::contract::{
    AccessProfileSource, EventTrigger, FieldTypeSource, MutationMode, Operation,
};
use crate::correlation::RequestCorrelation;
use crate::data::{validate_field_value, FieldValue};
use crate::event_destination::ActivatedEventDestinationRegistry;
use crate::field_encryption::FieldEncryptionService;
use crate::history_commit::{
    allocate_revision_commit, install_history_commit_schema, CommitAllocation, HistoryCommitError,
    RevisionCommitMember,
};
use crate::history_context::{ChangeContext, CommitOrigin};
use crate::history_schema::MAX_HISTORY_SNAPSHOT_BYTES;
use crate::idempotency::{
    insert_result, lock_and_load, lock_and_load_continued, resolve_action_binding, resolve_binding,
    resolve_hook_action_binding, resolve_hook_key_reference, ActionIdempotencyBinding,
    HeldResponse, IdempotencyBinding, IdempotencyError, IdempotencyKeyDomain, IdempotencyPolicy,
    PermittedResponseHeader, StoredResultMetadata, MAX_HELD_BODY_BYTES, MAX_IDEMPOTENCY_KEY_BYTES,
    MAX_IMMEDIATE_ACTION_RESULTS,
};
use crate::ingestion_store::{
    record_attempt, IngestionAttemptOutcome, IngestionChunkCommit, IngestionRunStatus, RunParty,
};
pub use crate::ingestion_store::{IngestionChunkBinding, IngestionRefusal};
use crate::model::{
    ActionRouteKind, CompiledAction, CompiledEntity, CompiledEventDelivery, CompiledField,
    CompiledFieldEncryption, CompiledHookDeliveryMode, CompiledHookRetryProfile,
    CompiledPlanEffect, CompiledPlanMutation, CompiledPlanTargetBinding, CompiledPlanValue,
    CompiledRegistry, CompiledRoute, HttpMethod,
};
use crate::outbox::{
    event_data_schemas, insert_configured_events, EnvelopeBinding, OutboxError, OutboxMutation,
};
use crate::postgres::external_refresh_queue::{capture_local_records, LocalRecordCapture};
use crate::postgres::{
    begin_action_transaction, begin_record_transaction_for_write, begin_timer_action_transaction,
    ActionClaimContext, ClaimContext, ExpectedRegistryIdentity, ImmediateActionLinkBinding,
    ImmediateActionLinkContext, ImmediateActionTargetBinding, ImmediateActionTargetContext,
    RegistryLockKey, RowBoundaryContext, SqlIdentifier,
};
use crate::problem_location::{BatchItemMember, PatchMember, RequestLocation};
use crate::record_profile::{self, RecordRepresentation};
use crate::revision::{canonical_snapshot, insert_revision, RevisionError, RevisionInsert};

const MAX_LOGICAL_ID_BYTES: usize = 256;
const TOMBSTONE_CURSOR: &str = "registry_tombstone_current";

/// Install the exact W3 mutation journal contract with the migration role.
///
/// The schema is intentionally product-owned here. PostgreSQL catalog closure
/// consumes these exact objects rather than independently defining them.
pub(crate) const INDEXES: &[crate::postgres::prepared_indexes::StaticInternalIndexSpec] = &[
    crate::postgres::prepared_indexes::InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_idempotency_caller_key",
        "registry_internal.registry_idempotency",
        "CREATE UNIQUE INDEX registry_idempotency_caller_key
             ON registry_internal.registry_idempotency
                 (caller_issuer, caller_subject, key_scope, idempotency_key)",
    ),
];

pub(crate) const IMMEDIATE_ACTION_RESULT_TARGET_INDEX_SPEC:
    crate::postgres::prepared_indexes::StaticInternalIndexSpec =
    crate::postgres::prepared_indexes::InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_immediate_action_results_target_idx",
        "registry_internal.registry_immediate_action_results",
        "CREATE INDEX registry_immediate_action_results_target_idx
             ON registry_internal.registry_immediate_action_results
                 (target_entity_id, target_record_id, target_record_revision)",
    );

pub async fn install_mutation_schema(
    migration: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> Result<(), MutationError> {
    migration
        .batch_execute(&format!(
            "CREATE TABLE IF NOT EXISTS registry_internal.registry_revisions (
                 entity_id text NOT NULL CHECK (entity_id <> ''),
                 record_id uuid NOT NULL,
                 record_reference text NOT NULL CHECK (record_reference <> ''),
                 record_revision bigint NOT NULL CHECK (record_revision > 0),
                 predecessor_revision bigint
                     CHECK (predecessor_revision IS NULL OR predecessor_revision > 0),
                 record_lifecycle text NOT NULL
                     CHECK (record_lifecycle IN ('active', 'tombstoned')),
                 package_revision text NOT NULL CHECK (package_revision <> ''),
                 operation_id text NOT NULL CHECK (operation_id <> ''),
                 mutation_kind text NOT NULL
                     CONSTRAINT registry_revisions_mutation_kind_check
                     CHECK (mutation_kind IN ('create', 'patch', 'tombstone', 'migration')),
                 principal_reference text NOT NULL CHECK (principal_reference <> ''),
                 request_reference text NOT NULL CHECK (request_reference <> ''),
                 snapshot bytea,
                 erased_at timestamptz,
                 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 PRIMARY KEY (entity_id, record_id, record_revision),
                 CHECK (predecessor_revision IS NULL OR predecessor_revision < record_revision),
                 CONSTRAINT registry_revisions_snapshot_bounds CHECK (
                     snapshot IS NULL OR
                     (octet_length(snapshot) > 0 AND octet_length(snapshot) <= {MAX_HISTORY_SNAPSHOT_BYTES})
                 ),
                 CONSTRAINT registry_revisions_erasure_shape CHECK (
                     (snapshot IS NULL) = (erased_at IS NOT NULL)
                 )
             );"
        ))
        .await
        .map_err(|_| MutationError::Unavailable)?;
    for statement in
        registry_platform_hooks::delivery_schema::table_statements(crate::hooks::DELIVERY_SCHEMA)
    {
        migration
            .batch_execute(&statement)
            .await
            .map_err(|_| MutationError::Unavailable)?;
    }
    let delivery_indexes: Vec<crate::postgres::prepared_indexes::InternalIndexSpec> =
        registry_platform_hooks::delivery_schema::index_specs(crate::hooks::DELIVERY_SCHEMA)
            .into_iter()
            .map(Into::into)
            .collect();
    crate::postgres::prepared_indexes::ensure_internal_indexes(migration, &delivery_indexes)
        .await
        .map_err(|_| MutationError::Unavailable)?;

    migration
        .batch_execute(&format!(
            "CREATE TABLE IF NOT EXISTS registry_internal.registry_idempotency (
                 key_reference text PRIMARY KEY CHECK (key_reference <> ''),
                 binding_reference text NOT NULL CHECK (binding_reference <> ''),
                 result_kind text NOT NULL
                     CONSTRAINT registry_idempotency_result_kind_values
                     CHECK (result_kind IN ('record', 'batch', 'proposal', 'immediate_action', 'release', 'erased')),
                 record_reference text CHECK (record_reference <> ''),
                 record_revision bigint CHECK (record_revision > 0),
                 result_count smallint
                     CONSTRAINT registry_idempotency_result_count_check CHECK (
                         result_count IS NULL OR result_count BETWEEN 1 AND 100 OR
                         (result_kind IN ('immediate_action', 'proposal')
                             AND result_count BETWEEN 0 AND {MAX_IMMEDIATE_ACTION_RESULTS})),
                 submission_version bigint CHECK (submission_version > 0),
                 response_status smallint NOT NULL CHECK (response_status BETWEEN 200 AND 299),
                 response_body bytea
                     CONSTRAINT registry_idempotency_response_body_bounds CHECK (
                         response_body IS NULL OR
                         (octet_length(response_body) > 0
                             AND octet_length(response_body) <= {MAX_HELD_BODY_BYTES})),
                 response_headers bytea NOT NULL CHECK (octet_length(response_headers) <= 65536),
                 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 erased_at timestamptz,
                 caller_issuer text,
                 caller_subject text,
                 key_scope text NOT NULL,
                 idempotency_key text,
                 receipt_expires_at timestamptz NOT NULL,
                 receipt_dropped_at timestamptz,
                 CONSTRAINT registry_idempotency_caller_shape CHECK (
                     key_scope IN ('mutation', 'ingestion_chunk', 'hook_proposal')
                     AND receipt_expires_at > created_at
                     AND (
                         (receipt_dropped_at IS NULL
                             AND caller_issuer IS NOT NULL AND caller_subject IS NOT NULL
                             AND idempotency_key IS NOT NULL
                             AND caller_issuer <> '' AND caller_subject <> ''
                             AND idempotency_key <> ''
                             AND octet_length(idempotency_key) <= {MAX_IDEMPOTENCY_KEY_BYTES})
                         OR
                         (receipt_dropped_at IS NOT NULL
                             AND caller_issuer IS NULL AND caller_subject IS NULL
                             AND idempotency_key IS NULL)
                     )
                 ),
                 CONSTRAINT registry_idempotency_erasure_shape CHECK (
                     (response_body IS NULL) =
                         (erased_at IS NOT NULL OR receipt_dropped_at IS NOT NULL)
                 ),
                 CONSTRAINT registry_idempotency_result_shape CHECK (
                     (result_kind = 'record' AND record_reference IS NOT NULL
                         AND record_revision IS NOT NULL AND result_count IS NULL
                         AND submission_version IS NULL)
                     OR
                     (result_kind = 'batch' AND record_reference IS NULL
                         AND record_revision IS NULL AND result_count IS NOT NULL
                         AND submission_version IS NULL)
                     OR
                     (result_kind = 'proposal' AND record_reference IS NOT NULL
                         AND record_revision IS NOT NULL AND result_count IS NOT NULL
                         AND result_count BETWEEN 0 AND 16
                         AND submission_version IS NOT NULL)
                     OR
                     (result_kind = 'immediate_action' AND record_reference IS NULL
                         AND record_revision IS NULL AND result_count IS NOT NULL
                         AND result_count BETWEEN 0 AND {MAX_IMMEDIATE_ACTION_RESULTS}
                         AND submission_version IS NULL)
                     OR
                     (result_kind = 'release' AND record_reference IS NOT NULL
                         AND record_revision IS NOT NULL AND result_count IS NULL
                         AND submission_version IS NULL)
                     OR
                     (result_kind = 'erased' AND record_reference IS NULL
                         AND record_revision IS NULL AND result_count IS NULL
                         AND submission_version IS NULL)
                 )
             );
             CREATE TABLE IF NOT EXISTS registry_internal.registry_immediate_action_results (
                 key_reference text NOT NULL
                     REFERENCES registry_internal.registry_idempotency(key_reference)
                     ON DELETE CASCADE,
                 effect_id text NOT NULL CHECK (effect_id <> ''),
                 action_id text NOT NULL CHECK (action_id <> ''),
                 target_entity_id text NOT NULL CHECK (target_entity_id <> ''),
                 target_record_id uuid NOT NULL,
                 target_record_reference text NOT NULL CHECK (target_record_reference <> ''),
                 target_record_revision bigint NOT NULL CHECK (target_record_revision > 0),
                 mutation_kind text NOT NULL CHECK (mutation_kind IN ('create', 'patch')),
                 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 PRIMARY KEY (key_reference, effect_id)
             );
             CREATE TABLE IF NOT EXISTS registry_internal.registry_immediate_action_applications (
                 key_reference text PRIMARY KEY
                     REFERENCES registry_internal.registry_idempotency(key_reference)
                     ON DELETE CASCADE,
                 binding_reference text NOT NULL CHECK (binding_reference <> ''),
                 application_id uuid NOT NULL UNIQUE,
                 action_id text NOT NULL CHECK (action_id <> ''),
                 action_contract_fingerprint text NOT NULL
                     CHECK (action_contract_fingerprint ~ '^sha256:[0-9a-f]{{64}}$'),
                 package_revision text NOT NULL CHECK (package_revision <> ''),
                 principal_reference text NOT NULL CHECK (principal_reference <> ''),
                 handler_answer_digest bytea
                     CONSTRAINT registry_action_application_answer_digest_bounds
                     CHECK (handler_answer_digest IS NULL OR octet_length(handler_answer_digest) = 32),
                 result_count smallint NOT NULL CHECK (result_count >= 0 AND result_count <= {MAX_IMMEDIATE_ACTION_RESULTS}),
                 created_at timestamptz NOT NULL DEFAULT transaction_timestamp()
             );
             CREATE TABLE IF NOT EXISTS registry_internal.registry_action_evidence_uses (
                 application_id uuid NOT NULL REFERENCES
                     registry_internal.registry_immediate_action_applications(application_id)
                     ON DELETE CASCADE,
                 ordinal smallint NOT NULL CHECK (ordinal >= 0 AND ordinal < 2),
                 retained jsonb NOT NULL CHECK (octet_length(retained::text) <= 1048576),
                 expires_at timestamptz NOT NULL,
                 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 PRIMARY KEY (application_id, ordinal),
                 CHECK (expires_at > created_at)
             );
             REVOKE ALL ON registry_internal.registry_action_evidence_uses FROM PUBLIC;
             REVOKE ALL ON registry_internal.registry_revisions,
                 registry_internal.registry_outbox,
                 registry_internal.registry_webhook_deliveries,
                 registry_internal.registry_webhook_delivery_state,
                 registry_internal.registry_idempotency,
                 registry_internal.registry_immediate_action_results,
                 registry_internal.registry_immediate_action_applications FROM PUBLIC;",
        ))
        .await
        .map_err(|_| MutationError::Unavailable)?;
    crate::postgres::prepared_indexes::ensure_static_internal_indexes(migration, INDEXES)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let role = runtime_role.as_str();
    let runtime_revoke = crate::postgres::RuntimeRevoke::detect(migration, runtime_role)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let revoke_tables = runtime_revoke.revoke_all_on(
        "registry_internal.registry_revisions,
                 registry_internal.registry_outbox,
                 registry_internal.registry_webhook_deliveries,
                 registry_internal.registry_webhook_delivery_state,
                 registry_internal.registry_idempotency,
                 registry_internal.registry_immediate_action_results,
                 registry_internal.registry_immediate_action_applications",
    );
    let revoke_evidence_uses =
        runtime_revoke.revoke_all_on("registry_internal.registry_action_evidence_uses");
    migration
        .batch_execute(&format!(
            "{revoke_tables}
             GRANT SELECT, INSERT ON registry_internal.registry_revisions,
                 registry_internal.registry_outbox,
                 registry_internal.registry_webhook_deliveries,
                 registry_internal.registry_idempotency,
                 registry_internal.registry_immediate_action_results,
                 registry_internal.registry_immediate_action_applications TO \"{role}\";
             {revoke_evidence_uses}
             GRANT INSERT ON registry_internal.registry_action_evidence_uses TO \"{role}\";
             GRANT UPDATE (payload) ON registry_internal.registry_outbox TO \"{role}\";
             GRANT SELECT, INSERT, UPDATE
                 ON registry_internal.registry_webhook_delivery_state TO \"{role}\";
             GRANT USAGE, SELECT ON SEQUENCE registry_internal.registry_outbox_outbox_id_seq
                 TO \"{role}\";"
        ))
        .await
        .map_err(|_| MutationError::Unavailable)?;
    crate::postgres::install_hook_retention(migration, runtime_role)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    crate::postgres::prepared_indexes::install_prepared_indexes_table(migration, runtime_role)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    crate::proposal_store::install(migration, runtime_role).await?;
    crate::action_evidence_retention::install(migration, runtime_role)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    crate::subject_access_log::install(migration, runtime_role)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    crate::action_continuation::install(migration, runtime_role)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    // The run table references the authority table, so authorities install first.
    crate::import_authority::install(migration, runtime_role)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    crate::ingestion_store::install(migration, runtime_role)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    install_history_commit_schema(migration, runtime_role)
        .await
        .map_err(MutationError::from)?;
    crate::statistics_store::install(migration, runtime_role)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    Ok(())
}

/// Installs, with the migration role, the index that finds an immediate
/// action's stored result by the record revision it wrote, or removes it.
///
/// The index exists exactly when the compiled Registry declares an immediate
/// action. No query reads results by target: the index is kept because the
/// recorded schema fingerprint of every such Registry binds it. A
/// Registry that declares none keeps the catalog, and so the schema
/// fingerprint, it had before the index existed. The managed schema
/// fingerprint measures the index, so every path that reconciles a compiled
/// Registry's catalog runs this and the recorded fingerprint pins the result.
pub(crate) async fn reconcile_action_result_target_index(
    migration: &impl GenericClient,
    declares_immediate_actions: bool,
) -> crate::postgres::Result<()> {
    if declares_immediate_actions {
        crate::postgres::prepared_indexes::ensure_static_internal_indexes(
            migration,
            &[IMMEDIATE_ACTION_RESULT_TARGET_INDEX_SPEC],
        )
        .await
    } else {
        migration
            .batch_execute(
                "DROP INDEX IF EXISTS registry_internal.registry_immediate_action_results_target_idx",
            )
            .await?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct MutationPlan {
    registry_id: String,
    route: CompiledRoute,
    entity: CompiledEntity,
    event_deliveries: Vec<CompiledEventDelivery>,
    /// The deliveries the contract reference covers, which include those of
    /// other Record types the timers of this one write.
    contract_deliveries: Vec<CompiledEventDelivery>,
    constraint_names: BTreeMap<String, String>,
    temporal_exclusion_constraints: Vec<String>,
    /// A create item of an `import` route. Change control does not count it
    /// as a direct write: an operator-opened import authority bounds it.
    imported_item: bool,
    external_refresh_enabled: bool,
    /// The physical table of each Record type a reference field of this
    /// Record type names, for the referenced-record read check.
    reference_tables: BTreeMap<String, String>,
    /// When this Record type declares a hierarchy, each referencing Record type
    /// paired with the profiles that may read its count.
    hierarchy_ref_entities: Vec<(String, BTreeSet<String>)>,
}

impl MutationPlan {
    pub fn from_compiled(
        registry: &CompiledRegistry,
        route_id: &str,
    ) -> Result<Self, MutationError> {
        let route = registry
            .routes()
            .routes
            .iter()
            .find(|route| route.id == route_id)
            .ok_or(MutationError::InvalidRequest)?;
        let entity = registry
            .entities()
            .get(&route.entity_id)
            .ok_or(MutationError::InvalidRequest)?;
        match (route.operation, route.method) {
            (Operation::Create, HttpMethod::Post)
            | (Operation::Patch, HttpMethod::Patch)
            | (Operation::Tombstone, HttpMethod::Delete)
            | (Operation::Batch, HttpMethod::Post)
            | (Operation::Import, HttpMethod::Post) => {}
            _ => return Err(MutationError::InvalidRequest),
        }
        if matches!(route.operation, Operation::Patch | Operation::Tombstone)
            && entity.mutation_mode != MutationMode::Mutable
        {
            return Err(MutationError::InvalidRequest);
        }
        if route.operation == Operation::Tombstone && !entity.tombstone {
            return Err(MutationError::InvalidRequest);
        }
        if matches!(route.operation, Operation::Batch | Operation::Import) && entity.batch.is_none()
        {
            return Err(MutationError::InvalidRequest);
        }
        let inventory = registry
            .physical_names()
            .entities
            .get(&entity.id)
            .ok_or(MutationError::InvalidRequest)?;
        if inventory.table != entity.physical_table
            || entity.fields.iter().any(|(id, field)| {
                inventory.fields.get(id) != Some(&field.physical_name)
                    || !valid_physical_identifier(&field.physical_name)
            })
            || !valid_physical_identifier(&entity.physical_table)
        {
            return Err(MutationError::InvalidRequest);
        }
        let event_deliveries = exact_entity_event_deliveries(registry, entity)?;
        let reference_tables = entity
            .fields
            .values()
            .filter_map(|field| match &field.field_type {
                crate::contract::FieldTypeSource::Reference { target, .. } => Some(target),
                _ => None,
            })
            .map(|target| {
                registry
                    .entities()
                    .get(target)
                    .filter(|target| valid_physical_identifier(&target.physical_table))
                    .map(|target| (target.id.clone(), target.physical_table.clone()))
                    .ok_or(MutationError::InvalidRequest)
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let temporal_exclusion_constraints =
            temporal_exclusion_constraints(registry, entity, inventory)?;
        let hierarchy_ref_entities = if entity.hierarchy.is_some() {
            crate::hierarchy::collect_move_ref_entities(registry.entities(), &entity.id)
        } else {
            Vec::new()
        };
        Ok(Self {
            registry_id: registry.registry_id().to_owned(),
            route: route.clone(),
            entity: entity.clone(),
            event_deliveries,
            contract_deliveries: crate::record_contract::contract_deliveries(
                registry.event_deliveries(),
                entity,
            ),
            constraint_names: inventory.constraints.clone(),
            temporal_exclusion_constraints,
            imported_item: false,
            external_refresh_enabled: crate::postgres::external_projection::enabled(registry),
            reference_tables,
            hierarchy_ref_entities,
        })
    }

    /// What a write under this plan means for the callers of `profile_id`.
    #[doc(hidden)]
    #[must_use]
    pub fn contract_reference(&self, profile_id: &str) -> String {
        crate::record_contract::record_contract(&self.entity, &self.contract_deliveries, profile_id)
    }

    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.route.id
    }

    #[must_use]
    pub fn route(&self) -> &str {
        &self.route.path
    }

    fn batch_item(&self, operation: Operation, profile_id: &str) -> Result<Self, MutationError> {
        // An `import` route drives create items alone; it never reaches an
        // existing record.
        let admitted = match self.route.operation {
            Operation::Batch => matches!(operation, Operation::Create | Operation::Patch),
            Operation::Import => operation == Operation::Create,
            _ => false,
        };
        if !admitted {
            return Err(MutationError::InvalidRequest);
        }
        let (method, path) = match operation {
            Operation::Create => (
                HttpMethod::Post,
                format!("/v1/records/{}", self.entity.route),
            ),
            Operation::Patch => (
                HttpMethod::Patch,
                format!("/v1/records/{}/{{record_id}}", self.entity.route),
            ),
            _ => return Err(MutationError::InvalidRequest),
        };
        Ok(Self {
            registry_id: self.registry_id.clone(),
            route: CompiledRoute {
                id: format!(
                    "records.{}.{}",
                    self.entity.id,
                    match operation {
                        Operation::Create => "create",
                        Operation::Patch => "patch",
                        _ => unreachable!(),
                    }
                ),
                entity_id: self.entity.id.clone(),
                method,
                path,
                operation,
                query_kind: None,
                revision_kind: None,
                maximum_records: None,
                access_profiles: vec![profile_id.to_owned()],
                default_access_profile: Some(profile_id.to_owned()),
            },
            entity: self.entity.clone(),
            event_deliveries: self.event_deliveries.clone(),
            contract_deliveries: self.contract_deliveries.clone(),
            constraint_names: self.constraint_names.clone(),
            temporal_exclusion_constraints: self.temporal_exclusion_constraints.clone(),
            imported_item: self.route.operation == Operation::Import,
            external_refresh_enabled: self.external_refresh_enabled,
            reference_tables: self.reference_tables.clone(),
            hierarchy_ref_entities: self.hierarchy_ref_entities.clone(),
        })
    }
}

fn temporal_exclusion_constraints(
    registry: &CompiledRegistry,
    entity: &CompiledEntity,
    inventory: &crate::physical_names::EntityPhysicalNames,
) -> Result<Vec<String>, MutationError> {
    let mut constraints = Vec::new();
    let mut seen = BTreeSet::new();
    for (constraint_id, constraint) in &entity.constraints {
        if !matches!(
            constraint,
            crate::contract::ConstraintSource::TemporalNonOverlap { .. }
        ) {
            continue;
        }
        let name = inventory
            .constraints
            .get(constraint_id)
            .ok_or(MutationError::InvalidRequest)?;
        if !valid_physical_identifier(name) || !seen.insert(name.clone()) {
            return Err(MutationError::InvalidRequest);
        }
        constraints.push(name.clone());
    }
    let expected = registry
        .physical_names()
        .entities
        .get(&entity.id)
        .ok_or(MutationError::InvalidRequest)?;
    if expected.constraints != inventory.constraints {
        return Err(MutationError::InvalidRequest);
    }
    Ok(constraints)
}

pub(crate) fn exact_entity_event_deliveries(
    registry: &CompiledRegistry,
    entity: &CompiledEntity,
) -> Result<Vec<CompiledEventDelivery>, MutationError> {
    // A widened or substituted serialized inventory would become outbound
    // authority. Re-derive every source-bound member before retaining it.
    // An inconsistency is a package fault, never invalid caller input.
    let deliveries = registry
        .event_deliveries()
        .deliveries
        .iter()
        .filter(|delivery| matches!(&delivery.owner, crate::model::CompiledEventOwner::RecordType {record_type,..} if record_type == &entity.id))
        .cloned()
        .collect::<Vec<_>>();
    let mut delivery_ids = BTreeSet::new();
    let mut delivered_events = BTreeSet::new();
    for delivery in &deliveries {
        let event = entity
            .hooks
            .get(&delivery.event_id)
            .ok_or(MutationError::Unavailable)?;
        let (expected_destination_id, expected_handler_kind) = match event.handler.as_ref() {
            Some(crate::contract::HookHandlerSource::Url { destination_id }) => {
                (Some(destination_id.as_str()), HookHandlerKind::Url)
            }
            // A local kind carries a reviewed program instead of a bound
            // destination, so the delivery row must carry the declared kind
            // and no destination at all.
            Some(handler) => (None, handler.kind()),
            None => return Err(MutationError::Unavailable),
        };
        let expected_projection = event.projection.iter().cloned().collect::<Vec<_>>();
        let retries = HookRetrySchedule::for_handler(expected_handler_kind);
        let classification_ceiling =
            event_classification_ceiling(entity, event).ok_or(MutationError::Unavailable)?;
        let data_schema = event_data_schema_binding(registry.registry_id(), entity, event)
            .map_err(|_| MutationError::Unavailable)?;
        if !delivery_ids.insert(delivery.id.as_str())
            || !delivered_events.insert(delivery.event_id.as_str())
            || delivery.id != crate::model::record_type_delivery_id(&entity.id, &event.id)
            || delivery.owner
                != (crate::model::CompiledEventOwner::RecordType {
                    record_type: entity.id.clone(),
                    trigger: event.trigger,
                })
            || delivery.principal != event.principal
            || delivery.destination_id.as_deref() != expected_destination_id
            || delivery.handler_kind() != expected_handler_kind
            || delivery.projection_fields != expected_projection
            || delivery.when != event.when
            || delivery.classification_ceiling != classification_ceiling
            || delivery.data_schema != data_schema.data_schema
            || delivery.data_schema_fingerprint != data_schema.fingerprint
            || delivery.data_schema_artifact_path != data_schema.artifact_path
            || delivery.authentication_profile
                != crate::contract::HookAuthenticationProfile::HmacSha256V1
            || delivery.delivery_mode != CompiledHookDeliveryMode::AfterCommit
            || delivery.retry_profile != CompiledHookRetryProfile::RegistryV1
            || delivery.attempt_timeout_ms != HOOK_ATTEMPT_TIMEOUT_MS
            || delivery.initial_backoff_ms != HOOK_INITIAL_BACKOFF_MS
            || delivery.maximum_backoff_ms != retries.maximum_backoff_ms
            || delivery.exponential_backoff_multiplier != HOOK_BACKOFF_MULTIPLIER
            || delivery.maximum_attempts != retries.maximum_attempts
            || delivery.retry_delays_ms != retries.delays_ms()
            || delivery.dead_letter != crate::contract::HookDeadLetterMode::Required
            || !delivery.operator_replay
            || Some(delivery.maximum_payload_bytes)
                != expected_maximum_event_payload_bytes(registry.registry_id(), entity, event)
        {
            return Err(MutationError::Unavailable);
        }
    }
    if entity
        .hooks
        .values()
        .any(|event| event.handler.is_some() && !delivered_events.contains(event.id.as_str()))
    {
        return Err(MutationError::Unavailable);
    }
    Ok(deliveries)
}

fn expected_maximum_event_payload_bytes(
    registry_id: &str,
    entity: &CompiledEntity,
    event: &crate::contract::HookSource,
) -> Option<u32> {
    crate::compiler::maximum_compiled_event_payload_bytes(registry_id, entity, event)
}

pub struct MutationRequest<'a> {
    pub plan: &'a MutationPlan,
    pub idempotency_key: &'a str,
    pub claims: &'a ClaimContext,
    pub record_id: Option<&'a str>,
    pub expected_etag: Option<&'a str>,
    pub body: MutationBody,
    pub response_fields: BTreeSet<String>,
    pub representation: RecordRepresentation,
    pub correlation: RequestCorrelation,
}

pub struct BatchMutationRequest<'a> {
    pub plan: &'a MutationPlan,
    pub idempotency_key: &'a str,
    pub claims: &'a ClaimContext,
    pub change_context: Option<ChangeContext>,
    pub items: Vec<BatchMutationItem>,
    pub response_fields: BTreeSet<String>,
    pub body_bytes: usize,
    pub correlation: RequestCorrelation,
    /// The durable run binding when this batch drives one ingestion chunk.
    /// `None` is the ordinary batch route, which existing clients keep.
    pub ingestion: Option<&'a IngestionChunkBinding>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BatchMutationItem {
    Create(Map<String, Value>),
    Patch {
        record_id: String,
        expected_etag: String,
        patch: Vec<PatchOperation>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MutationBody {
    Create(Map<String, Value>),
    Patch(Vec<PatchOperation>),
    Tombstone,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PatchOperation {
    Add { path: String, value: Value },
    Replace { path: String, value: Value },
    Remove { path: String },
    Test { path: String, value: Value },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ActionIntent {
    Invoke,
    LookupReceipt,
    ObserveReceipt,
    SettleReceipt,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MutationOutcome {
    response: HeldResponse,
    replayed: bool,
}

impl MutationOutcome {
    #[must_use]
    pub fn response(&self) -> &HeldResponse {
        &self.response
    }

    #[must_use]
    pub fn replayed(&self) -> bool {
        self.replayed
    }
}

#[derive(Clone)]
pub struct MutationTransaction {
    lock_key: RegistryLockKey,
    lock_timeout: Duration,
    expected: ExpectedRegistryIdentity,
    event_source: String,
    attachment_storage: crate::attachment_storage::AttachmentStorage,
    attachment_verification: crate::attachment_verification::AttachmentVerification,
    audit: RegistryAudit,
    event_destinations: Option<Arc<ActivatedEventDestinationRegistry>>,
    task_status: Option<Arc<dyn crate::task_grant::TaskGrantStatusChecker>>,
    field_encryption: Option<Arc<FieldEncryptionService>>,
    review_authorities: Option<Arc<crate::review_store::ReviewAuthorityRegistry>>,
    idempotency: IdempotencyPolicy,
    #[cfg(feature = "postgres-test")]
    native_mutation_checkpoint: Option<Arc<NativeMutationCheckpoint>>,
    #[cfg(feature = "postgres-test")]
    fault_for_test: FaultControl,
}

impl MutationTransaction {
    /// The event source this deployment stamps on every captured envelope.
    fn event_source(&self) -> String {
        self.event_source.clone()
    }

    /// `instance_id` is the runtime file's `identity.instanceId`; the event
    /// source every captured envelope carries names it.
    #[must_use]
    pub fn new(
        lock_key: RegistryLockKey,
        lock_timeout: Duration,
        expected: ExpectedRegistryIdentity,
        instance_id: &str,
        audit: RegistryAudit,
    ) -> Self {
        Self::new_with_event_destinations(
            lock_key,
            lock_timeout,
            expected,
            instance_id,
            audit,
            None,
        )
    }

    #[must_use]
    pub fn new_with_event_destinations(
        lock_key: RegistryLockKey,
        lock_timeout: Duration,
        expected: ExpectedRegistryIdentity,
        instance_id: &str,
        audit: RegistryAudit,
        event_destinations: Option<Arc<ActivatedEventDestinationRegistry>>,
    ) -> Self {
        let event_source = crate::hooks::delivery_source(&expected.package_id, instance_id);
        Self {
            lock_key,
            lock_timeout,
            expected,
            event_source,
            attachment_storage: Default::default(),
            attachment_verification: Default::default(),
            audit,
            event_destinations,
            task_status: None,
            field_encryption: None,
            review_authorities: None,
            idempotency: IdempotencyPolicy::default(),
            #[cfg(feature = "postgres-test")]
            native_mutation_checkpoint: None,
            #[cfg(feature = "postgres-test")]
            fault_for_test: FaultControl::Disabled,
        }
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_native_mutation_checkpoint(
        mut self,
        checkpoint: Option<NativeMutationCheckpoint>,
    ) -> Self {
        self.native_mutation_checkpoint = checkpoint.map(Arc::new);
        self
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_fault_for_test(mut self, fault: MutationFaultPoint) -> Self {
        self.fault_for_test = FaultControl::At(fault);
        self
    }

    async fn observe_native_mutation_checkpoint(
        &self,
        operation: NativeMutationOperation,
    ) -> Result<(), MutationError> {
        #[cfg(feature = "postgres-test")]
        if let Some(checkpoint) = &self.native_mutation_checkpoint {
            checkpoint.observe_and_wait(operation).await?;
        }
        #[cfg(not(feature = "postgres-test"))]
        let _ = operation;
        Ok(())
    }

    fn proposal_fault_for_test(&self) -> FaultControl {
        #[cfg(feature = "postgres-test")]
        {
            self.fault_for_test
        }
        #[cfg(not(feature = "postgres-test"))]
        {
            FaultControl::Disabled
        }
    }

    /// Spend the keys of a write no token verified under the policy's issuer,
    /// and keep held responses for the configured receipt horizon.
    #[must_use]
    pub fn with_idempotency_policy(mut self, policy: IdempotencyPolicy) -> Self {
        self.idempotency = policy;
        self
    }

    /// The issuer a caller is recorded under: `verified`, the issuer of the
    /// entry that verified its token where the registry has more than one
    /// issuer entry, or else the policy's issuer. With one entry that is the
    /// entry's own issuer, and a write no token verified uses it too.
    /// Ingestion runs store it beside the principal as their creator, and
    /// proposals name their owner and actor under it.
    pub(crate) fn caller_issuer<'a>(&'a self, verified: Option<&'a str>) -> &'a str {
        verified.unwrap_or(self.idempotency.caller_issuer())
    }

    #[must_use]
    pub(crate) fn with_review_authorities(
        mut self,
        authorities: Arc<crate::review_store::ReviewAuthorityRegistry>,
    ) -> Self {
        self.review_authorities = Some(authorities);
        self
    }

    pub(crate) async fn request_review_progress(
        &self,
        binding: &crate::review_store::ReviewProgressBinding,
    ) -> Result<Option<String>, MutationError> {
        self.review_authorities
            .as_ref()
            .ok_or(MutationError::Unavailable)?
            .request_progress(binding)
            .await
    }

    pub fn with_task_status(
        mut self,
        checker: Arc<dyn crate::task_grant::TaskGrantStatusChecker>,
    ) -> Self {
        self.task_status = Some(checker);
        self
    }

    /// Bind the field-encryption key state sealed envelopes are produced and
    /// opened under. Absent key state is only acceptable for entities without
    /// encrypted fields; write admission fails closed per field otherwise.
    pub fn with_field_encryption(mut self, service: Arc<FieldEncryptionService>) -> Self {
        self.field_encryption = Some(service);
        self
    }

    pub(crate) fn field_encryption(&self) -> Option<&FieldEncryptionService> {
        self.field_encryption.as_deref()
    }

    pub(crate) fn registry_audit(&self) -> &RegistryAudit {
        &self.audit
    }

    pub(crate) async fn check_task_authority(
        &self,
        binding: &crate::task_grant::TaskGrantBinding,
    ) -> Result<(), MutationError> {
        if !binding.is_current() {
            return Err(MutationError::PreconditionFailed);
        }
        let checker = self
            .task_status
            .as_ref()
            .ok_or(MutationError::Unavailable)?;
        // Bound all implementations, including injected adapters. Callers own
        // the database boundary and must revalidate any retained binding after
        // this remote observation when the following effect is transactional.
        tokio::time::timeout(Duration::from_secs(5), checker.check(binding))
            .await
            .map_err(|_| MutationError::Unavailable)?
            .map_err(|error| match error {
                crate::task_grant::TaskGrantError::Refused => MutationError::PreconditionFailed,
                _ => MutationError::Unavailable,
            })?;
        if !binding.is_current() {
            return Err(MutationError::PreconditionFailed);
        }
        Ok(())
    }

    pub(crate) fn with_attachment_storage(
        mut self,
        storage: crate::attachment_storage::AttachmentStorage,
    ) -> Self {
        self.attachment_storage = storage;
        self
    }

    pub(crate) fn with_attachment_verification(
        mut self,
        verification: crate::attachment_verification::AttachmentVerification,
    ) -> Self {
        self.attachment_verification = verification;
        self
    }

    /// Execute a mutation only through durable attempt/refusal and terminal
    /// audit gates. No public mutation entry point bypasses this ordering.
    pub async fn execute(
        &self,
        client: &mut Client,
        request: MutationRequest<'_>,
    ) -> Result<MutationOutcome, MutationError> {
        self.execute_guarded(client, &request, FaultControl::Disabled)
            .await
    }

    pub async fn execute_batch(
        &self,
        client: &mut Client,
        request: BatchMutationRequest<'_>,
    ) -> Result<MutationOutcome, MutationError> {
        self.execute_batch_guarded(client, &request, FaultControl::Disabled)
            .await
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub async fn execute_batch_with_fault(
        &self,
        client: &mut Client,
        request: BatchMutationRequest<'_>,
        fault: MutationFaultPoint,
    ) -> Result<MutationOutcome, MutationError> {
        self.execute_batch_guarded(client, &request, FaultControl::At(fault))
            .await
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub async fn execute_with_fault(
        &self,
        client: &mut Client,
        request: MutationRequest<'_>,
        fault: MutationFaultPoint,
    ) -> Result<MutationOutcome, MutationError> {
        self.execute_guarded(client, &request, FaultControl::At(fault))
            .await
    }

    async fn execute_guarded(
        &self,
        client: &mut Client,
        request: &MutationRequest<'_>,
        fault: FaultControl,
    ) -> Result<MutationOutcome, MutationError> {
        if !profile_is_keyed(self.audit.profile()) {
            return Err(MutationError::Unavailable);
        }
        let normalized_body =
            match admit_submitted_names(request.plan, request.claims, &request.body)
                .and_then(|()| normalize_mutation_body(&request.plan.entity, &request.body))
            {
                Ok(body) => body,
                Err(error) => {
                    self.record_boundary_audit(request, PreIoAuditKind::Refusal)
                        .await?;
                    return Err(error);
                }
            };
        let request = MutationRequest {
            plan: request.plan,
            idempotency_key: request.idempotency_key,
            claims: request.claims,
            record_id: request.record_id,
            expected_etag: request.expected_etag,
            body: normalized_body,
            response_fields: request.response_fields.clone(),
            representation: request.representation,
            correlation: request.correlation.clone(),
        };
        if let Err(error) = validate_request(&request, &self.expected) {
            self.record_boundary_audit(&request, PreIoAuditKind::Refusal)
                .await?;
            return Err(error);
        }
        let mut attempt = Some(self.begin_boundary_audit(&request).await?);
        let mut retries = 0;
        let result = loop {
            let result = self
                .execute_after_attempt(client, &request, fault, &mut attempt)
                .await;
            if matches!(result, Err(MutationError::MembershipKeyDrift))
                && retries < 2
                && !fault.is_enabled()
            {
                retries += 1;
                continue;
            }
            break result;
        };
        if failure_is_refusal(&result) && !fault.is_enabled() {
            self.record_boundary_audit(&request, PreIoAuditKind::Refusal)
                .await?;
        }
        // The retry distinction belongs to request actions. Ordinary mutations
        // retain their existing public failure for aborted SQL transactions.
        result.map_err(|error| match error {
            MutationError::MembershipKeyDrift
            | MutationError::RetryableConflict
            | MutationError::CommitUnresolved => MutationError::Unavailable,
            other => other,
        })
    }

    async fn execute_batch_guarded(
        &self,
        client: &mut Client,
        request: &BatchMutationRequest<'_>,
        fault: FaultControl,
    ) -> Result<MutationOutcome, MutationError> {
        if !profile_is_keyed(self.audit.profile()) {
            return Err(MutationError::Unavailable);
        }
        let normalized_items = match request
            .items
            .iter()
            .enumerate()
            .try_for_each(|(index, item)| {
                let (_, _, body) = item.request_parts();
                admit_submitted_names(request.plan, request.claims, &body)
                    .map_err(|error| error.in_batch_item(index))
            })
            .and_then(|()| normalize_batch_items(&request.plan.entity, &request.items))
        {
            Ok(items) => items,
            Err(error) => {
                self.record_batch_boundary_audit(request, PreIoAuditKind::Refusal)
                    .await?;
                return Err(error);
            }
        };
        let request = BatchMutationRequest {
            plan: request.plan,
            idempotency_key: request.idempotency_key,
            claims: request.claims,
            items: normalized_items,
            change_context: request.change_context.clone(),
            response_fields: request.response_fields.clone(),
            body_bytes: request.body_bytes,
            correlation: request.correlation.clone(),
            ingestion: request.ingestion,
        };
        if let Err(error) = validate_batch_request(&request, &self.expected) {
            self.record_batch_boundary_audit(&request, PreIoAuditKind::Refusal)
                .await?;
            return Err(error);
        }
        let mut attempt = Some(self.begin_batch_boundary_audit(&request).await?);
        let mut retries = 0;
        let result = loop {
            let result = self
                .execute_batch_after_attempt(client, &request, fault, &mut attempt)
                .await;
            if matches!(result, Err(MutationError::MembershipKeyDrift))
                && retries < 2
                && !fault.is_enabled()
            {
                retries += 1;
                continue;
            }
            break result;
        };
        if failure_is_refusal(&result) && !fault.is_enabled() {
            self.record_batch_boundary_audit(&request, PreIoAuditKind::Refusal)
                .await?;
        }
        result.map_err(|error| match error {
            MutationError::MembershipKeyDrift
            | MutationError::RetryableConflict
            | MutationError::CommitUnresolved => MutationError::Unavailable,
            other => other,
        })
    }

    /// Append the batch's attempt and hold it until its terminal or refusal
    /// entry answers it.
    async fn begin_batch_boundary_audit(
        &self,
        request: &BatchMutationRequest<'_>,
    ) -> Result<AuditRequest, MutationError> {
        Ok(begin_pre_io_audit(
            &self.audit,
            &self.expected,
            request.claims,
            PreIoAudit {
                kind: PreIoAuditKind::Attempt,
                method: request.plan.route.method,
                operation_id: &request.plan.route.id,
                target_record: None,
                refusal_reason: None,
                correlation: &request.correlation,
            },
        )
        .await?)
    }

    /// Append the mutation's attempt and hold it until its terminal or
    /// refusal entry answers it.
    async fn begin_boundary_audit(
        &self,
        request: &MutationRequest<'_>,
    ) -> Result<AuditRequest, MutationError> {
        Ok(begin_pre_io_audit(
            &self.audit,
            &self.expected,
            request.claims,
            PreIoAudit {
                kind: PreIoAuditKind::Attempt,
                method: request.plan.route.method,
                operation_id: &request.plan.route.id,
                target_record: request.record_id,
                refusal_reason: None,
                correlation: &request.correlation,
            },
        )
        .await?)
    }

    async fn record_batch_boundary_audit(
        &self,
        request: &BatchMutationRequest<'_>,
        kind: PreIoAuditKind,
    ) -> Result<(), MutationError> {
        record_pre_io_audit(
            &self.audit,
            &self.expected,
            request.claims,
            PreIoAudit {
                kind,
                method: request.plan.route.method,
                operation_id: &request.plan.route.id,
                target_record: None,
                refusal_reason: None,
                correlation: &request.correlation,
            },
        )
        .await?;
        Ok(())
    }

    async fn record_boundary_audit(
        &self,
        request: &MutationRequest<'_>,
        kind: PreIoAuditKind,
    ) -> Result<(), MutationError> {
        record_pre_io_audit(
            &self.audit,
            &self.expected,
            request.claims,
            PreIoAudit {
                kind,
                method: request.plan.route.method,
                operation_id: &request.plan.route.id,
                target_record: request.record_id,
                refusal_reason: None,
                correlation: &request.correlation,
            },
        )
        .await?;
        Ok(())
    }

    /// `attempt` is the mutation's accepted attempt. It stays with the caller
    /// unless the change commits, when it moves to the terminal entry that
    /// answers it.
    async fn execute_after_attempt(
        &self,
        client: &mut Client,
        request: &MutationRequest<'_>,
        fault: FaultControl,
        attempt: &mut Option<AuditRequest>,
    ) -> Result<MutationOutcome, MutationError> {
        let canonical_request_digest = canonical_request_digest(request)?;
        let binding = resolve_binding(
            self.audit.profile(),
            &self.idempotency,
            &IdempotencyBinding {
                key: request.idempotency_key,
                context: request.claims,
                method: request.plan.route.method,
                route: &request.plan.route.path,
                target_record: request.record_id,
                package_revision: &self.expected.activation_id,
                contract_reference: &request
                    .plan
                    .contract_reference(request.claims.access_profile()),
                response_fields: &request.response_fields,
                canonical_request_digest,
                key_domain: IdempotencyKeyDomain::Caller,
            },
        )?;
        let read_back = deadpool_postgres::Object::pool(client);
        let mut transaction = begin_record_transaction_for_write(
            client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            request.claims,
            !crate::membership::boundaries(&request.plan.entity, request.claims.access_profile())
                .is_empty(),
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
        if let Some(party) = request.claims.acting_for() {
            transaction
                .switch_policy_role(
                    crate::generated_ddl::PolicyRoleKind::Record,
                    request.claims.access_profile(),
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            membership::verify_record_acting_for_held(
                transaction.transaction(),
                &request.plan.entity,
                request.claims.access_profile(),
                party,
            )
            .await?;
            transaction
                .reset_policy_role()
                .await
                .map_err(|_| MutationError::Unavailable)?;
        }
        let timer_staging = begin_record_timer_staging(
            transaction.transaction(),
            std::iter::once(&request.plan.entity),
            &self.expected.activation_id,
            self.idempotency.receipt_retention_days(),
            TimerMutationOrigin::ordinary(),
        )
        .await?;
        let stored = lock_and_load(transaction.transaction(), &binding).await?;
        if let Some(stored) = stored {
            if !matches!(&stored.metadata, StoredResultMetadata::Record { .. }) {
                return Err(MutationError::Unavailable);
            }
            if membership::replay_is_bounded(&request.plan.entity, request.claims) {
                let record_ids = match request.record_id {
                    Some(id) => {
                        vec![Uuid::parse_str(id).map_err(|_| MutationError::InvalidRequest)?]
                    }
                    None => membership::replayed_record_ids(stored.response.body())?,
                };
                membership::recheck_replayed_boundaries(
                    &mut transaction,
                    &request.plan.entity,
                    request.claims,
                    &record_ids,
                )
                .await?;
            }
            // The receipt's own reference is keyed under the activation that
            // committed it. This entry names the active one.
            let replayed_reference = match request.record_id {
                Some(_) => binding.record_reference.clone(),
                None => record_reference(
                    self.audit.profile(),
                    &self.expected.activation_id,
                    &membership::replayed_record_ids(stored.response.body())?
                        .first()
                        .ok_or(MutationError::Unavailable)?
                        .to_string(),
                )?,
            };
            let entry = terminal_entry(
                self.audit.profile(),
                TerminalAudit {
                    context: request.claims.audit_context().cloned(),
                    outcome: TerminalAuditOutcome::Replayed,
                    method: request.plan.route.method,
                    operation_id: request.plan.route.id.clone(),
                    entity_id: Some(request.plan.entity.id.clone()),
                    action_id: None,
                    package_revision: self.expected.activation_id.clone(),
                    selected_access_profile: request.claims.access_profile().to_owned(),
                    purpose_present: request.claims.purpose().is_some(),
                    principal_reference: Some(binding.principal_reference.clone()),
                    record_reference: Some(replayed_reference),
                    record_revision: match &stored.metadata {
                        StoredResultMetadata::Record {
                            record_revision, ..
                        } => Some(*record_revision),
                        StoredResultMetadata::Batch { .. }
                        | StoredResultMetadata::Proposal { .. }
                        | StoredResultMetadata::ImmediateAction { .. }
                        | StoredResultMetadata::Release { .. } => None,
                    },
                    result_count: None,
                    field_set_reference: None,
                    acting_for: request.claims.acting_for(),
                    memberships: Vec::new(),
                    hierarchy_move: None,
                    correlation: request.correlation.clone(),
                },
            )?;
            transaction
                .commit()
                .await
                .map_err(|_| MutationError::CommitUnresolved)?;
            self.audit
                .append(entry)
                .await
                .map_err(|_| MutationError::CommitUnresolved)?;
            return Ok(MutationOutcome {
                response: stored.response,
                replayed: true,
            });
        }

        // Task grants authorize the promoted Action and Proposal operations.
        // Direct record CRUD never derives authority from a lifecycle grant.
        if request.claims.task_grant().is_some() {
            return Err(MutationError::PreconditionFailed);
        }
        transaction
            .switch_policy_role(
                crate::generated_ddl::PolicyRoleKind::Record,
                request.claims.access_profile(),
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let membership = RecordMembership::prepare(
            transaction.transaction(),
            &request.plan.entity,
            request.claims.access_profile(),
            std::iter::once((request.record_id, request.body.clone())),
        )
        .await?;
        fault.fail_at(MutationFaultPoint::BeforeCurrentRow)?;
        let current = apply_current_row(
            &mut transaction,
            request,
            self.audit.profile(),
            &self.expected.activation_id,
            self.field_encryption.as_deref(),
            membership.as_ref(),
        )
        .await?;
        // After the row's own authorisation and foreign keys, before commit:
        // a refusal here rolls the write back, and the earlier answers keep
        // their precedence.
        reference_reach::require_readable_references(
            transaction.transaction(),
            request.plan,
            request.claims,
            &reference_reach::set_references(&request.plan.entity, &request.body)?,
        )
        .await?;
        transaction
            .reset_policy_role()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        stage_record_timer_rows(
            transaction.transaction(),
            timer_staging.as_ref(),
            std::iter::once(RecordTimerStage::new(&request.plan.entity, &current)),
            self.field_encryption.as_deref(),
        )
        .await?;
        let refresh_captures = [external_refresh_capture(&request.plan.entity.id, &current)];
        capture_external_refresh_rows(
            transaction.transaction(),
            &refresh_captures,
            request.plan.external_refresh_enabled,
        )
        .await?;
        let record_reference = match request.record_id {
            Some(_) => binding.record_reference.clone(),
            None => record_reference(
                self.audit.profile(),
                &self.expected.activation_id,
                &current.record_id,
            )?,
        };
        let snapshot = canonical_snapshot(&current.data)?;
        fault.fail_at(MutationFaultPoint::BeforeRevision)?;
        insert_revision(
            transaction.transaction(),
            RevisionInsert {
                entity_id: &request.plan.entity.id,
                record_id: current.record_uuid,
                record_reference: &record_reference,
                record_revision: current.record_revision,
                predecessor_revision: current.predecessor_revision,
                lifecycle: &current.record_lifecycle,
                package_revision: &self.expected.activation_id,
                operation_id: &request.plan.route.id,
                mutation_kind: mutation_kind(request.plan.route.operation),
                principal_reference: &binding.principal_reference,
                request_reference: &binding.request_reference,
                snapshot: &snapshot,
            },
        )
        .await?;
        crate::subject_access_log::record_writes(
            transaction.transaction(),
            &request.plan.entity,
            request.claims.access_profile(),
            request.claims.write_attribution(),
            std::slice::from_ref(&current.record_id),
            &request.plan.route.id,
            &self.expected,
            &request.correlation,
            &self.audit,
        )
        .await
        .map_err(|()| MutationError::Unavailable)?;
        fault.fail_at(MutationFaultPoint::BeforeOutbox)?;
        let trigger = mutation_trigger(request.plan.route.operation);
        let data_schemas = event_data_schemas(
            &request.plan.registry_id,
            &request.plan.entity,
            trigger,
            &request.plan.event_deliveries,
        )?;
        let event_source = self.event_source();
        insert_configured_events(
            transaction.transaction(),
            &request.plan.entity,
            &request.plan.event_deliveries,
            self.event_destinations.as_deref(),
            OutboxMutation {
                trigger,
                application_reference: None,
                entity_id: &request.plan.entity.id,
                record_id: &current.record_id,
                record_reference: &record_reference,
                record_revision: current.record_revision,
                package_revision: &self.expected.activation_id,
                package_digest: &self.expected.package_digest,
                schema_fingerprint: &self.expected.schema_fingerprint,
                before: current.before_data.as_ref(),
                after: (request.plan.route.operation != Operation::Tombstone)
                    .then_some(&current.data),
                payload_retention: self
                    .event_destinations
                    .as_deref()
                    .map_or(Duration::from_secs(7 * 24 * 60 * 60), |destinations| {
                        destinations.payload_retention()
                    }),
                envelope: EnvelopeBinding {
                    source: &event_source,
                    data_schemas: &data_schemas,
                    causation: None,
                },
            },
        )
        .await?;
        let members = [RevisionCommitMember {
            entity_id: &request.plan.entity.id,
            record_id: current.record_uuid,
            record_revision: current.record_revision,
        }];
        let change_context = ChangeContext::attach_acting_for(None, request.claims.acting_for())
            .map_err(|_| MutationError::InvalidRequest)?;
        allocate_revision_commit(
            transaction.transaction(),
            CommitAllocation {
                package_revision: &self.expected.activation_id,
                origin: CommitOrigin::Mutation {
                    actor_reference: &binding.principal_reference,
                    request_reference: &binding.request_reference,
                },
                change_context: change_context.as_ref(),
                members: &members,
            },
        )
        .await?;
        let mut hierarchy_moves = crate::hierarchy::HierarchyMoves::default();
        if request.plan.route.operation == Operation::Patch
            && crate::hierarchy::parent_changed(
                &request.plan.entity,
                current.before_data.as_ref(),
                &current.data,
            )
        {
            hierarchy_moves
                .measure(
                    transaction.transaction(),
                    &request.plan.entity.id,
                    &request.plan.hierarchy_ref_entities,
                    current.record_uuid,
                    request.claims.access_profile(),
                )
                .await
                .map_err(map_database_error)?;
        }
        let held = self.held_response(request, &current, hierarchy_moves.visible.as_ref())?;
        fault.fail_at(MutationFaultPoint::BeforeTerminalAudit)?;
        let entry = terminal_entry(
            self.audit.profile(),
            TerminalAudit {
                context: request.claims.audit_context().cloned(),
                outcome: TerminalAuditOutcome::Committed,
                method: request.plan.route.method,
                operation_id: request.plan.route.id.clone(),
                entity_id: Some(request.plan.entity.id.clone()),
                action_id: None,
                package_revision: self.expected.activation_id.clone(),
                selected_access_profile: request.claims.access_profile().to_owned(),
                purpose_present: request.claims.purpose().is_some(),
                principal_reference: Some(binding.principal_reference.clone()),
                record_reference: Some(record_reference.clone()),
                record_revision: Some(current.record_revision),
                result_count: None,
                field_set_reference: None,
                acting_for: request.claims.acting_for(),
                memberships: membership
                    .as_ref()
                    .map_or_else(Vec::new, RecordMembership::audited_memberships),
                hierarchy_move: hierarchy_moves.audited,
                correlation: request.correlation.clone(),
            },
        )?;
        fault.fail_at(MutationFaultPoint::BeforeIdempotency)?;
        insert_result(
            transaction.transaction(),
            &binding,
            &StoredResultMetadata::Record {
                record_revision: current.record_revision,
                record_reference: record_reference.clone(),
            },
            &held,
        )
        .await?;
        self.observe_native_mutation_checkpoint(match request.plan.route.operation {
            Operation::Create => NativeMutationOperation::Create,
            Operation::Patch => NativeMutationOperation::Patch,
            Operation::Tombstone => NativeMutationOperation::Tombstone,
            _ => return Err(MutationError::Unavailable),
        })
        .await?;
        fault.fail_at(MutationFaultPoint::BeforeCommit)?;
        self.commit_and_answer(
            transaction,
            attempt,
            read_back,
            CommitWitness::stored_result(&binding),
            vec![entry],
        )
        .await?;
        fault.fail_at(MutationFaultPoint::AfterCommitBeforeResponseRelease)?;
        Ok(MutationOutcome {
            response: held,
            replayed: false,
        })
    }

    /// Move an open import run whose authority admits no further chunk to
    /// `blocked`, recording the attempt in the caller's transaction, and
    /// answer the refusal the caller returns with the blocked audit record it
    /// appends once that transaction commits.
    ///
    /// The blocking transition verifies it changed the row: the run row lock
    /// serializes this against every other transition, so a zero-row update
    /// means the run was no longer stored open and belongs to the terminal
    /// answer, not a blocked audit record this request never earned.
    async fn block_ingestion_run(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
        run: &crate::ingestion_store::IngestionRunRecord,
        chunk_index: i64,
        party: Option<&RunParty>,
        correlation: &RequestCorrelation,
    ) -> Result<(IngestionRefusal, Option<Value>), MutationError> {
        let changed = crate::ingestion_store::mark_blocked(transaction, run.run_id)
            .await
            .map_err(|_| MutationError::Unavailable)?;
        if changed == 0 {
            record_attempt(
                transaction,
                run.run_id,
                IngestionAttemptOutcome::RunNotOpen,
                chunk_index,
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
            return Ok((IngestionRefusal::RunNotOpen, None));
        }
        record_attempt(
            transaction,
            run.run_id,
            IngestionAttemptOutcome::ImportAuthorityClosed,
            chunk_index,
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
        let mut audited_run = run.clone();
        audited_run.status = IngestionRunStatus::Blocked;
        audited_run.blocked_reason =
            Some(crate::ingestion_store::IngestionBlockedReason::ImportAuthorityClosed);
        let blocked_record = crate::ingestion_store::run_audit_record(
            "blocked",
            &audited_run,
            &self.expected.package_digest,
            &run.created_principal_reference,
            party,
            Some(&correlation.request_id().to_string()),
        );
        Ok((IngestionRefusal::AuthorityClosed, Some(blocked_record)))
    }

    /// `attempt` is the batch's accepted attempt. It stays with the caller
    /// unless the change commits, when it moves to the terminal entry that
    /// answers it.
    async fn execute_batch_after_attempt(
        &self,
        client: &mut Client,
        request: &BatchMutationRequest<'_>,
        fault: FaultControl,
        attempt: &mut Option<AuditRequest>,
    ) -> Result<MutationOutcome, MutationError> {
        let canonical_request_digest = canonical_batch_request_digest(request)?;
        let binding = resolve_binding(
            self.audit.profile(),
            &self.idempotency,
            &IdempotencyBinding {
                key: request.idempotency_key,
                context: request.claims,
                method: request.plan.route.method,
                route: &request.plan.route.path,
                target_record: None,
                package_revision: &self.expected.activation_id,
                contract_reference: &request
                    .plan
                    .contract_reference(request.claims.access_profile()),
                response_fields: &request.response_fields,
                canonical_request_digest,
                // A durable-run chunk drives this same batch plan under a
                // server-derived key, which must resolve in its own domain so
                // the ordinary route a caller reaches cannot occupy it.
                key_domain: if request.ingestion.is_some() {
                    IdempotencyKeyDomain::IngestionChunk
                } else {
                    IdempotencyKeyDomain::Caller
                },
            },
        )?;
        let read_back = deadpool_postgres::Object::pool(client);
        let mut transaction = begin_record_transaction_for_write(
            client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            request.claims,
            !crate::membership::boundaries(&request.plan.entity, request.claims.access_profile())
                .is_empty(),
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
        if let Some(party) = request.claims.acting_for() {
            transaction
                .switch_policy_role(
                    crate::generated_ddl::PolicyRoleKind::Record,
                    request.claims.access_profile(),
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            membership::verify_record_acting_for_held(
                transaction.transaction(),
                &request.plan.entity,
                request.claims.access_profile(),
                party,
            )
            .await?;
            transaction
                .reset_policy_role()
                .await
                .map_err(|_| MutationError::Unavailable)?;
        }
        // Participating writers acquire timer control immediately after the
        // registry activation lock, before ingestion-run/import parents or
        // any Record row. Exact receipt/idempotency replay still takes this
        // cheap shared lock but returns without staging; timer-free entities
        // return `None` and do no timer-control work.
        let timer_staging = begin_record_timer_staging(
            transaction.transaction(),
            std::iter::once(&request.plan.entity),
            &self.expected.activation_id,
            self.idempotency.receipt_retention_days(),
            TimerMutationOrigin::ordinary(),
        )
        .await?;
        // A durable ingestion-run chunk executes under the run row lock this
        // transaction already holds: the checkpoint decides replay, the bound
        // digest refuses divergent bytes, and an activation that changed a rule
        // of the run already blocked it, so no remaining source byte is read
        // under another rule.
        let mut ingestion_run = None;
        let mut ingestion_party = None;
        if let Some(chunk_binding) = request.ingestion {
            ingestion_party =
                RunParty::from_claims(&self.audit, &self.expected.activation_id, request.claims)
                    .map_err(|_| MutationError::Unavailable)?;
            if !chunk_binding.shape_is_valid() {
                return Err(MutationError::InvalidRequest);
            }
            let run =
                crate::ingestion_store::lock_run(transaction.transaction(), chunk_binding.run_id)
                    .await
                    .map_err(|_| MutationError::Unavailable)?
                    .ok_or(MutationError::InvalidRequest)?;
            if chunk_binding.chunk_index < run.next_chunk_index {
                // The checkpoint already covers this chunk: an exact replay
                // returns the stored receipt without any further mutation,
                // and anything else is refused without moving the checkpoint.
                // This precedes the binding check, so a committed chunk
                // replays in any run status, including blocked.
                let stored = crate::ingestion_store::load_chunk(
                    transaction.transaction(),
                    chunk_binding.run_id,
                    chunk_binding.chunk_index,
                )
                .await
                .map_err(|_| MutationError::Unavailable)?
                .ok_or(MutationError::Unavailable)?;
                let replayed = stored.chunk_digest == chunk_binding.chunk_digest
                    && stored.prefix_digest == chunk_binding.prefix_digest;
                // A replay that still holds its receipt releases the retained
                // batch answer a second time, so it owes the audit log a
                // disclosure record, appended after this transaction commits
                // and before the receipt leaves: the accepted append gates the
                // release, and an unkeyed process answers an outage instead
                // of releasing unaudited. Refusals and erased receipts below
                // release nothing and need no record.
                let releasing = replayed && !stored.erased && stored.receipt.is_some();
                if releasing && !crate::audit::profile_is_keyed(self.audit.profile()) {
                    return Err(MutationError::Unavailable);
                }
                record_attempt(
                    transaction.transaction(),
                    chunk_binding.run_id,
                    if replayed {
                        IngestionAttemptOutcome::Replayed
                    } else {
                        IngestionAttemptOutcome::ChunkMismatch
                    },
                    chunk_binding.chunk_index,
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
                let disclosure_record = releasing.then(|| {
                    crate::ingestion_store::receipt_disclosure_record(
                        &run,
                        chunk_binding.chunk_index,
                        &run.created_principal_reference,
                        ingestion_party.as_ref(),
                        Some(&request.correlation.request_id().to_string()),
                    )
                });
                transaction
                    .commit()
                    .await
                    .map_err(|_| MutationError::Unavailable)?;
                if let Some(record) = disclosure_record {
                    crate::ingestion_store::append_run_audit(&self.audit, record)
                        .await
                        .map_err(|_| MutationError::Unavailable)?;
                }
                if !replayed {
                    return Err(MutationError::IngestionRefusal(
                        IngestionRefusal::ChunkMismatch,
                    ));
                }
                if stored.erased && stored.receipt.is_some() {
                    // Erasure and the receipt bytes must agree; a row holding
                    // both is corruption an operator must see, not a replay.
                    return Err(MutationError::Unavailable);
                }
                let Some(receipt) = stored.receipt else {
                    // The exact chunk did commit; its receipt was erased under
                    // the record-history erasure contract and cannot return.
                    return Err(MutationError::IngestionRefusal(
                        IngestionRefusal::ReceiptErased,
                    ));
                };
                let body: Value =
                    serde_json::from_slice(&receipt).map_err(|_| MutationError::Unavailable)?;
                let held = HeldResponse::from_json(
                    200,
                    &body,
                    BTreeMap::from([(
                        PermittedResponseHeader::ContentType,
                        b"application/json".to_vec(),
                    )]),
                )?;
                return Ok(MutationOutcome {
                    response: held,
                    replayed: true,
                });
            }
            // An `import` run commits a chunk only while the authority it
            // consumes is open, unexpired, and has room for the chunk. The authority row lock taken here
            // is held to the chunk commit, which counts the chunk against it,
            // so a concurrent close waits for this chunk and stops the next.
            // A run no longer stored open is answered by the window check
            // below and consumes nothing.
            if let Some(authority_id) = run
                .import_authority_id
                .filter(|_| run.status == IngestionRunStatus::Open)
            {
                let chunk_items =
                    i64::try_from(request.items.len()).map_err(|_| MutationError::Unavailable)?;
                let mut authority_records = Vec::new();
                let admitted = crate::import_authority::admit_chunk(
                    transaction.transaction(),
                    &mut authority_records,
                    &self.expected.activation_id,
                    authority_id,
                    chunk_items,
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
                if !admitted {
                    let (refusal, blocked_record) = self
                        .block_ingestion_run(
                            transaction.transaction(),
                            &run,
                            chunk_binding.chunk_index,
                            ingestion_party.as_ref(),
                            &request.correlation,
                        )
                        .await?;
                    // The authority transition and the blocked marking must
                    // outlive the refusal, and their audit entries are
                    // appended once that commit holds.
                    transaction
                        .commit()
                        .await
                        .map_err(|_| MutationError::Unavailable)?;
                    crate::import_authority::append_transitions(&self.audit, authority_records)
                        .await
                        .map_err(|_| MutationError::Unavailable)?;
                    if let Some(record) = blocked_record {
                        crate::ingestion_store::append_run_audit(&self.audit, record)
                            .await
                            .map_err(|_| MutationError::Unavailable)?;
                    }
                    return Err(MutationError::IngestionRefusal(refusal));
                }
            }
            let announced_items =
                i64::try_from(request.items.len()).map_err(|_| MutationError::Unavailable)?;
            let announced_operation = match run.operation.as_str() {
                "create" => Operation::Create,
                "patch" => Operation::Patch,
                // Storage admits only create and patch operations, so an
                // unmappable value is corruption an operator must see.
                _ => return Err(MutationError::Unavailable),
            };
            // The terminal chunk closes the run, so it must satisfy the
            // announced totals exactly and bind the whole-input digest its
            // prefix digest equals on the last chunk. The chunk digest itself
            // was already verified against the submitted items at the ingestion
            // boundary, before field-id normalization, so it is not re-derived
            // here: these items are the normalized form of the same bytes.
            let terminal_chunk = chunk_binding.chunk_index + 1 == run.chunk_count;
            let not_open = run.status != IngestionRunStatus::Open;
            // The remaining budget must stay completable: after this chunk
            // commits, every remaining chunk needs at least one item and at
            // most maximum_items, so the run can always be driven to its
            // announced total. A chunk that strands the run in either
            // direction refuses here, beside the other window checks.
            let committed_after = run.committed_items.saturating_add(announced_items);
            let remaining_items = run.item_count.saturating_sub(committed_after);
            let remaining_chunks = run.chunk_count - (chunk_binding.chunk_index + 1);
            if not_open
                || chunk_binding.chunk_index != run.next_chunk_index
                || chunk_binding.chunk_index >= run.chunk_count
                || announced_items != chunk_binding.item_count
                || announced_items > run.maximum_items
                || run.committed_items + announced_items > run.item_count
                || remaining_items < remaining_chunks
                || remaining_items > remaining_chunks.saturating_mul(run.maximum_items)
                || (terminal_chunk && run.committed_items + announced_items != run.item_count)
                || (terminal_chunk && chunk_binding.prefix_digest != run.input_digest)
                || request
                    .items
                    .iter()
                    .any(|item| item.operation() != announced_operation)
            {
                record_attempt(
                    transaction.transaction(),
                    chunk_binding.run_id,
                    if not_open {
                        IngestionAttemptOutcome::RunNotOpen
                    } else {
                        IngestionAttemptOutcome::ChunkMismatch
                    },
                    chunk_binding.chunk_index,
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
                transaction
                    .commit()
                    .await
                    .map_err(|_| MutationError::Unavailable)?;
                return Err(MutationError::IngestionRefusal(if not_open {
                    IngestionRefusal::RunNotOpen
                } else {
                    IngestionRefusal::ChunkMismatch
                }));
            }
            ingestion_run = Some(run);
        }

        if let Some(stored) = lock_and_load(transaction.transaction(), &binding).await? {
            // An ingestion-bound request cannot reach this branch with a
            // stored result: the chunk's stored result is written in the same
            // transaction that advances the checkpoint, so a stored result
            // implies the checkpoint covers the chunk and the row-lock replay
            // branch above has already returned, while the server-derived
            // IngestionChunk key domain keeps a caller from preseeding this
            // key through the ordinary batch route. The chunk arm below is
            // the shared-shape guard, not a reachable release path.
            let StoredResultMetadata::Batch { result_count } = stored.metadata else {
                return Err(MutationError::Unavailable);
            };
            if membership::replay_is_bounded(&request.plan.entity, request.claims) {
                membership::recheck_replayed_boundaries(
                    &mut transaction,
                    &request.plan.entity,
                    request.claims,
                    &membership::replayed_record_ids(stored.response.body())?,
                )
                .await?;
            }
            let entry = terminal_entry(
                self.audit.profile(),
                TerminalAudit {
                    context: request.claims.audit_context().cloned(),
                    outcome: TerminalAuditOutcome::Replayed,
                    method: request.plan.route.method,
                    operation_id: request.plan.route.id.clone(),
                    entity_id: Some(request.plan.entity.id.clone()),
                    action_id: None,
                    package_revision: self.expected.activation_id.clone(),
                    selected_access_profile: request.claims.access_profile().to_owned(),
                    purpose_present: request.claims.purpose().is_some(),
                    principal_reference: Some(binding.principal_reference.clone()),
                    record_reference: None,
                    record_revision: None,
                    result_count: Some(usize::from(result_count)),
                    field_set_reference: None,
                    acting_for: request.claims.acting_for(),
                    memberships: Vec::new(),
                    hierarchy_move: None,
                    correlation: request.correlation.clone(),
                },
            )?;
            if let (Some(chunk_binding), Some(run)) = (request.ingestion, ingestion_run.as_ref()) {
                // An idempotent replay under a run still owes the checkpoint
                // its row, so the receipt and the checkpoint cannot diverge
                // even on this path.
                crate::ingestion_store::commit_chunk(
                    transaction.transaction(),
                    &IngestionChunkCommit {
                        run_id: chunk_binding.run_id,
                        chunk_index: chunk_binding.chunk_index,
                        chunk_digest: chunk_binding.chunk_digest.clone(),
                        prefix_digest: chunk_binding.prefix_digest.clone(),
                        item_count: chunk_binding.item_count,
                        end_item: run.committed_items + chunk_binding.item_count,
                        receipt: stored.response.body().to_vec(),
                        receipt_field_bindings: crate::ingestion_store::receipt_field_bindings(
                            &request.plan.entity,
                            stored.response.body(),
                        )
                        .ok_or(MutationError::Unavailable)?,
                    },
                    IngestionAttemptOutcome::Replayed,
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            }
            transaction
                .commit()
                .await
                .map_err(|_| MutationError::CommitUnresolved)?;
            self.audit
                .append(entry)
                .await
                .map_err(|_| MutationError::CommitUnresolved)?;
            return Ok(MutationOutcome {
                response: stored.response,
                replayed: true,
            });
        }

        transaction
            .switch_policy_role(
                crate::generated_ddl::PolicyRoleKind::Record,
                request.claims.access_profile(),
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let mut membership = RecordMembership::prepare(
            transaction.transaction(),
            &request.plan.entity,
            request.claims.access_profile(),
            request.items.iter().map(|item| {
                let (id, _, body) = item.request_parts();
                (id, body)
            }),
        )
        .await?;
        prelock_batch_current_rows(transaction.transaction(), request, membership.as_ref()).await?;
        transaction
            .reset_policy_role()
            .await
            .map_err(|_| MutationError::Unavailable)?;

        set_temporal_exclusion_constraints(
            transaction.transaction(),
            &request.plan.entity,
            &request.plan.temporal_exclusion_constraints,
            ConstraintTiming::Deferred,
        )
        .await?;
        let mut held_items = Vec::with_capacity(request.items.len());
        let mut hierarchy_moves = crate::hierarchy::HierarchyMoves::default();
        let mut commit_members = Vec::with_capacity(request.items.len());
        let mut timer_rows = Vec::with_capacity(request.items.len());
        for (item_index, item) in request.items.iter().enumerate() {
            let item_plan = request
                .plan
                .batch_item(item.operation(), request.claims.access_profile())?;
            let (record_id, expected_etag, body) = item.request_parts();
            let item_request = MutationRequest {
                plan: &item_plan,
                idempotency_key: request.idempotency_key,
                claims: request.claims,
                record_id,
                expected_etag,
                body,
                response_fields: request.response_fields.clone(),
                representation: RecordRepresentation::Json,
                correlation: request.correlation.clone(),
            };
            fault.fail_at(MutationFaultPoint::BeforeCurrentRow)?;
            transaction
                .switch_policy_role(
                    crate::generated_ddl::PolicyRoleKind::Record,
                    request.claims.access_profile(),
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            let current = apply_current_row(
                &mut transaction,
                &item_request,
                self.audit.profile(),
                &self.expected.activation_id,
                self.field_encryption.as_deref(),
                membership.as_ref(),
            )
            .await?;
            // At this item, as for a single write: a missing or tombstoned
            // reference fails at this item's row, so an unreadable one must
            // fail here too, before any later item can answer instead.
            reference_reach::require_readable_references(
                transaction.transaction(),
                request.plan,
                request.claims,
                &reference_reach::set_references(&request.plan.entity, &item_request.body)?,
            )
            .await?;
            transaction
                .reset_policy_role()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            if let Some(membership) = &mut membership {
                membership.record_batch_write(&current);
            }
            let record_reference = record_reference(
                self.audit.profile(),
                &self.expected.activation_id,
                &current.record_id,
            )?;
            let snapshot = canonical_snapshot(&current.data)?;
            fault.fail_at(MutationFaultPoint::BeforeRevision)?;
            insert_revision(
                transaction.transaction(),
                RevisionInsert {
                    entity_id: &item_plan.entity.id,
                    record_id: current.record_uuid,
                    record_reference: &record_reference,
                    record_revision: current.record_revision,
                    predecessor_revision: current.predecessor_revision,
                    lifecycle: &current.record_lifecycle,
                    package_revision: &self.expected.activation_id,
                    operation_id: &item_plan.route.id,
                    mutation_kind: mutation_kind(item_plan.route.operation),
                    principal_reference: &binding.principal_reference,
                    request_reference: &binding.request_reference,
                    snapshot: &snapshot,
                },
            )
            .await?;
            fault.fail_at(MutationFaultPoint::BeforeOutbox)?;
            let trigger = mutation_trigger(item_plan.route.operation);
            let data_schemas = event_data_schemas(
                &item_plan.registry_id,
                &item_plan.entity,
                trigger,
                &item_plan.event_deliveries,
            )?;
            let event_source = self.event_source();
            insert_configured_events(
                transaction.transaction(),
                &item_plan.entity,
                &item_plan.event_deliveries,
                self.event_destinations.as_deref(),
                OutboxMutation {
                    trigger,
                    application_reference: None,
                    entity_id: &item_plan.entity.id,
                    record_id: &current.record_id,
                    record_reference: &record_reference,
                    record_revision: current.record_revision,
                    package_revision: &self.expected.activation_id,
                    package_digest: &self.expected.package_digest,
                    schema_fingerprint: &self.expected.schema_fingerprint,
                    before: current.before_data.as_ref(),
                    after: Some(&current.data),
                    payload_retention: self
                        .event_destinations
                        .as_deref()
                        .map_or(Duration::from_secs(7 * 24 * 60 * 60), |destinations| {
                            destinations.payload_retention()
                        }),
                    envelope: EnvelopeBinding {
                        source: &event_source,
                        data_schemas: &data_schemas,
                        causation: None,
                    },
                },
            )
            .await?;
            let mut held_item = self.batch_item_response(request, item, &current)?;
            if item_plan.route.operation == Operation::Patch
                && crate::hierarchy::parent_changed(
                    &request.plan.entity,
                    current.before_data.as_ref(),
                    &current.data,
                )
            {
                let visible = hierarchy_moves
                    .measure(
                        transaction.transaction(),
                        &request.plan.entity.id,
                        &item_plan.hierarchy_ref_entities,
                        current.record_uuid,
                        request.claims.access_profile(),
                    )
                    .await
                    .map_err(map_database_error)?;
                held_item["hierarchyMove"] =
                    serde_json::to_value(visible).map_err(|_| MutationError::Unavailable)?;
            }
            held_items.push(held_item);
            commit_members.push(RevisionCommitMember {
                entity_id: &request.plan.entity.id,
                record_id: current.record_uuid,
                record_revision: current.record_revision,
            });
            timer_rows.push(current);
            #[cfg(feature = "postgres-test")]
            if item_index == 0 {
                fault.fail_at(MutationFaultPoint::AfterFirstBatchItem)?;
            }
            #[cfg(not(feature = "postgres-test"))]
            let _ = item_index;
        }
        // Each item is its own entry, under the Batch operation the caller sent.
        let written = timer_rows
            .iter()
            .map(|current| current.record_id.clone())
            .collect::<Vec<_>>();
        crate::subject_access_log::record_writes(
            transaction.transaction(),
            &request.plan.entity,
            request.claims.access_profile(),
            request.claims.write_attribution(),
            &written,
            &request.plan.route.id,
            &self.expected,
            &request.correlation,
            &self.audit,
        )
        .await
        .map_err(|()| MutationError::Unavailable)?;
        set_temporal_exclusion_constraints(
            transaction.transaction(),
            &request.plan.entity,
            &request.plan.temporal_exclusion_constraints,
            ConstraintTiming::Immediate,
        )
        .await?;
        stage_record_timer_rows(
            transaction.transaction(),
            timer_staging.as_ref(),
            timer_rows
                .iter()
                .map(|current| RecordTimerStage::new(&request.plan.entity, current)),
            self.field_encryption.as_deref(),
        )
        .await?;
        let refresh_captures = timer_rows
            .iter()
            .map(|current| external_refresh_capture(&request.plan.entity.id, current))
            .collect::<Vec<_>>();
        capture_external_refresh_rows(
            transaction.transaction(),
            &refresh_captures,
            request.plan.external_refresh_enabled,
        )
        .await?;
        let result_count =
            u16::try_from(held_items.len()).map_err(|_| MutationError::Unavailable)?;
        let change_context = ChangeContext::attach_acting_for(
            request.change_context.as_ref(),
            request.claims.acting_for(),
        )
        .map_err(|_| MutationError::InvalidRequest)?;
        let committed = allocate_revision_commit(
            transaction.transaction(),
            CommitAllocation {
                package_revision: &self.expected.activation_id,
                origin: CommitOrigin::Mutation {
                    actor_reference: &binding.principal_reference,
                    request_reference: &binding.request_reference,
                },
                change_context: change_context.as_ref(),
                members: &commit_members,
            },
        )
        .await?;
        let held = HeldResponse::from_json(
            200,
            &json!({"snapshot": committed.reference.to_string(), "results": held_items}),
            BTreeMap::from([(
                PermittedResponseHeader::ContentType,
                b"application/json".to_vec(),
            )]),
        )?;
        fault.fail_at(MutationFaultPoint::BeforeTerminalAudit)?;
        let entry = batch_terminal_entry(
            self.audit.profile(),
            TerminalAudit {
                context: request.claims.audit_context().cloned(),
                outcome: TerminalAuditOutcome::Committed,
                method: request.plan.route.method,
                operation_id: request.plan.route.id.clone(),
                entity_id: Some(request.plan.entity.id.clone()),
                action_id: None,
                package_revision: self.expected.activation_id.clone(),
                selected_access_profile: request.claims.access_profile().to_owned(),
                purpose_present: request.claims.purpose().is_some(),
                principal_reference: Some(binding.principal_reference.clone()),
                record_reference: None,
                record_revision: None,
                result_count: Some(usize::from(result_count)),
                field_set_reference: None,
                acting_for: request.claims.acting_for(),
                memberships: membership
                    .as_ref()
                    .map_or_else(Vec::new, RecordMembership::audited_memberships),
                hierarchy_move: hierarchy_moves.audited,
                correlation: request.correlation.clone(),
            },
            &binding.request_reference,
        )?;
        fault.fail_at(MutationFaultPoint::BeforeIdempotency)?;
        insert_result(
            transaction.transaction(),
            &binding,
            &StoredResultMetadata::Batch { result_count },
            &held,
        )
        .await?;
        let mut run_record = None;
        let mut authority_records = Vec::new();
        if let (Some(chunk_binding), Some(run)) = (request.ingestion, ingestion_run.as_ref()) {
            // The chunk receipt, its record links, and the checkpoint advance
            // join the mutation transaction itself, so the committed prefix
            // and the mutated rows can never disagree.
            crate::ingestion_store::commit_chunk(
                transaction.transaction(),
                &IngestionChunkCommit {
                    run_id: chunk_binding.run_id,
                    chunk_index: chunk_binding.chunk_index,
                    chunk_digest: chunk_binding.chunk_digest.clone(),
                    prefix_digest: chunk_binding.prefix_digest.clone(),
                    item_count: chunk_binding.item_count,
                    end_item: run.committed_items + chunk_binding.item_count,
                    receipt: held.body().to_vec(),
                    receipt_field_bindings: crate::ingestion_store::receipt_field_bindings(
                        &request.plan.entity,
                        held.body(),
                    )
                    .ok_or(MutationError::Unavailable)?,
                },
                IngestionAttemptOutcome::Committed,
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
            if let Some(authority_id) = run.import_authority_id {
                crate::import_authority::consume(
                    transaction.transaction(),
                    &mut authority_records,
                    &self.expected.activation_id,
                    authority_id,
                    chunk_binding.item_count,
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            }
            let mut audited_run = run.clone();
            audited_run.committed_items += chunk_binding.item_count;
            audited_run.next_chunk_index = chunk_binding.chunk_index + 1;
            if audited_run.next_chunk_index == run.chunk_count {
                audited_run.status = IngestionRunStatus::Complete;
            }
            run_record = Some(crate::ingestion_store::run_audit_record(
                "committed",
                &audited_run,
                &self.expected.package_digest,
                &chunk_binding.created_principal_reference,
                ingestion_party.as_ref(),
                Some(&request.correlation.request_id().to_string()),
            ));
        }
        self.observe_native_mutation_checkpoint(if request.ingestion.is_some() {
            NativeMutationOperation::Ingestion
        } else {
            NativeMutationOperation::Batch
        })
        .await?;
        // The terminal entry answers the attempt, then the authority
        // transitions and the run record follow under their own correlations.
        let mut entries = vec![entry];
        entries.extend(
            crate::import_authority::transition_entries(authority_records)
                .map_err(|_| MutationError::Unavailable)?,
        );
        if let Some(record) = run_record {
            entries.push(
                crate::ingestion_store::run_audit_entry(record)
                    .map_err(|_| MutationError::Unavailable)?,
            );
        }
        fault.fail_at(MutationFaultPoint::BeforeCommit)?;
        self.commit_and_answer(
            transaction,
            attempt,
            read_back,
            CommitWitness::stored_result(&binding),
            entries,
        )
        .await?;
        fault.fail_at(MutationFaultPoint::AfterCommitBeforeResponseRelease)?;
        Ok(MutationOutcome {
            response: held,
            replayed: false,
        })
    }

    fn batch_item_response(
        &self,
        request: &BatchMutationRequest<'_>,
        item: &BatchMutationItem,
        current: &CurrentRow,
    ) -> Result<Value, MutationError> {
        let data = response_data(
            &request.plan.entity,
            &current.data,
            &request.response_fields,
            request.claims.access_profile(),
        )?;
        // The Record profile checks nested contexts in the emitted value.
        // Validate readable encrypted structured values before commit while
        // keeping the held Record itself sealed.
        for field in &request.plan.entity.stored_fields {
            let field = &field.logical;
            if field.encryption.is_none()
                || !matches!(field.field_type, FieldTypeSource::Structured { .. })
            {
                continue;
            }
            let Some(member) = data.get(&field.api_name).filter(|member| !member.is_null()) else {
                continue;
            };
            let service = self
                .field_encryption()
                .ok_or(MutationError::FieldEncryptionUnavailable)?;
            let opened = crate::field_encryption::open_member_value(
                service,
                &request.plan.entity.id,
                &field.id,
                &current.record_id,
                &field.field_type,
                member,
            )
            .map_err(|_| MutationError::FieldEncryptionUnavailable)?;
            if opened
                .as_ref()
                .is_some_and(record_profile::contains_inline_context)
            {
                return Err(MutationError::Unavailable);
            }
        }
        let record = record_profile::record_member(
            current.record_id.clone(),
            current.record_revision.to_string(),
            data,
            Map::new(),
        )
        .map_err(|_| MutationError::Unavailable)?;
        let etag = strong_record_etag(
            self.audit.profile(),
            request.claims,
            &self.expected.activation_id,
            &current.record_id,
            current.record_revision,
            &request.response_fields,
        )?;
        Ok(json!({
            "operation": match item {
                BatchMutationItem::Create(_) => "create",
                BatchMutationItem::Patch { .. } => "patch",
            },
            "record": record,
            "etag": etag,
        }))
    }

    fn held_response(
        &self,
        request: &MutationRequest<'_>,
        current: &CurrentRow,
        hierarchy_move: Option<&crate::hierarchy::HierarchyMoveAnswer>,
    ) -> Result<HeldResponse, MutationError> {
        let data = response_data(
            &request.plan.entity,
            &current.data,
            &request.response_fields,
            request.claims.access_profile(),
        )?;
        let member = record_profile::record_member(
            current.record_id.clone(),
            current.record_revision.to_string(),
            data,
            Map::new(),
        )
        .map_err(|_| MutationError::Unavailable)?;
        let mut body = record_profile::single_response(
            &request.plan.registry_id,
            &request.plan.entity,
            member,
            request.representation,
        )
        .map_err(|_| MutationError::Unavailable)?;
        if let (Some(summary), Some(object)) = (hierarchy_move, body.as_object_mut()) {
            object.insert(
                "hierarchyMove".to_owned(),
                serde_json::to_value(summary).map_err(|_| MutationError::Unavailable)?,
            );
        }
        let etag = strong_record_etag_for_representation(
            self.audit.profile(),
            request.claims,
            &self.expected.activation_id,
            &current.record_id,
            current.record_revision,
            &request.response_fields,
            request.representation,
        )?;
        let mut headers = BTreeMap::from([
            (
                PermittedResponseHeader::ContentType,
                request.representation.content_type().as_bytes().to_vec(),
            ),
            (PermittedResponseHeader::Etag, etag.into_bytes()),
            (
                PermittedResponseHeader::Link,
                record_profile::link_header_value(&request.plan.entity, "")
                    .map_err(|_| MutationError::Unavailable)?
                    .into_bytes(),
            ),
        ]);
        let status = match request.plan.route.operation {
            Operation::Create => {
                headers.insert(
                    PermittedResponseHeader::Location,
                    format!(
                        "{}/{}",
                        request.plan.route.path.trim_end_matches('/'),
                        current.record_id
                    )
                    .into_bytes(),
                );
                201
            }
            Operation::Patch => 200,
            Operation::Tombstone => 200,
            _ => return Err(MutationError::InvalidRequest),
        };
        HeldResponse::from_json(status, &body, headers).map_err(MutationError::from)
    }
}

pub(crate) fn strong_record_etag(
    profile: &AuditProfile,
    claims: &ClaimContext,
    package_revision: &str,
    record_id: &str,
    record_revision: i64,
    response_fields: &BTreeSet<String>,
) -> Result<String, MutationError> {
    strong_record_etag_for_representation(
        profile,
        claims,
        package_revision,
        record_id,
        record_revision,
        response_fields,
        RecordRepresentation::Json,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn strong_record_etag_for_representation(
    profile: &AuditProfile,
    claims: &ClaimContext,
    package_revision: &str,
    record_id: &str,
    record_revision: i64,
    response_fields: &BTreeSet<String>,
    representation: RecordRepresentation,
) -> Result<String, MutationError> {
    let key_hasher = profile.key_hasher();
    let principal_reference = claims
        .principal()
        .map(|principal| {
            crate::audit::principal_pseudonym(
                &key_hasher,
                package_revision,
                principal,
                claims.caller_issuer(),
            )
        })
        .transpose()
        .map_err(|_| MutationError::Unavailable)?;
    let row_boundaries = claims
        .row_boundaries()
        .iter()
        .map(|boundary| {
            let reference_context = format!(
                "{package_revision}:{}:{}",
                boundary.field(),
                boundary.operator().as_str()
            );
            let value_references = boundary
                .values()
                .into_iter()
                .map(|value| {
                    key_hasher.audit_reference_hash(
                        "breg-row-boundary-value-v1",
                        &reference_context,
                        value,
                    )
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| MutationError::Unavailable)?;
            Ok(json!({
                "field": boundary.field(),
                "operator": boundary.operator().as_str(),
                "valueReferences": value_references,
            }))
        })
        .collect::<Result<Vec<_>, MutationError>>()?;
    let authorization_context = json!({
        "entityId": claims.entity_id(),
        "principalReference": principal_reference,
        "selectedAccessProfile": claims.access_profile(),
        "verifiedPurpose": claims.purpose(),
        "rowBoundaries": row_boundaries,
    });
    let etag_input = json!({
        "authorizationContext": authorization_context,
        "packageRevision": package_revision,
        "recordId": record_id,
        "recordRevision": record_revision,
        "responseFields": response_fields,
        "responseRepresentation": representation.content_type(),
    });
    let etag_input = canonicalize_json(&etag_input).map_err(|_| MutationError::InvalidRequest)?;
    let etag_input = std::str::from_utf8(&etag_input).map_err(|_| MutationError::InvalidRequest)?;
    let digest = profile
        .key_hasher()
        .audit_reference_hash("breg-response-etag-v1", package_revision, etag_input)
        .map_err(|_| MutationError::Unavailable)?;
    Ok(format!("\"breg-{digest}\""))
}

/// A Proposal field commit guard that refused, with the frozen inputs it was
/// evaluated against so HTTP can re-check it against a disclosed re-read. It
/// carries no stored Record value, and its `Debug` form omits the inputs.
#[derive(Clone, Eq, PartialEq)]
pub struct ProposalGuardFailure {
    pub(crate) record_id: Uuid,
    pub(crate) guard: crate::model::CompiledCommitGuard,
    pub(crate) input: Map<String, Value>,
    pub(crate) evaluated_at: time::OffsetDateTime,
}

impl std::fmt::Debug for ProposalGuardFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProposalGuardFailure")
            .field("record_id", &self.record_id)
            .field("guard", &self.guard)
            .field("evaluated_at", &self.evaluated_at)
            .finish_non_exhaustive()
    }
}

/// Only an explicit Retry can extend the frozen automatic budget. The job
/// can have one unspent extra attempt while queued, or if cancelled before
/// claim. Claiming it consumes the entire extension.
pub(crate) fn application_budget_matches(
    frozen: u16,
    state: &str,
    attempts: i32,
    maximum: i32,
) -> bool {
    let frozen = i32::from(frozen);
    (frozen..=1000).contains(&maximum)
        && (0..=maximum).contains(&attempts)
        && (maximum == frozen
            || maximum == attempts
            || matches!(state, "queued" | "cancelled") && maximum == attempts + 1)
}

/// The stored block of a submission whose review authority ended the review
/// without a decision and without BReg asking for it. The party revises and
/// submits again, which opens a new review.
pub(crate) const REVIEW_ENDED_BLOCK: &str = "review-ended";

/// Party recovery for a refusal after admission of an exact frozen application.
/// Only facts about the frozen data block the Proposal. A write outside the
/// applying caller's row boundary is a fact about that caller: it refuses the
/// call and records nothing, so a caller whose boundary covers the result can
/// still Apply.
#[derive(Clone, Copy)]
pub(crate) enum ApplicationRefusal {
    Outside,
    Transfer,
    Rebase,
    Revise,
}

impl ApplicationRefusal {
    pub(crate) const ALL: [Self; 4] = [Self::Outside, Self::Transfer, Self::Rebase, Self::Revise];

    /// The refusals Retry cannot cure. Apply, manual or automatic, blocks the
    /// Proposal with the matching code; an outage, an expired lease and every
    /// error not named here leave it unblocked. The automatic worker also
    /// blocks for an Evidence answer no retry can change.
    pub(crate) fn for_error(error: &MutationError) -> Option<Self> {
        match error {
            MutationError::ProposalTargetChanged | MutationError::ProposalGuardFailed(_) => {
                Some(Self::Rebase)
            }
            MutationError::ProposalUniqueConflict => Some(Self::Revise),
            MutationError::ActingForTargetOutsideParty => Some(Self::Outside),
            MutationError::ActingForTransferRefused => Some(Self::Transfer),
            _ => None,
        }
    }

    pub(crate) fn from_storage(reason: &str) -> Option<Self> {
        match reason {
            "application-rebase" => Some(Self::Rebase),
            "application-refused" => Some(Self::Revise),
            "target-outside-party" => Some(Self::Outside),
            "transfer-refused" => Some(Self::Transfer),
            _ => None,
        }
    }

    fn status(self) -> (&'static str, &'static str) {
        match self {
            Self::Rebase => ("application-refused", "rebase"),
            Self::Revise => ("application-refused", "revise"),
            Self::Outside | Self::Transfer => (self.storage_code(), "cancel"),
        }
    }

    fn party_error(self) -> Option<MutationError> {
        match self {
            Self::Outside => Some(MutationError::ActingForTargetOutsideParty),
            Self::Transfer => Some(MutationError::ActingForTransferRefused),
            Self::Rebase | Self::Revise => None,
        }
    }

    pub(crate) fn storage_code(self) -> &'static str {
        match self {
            Self::Outside => "target-outside-party",
            Self::Transfer => "transfer-refused",
            Self::Rebase => "application-rebase",
            Self::Revise => "application-refused",
        }
    }
}

/// Recovery is independent of the public problem. In particular, a provider
/// with no fact and a failed predicate both require revision, but only the
/// predicate is a public precondition failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceFailure {
    Dependency(EvidenceRecoveryClass),
    Cancelled,
    UnmetPredicate,
}

impl EvidenceFailure {
    pub(crate) fn recovery_class(self) -> EvidenceRecoveryClass {
        match self {
            Self::Dependency(class) => class,
            Self::Cancelled => EvidenceRecoveryClass::Outage,
            Self::UnmetPredicate => EvidenceRecoveryClass::NotSatisfied,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MutationError {
    #[error("{}", crate::migration::posture_mismatch_message(*.recorded))]
    PostureMismatch {
        recorded: registry_platform_config::Posture,
        declared: registry_platform_config::Posture,
    },
    #[error("mutation request is invalid")]
    InvalidRequest,
    /// The same refusal as [`MutationError::InvalidRequest`], located at one
    /// fixed envelope member or one admitted field of the write body.
    #[error("mutation request is invalid")]
    InvalidRequestAt(crate::problem_location::RequestLocation),
    /// The current authored timer controls describe an empty execution
    /// window. Carries only compiled logical field identifiers, never values.
    #[error("mutation request is invalid")]
    InvalidTimerWindow {
        at_field: String,
        not_after_field: String,
    },
    /// The Record type's mutation policy sends this operation to a Proposal.
    /// Policy alone decides it, so the refusal says nothing about the Record
    /// the write names. A batch reports the operation of the refused item.
    #[error("the Record type requires a Proposal for this change")]
    ProposalRequired { operation: Operation },
    #[error("mutation is outside the caller's authorized record boundary")]
    AuthorizationRefused(registry_platform_authcommon::FailedCheck),
    /// A direct create or patch produced a row outside the selected access
    /// profile's row boundary. This is distinct from concealed target and
    /// stale-condition failures, which remain generic precondition refusals.
    #[error("the resulting record is outside the selected access profile's row boundary")]
    WriteOutsideBoundary,
    #[error("the resulting record is outside the selected access profile's row boundary")]
    MembershipWriteOutsideBoundary,
    #[error(
        "the caller does not hold an active membership for the party named in Registry-Acting-For"
    )]
    ActingForNotHeld,
    #[error("Registry-Acting-For does not apply to this request")]
    ActingForNotApplicable,
    #[error("mutation precondition failed")]
    PreconditionFailed,
    #[error("mutation precondition failed")]
    MembershipPreconditionFailed,
    /// A written record left the caller's row boundary, or a disclosure
    /// condition hides it, before the caller repeated the write.
    #[error("mutation precondition failed")]
    ReplayOutsideBoundary,
    #[error("a target key changed before the mutation locked the target")]
    MembershipKeyDrift,
    /// An admitted frozen application found a changed target. It keeps the
    /// ordinary precondition problem, but records Rebase as its recovery.
    #[error("mutation precondition failed")]
    ProposalTargetChanged,
    #[error("the change reaches a record outside the party it acts for")]
    ActingForTargetOutsideParty,
    #[error("the change moves a record away from the party it acts for")]
    ActingForTransferRefused,
    /// Internal cause only. HTTP must retain the generic precondition refusal
    /// unless a fresh, ordinary authorized GET safely confirms the failed guard.
    #[error("mutation precondition failed")]
    FieldGuardFailed { input: String },
    /// Internal cause only: a field commit guard refused a Proposal submit or
    /// apply. HTTP names it only after the same disclosure check an immediate
    /// Action uses; a stale Record revision is never this error.
    #[error("mutation precondition failed")]
    ProposalGuardFailed(Box<ProposalGuardFailure>),
    #[error("proposal submission was frozen under a retired evaluation contract")]
    ProposalEvaluationContractRetired,
    #[error("the current review result does not match the retained approval")]
    ProposalReviewResultMismatch,
    #[error("mutation conflicts with current state")]
    Conflict,
    /// Receipt preflight found no committed receipt. No claim is made
    /// about attempts which may still be in flight.
    #[error("action receipt is not currently held")]
    ActionReceiptAbsent,
    #[error("membership validity window overlaps an active row")]
    MembershipValidityOverlap,
    #[error("hierarchy write would create a cycle")]
    HierarchyCycle,
    #[error("hierarchy exceeds maximum depth")]
    HierarchyTooDeep,
    #[error("hierarchy move exceeds closure row limit")]
    HierarchyMoveTooLarge,
    /// A Proposal application reached a PostgreSQL unique constraint or a
    /// declared `temporal-non-overlap` constraint. The
    /// public problem stays the generic value-free mutation conflict, while
    /// the Proposal controller may durably close this exact Apply attempt.
    #[error("mutation conflicts with current state")]
    ProposalUniqueConflict,
    #[error("generated identifier space is exhausted")]
    ProposalIdentifierExhausted,
    /// The review authority rejected the Proposal, and a rejection is terminal.
    #[error("the review rejected this Proposal")]
    ProposalRejected,
    /// Submit names a subject other than the submitter, and the submitting
    /// grant does not say `submitsFor: anyone`.
    #[error("the Proposal names someone other than the submitter as its subject")]
    ProposalSubjectNotCaller,
    /// A later Submit read a different subject than the one bound at the
    /// first Submit.
    #[error("the Proposal's subject changed since it was first submitted")]
    ProposalSubjectChanged,
    /// Submit read the stored input under the active Action, and the caller's
    /// own Submit grant does not admit a Record it names, or no such Record
    /// exists. The two are not told apart.
    #[error("the draft names a record the caller may not use for this Action")]
    ProposalStartAuthorityRefused,
    /// The Proposal's thread holds as many messages as its Action allows.
    #[error("the Proposal's message thread is full")]
    ProposalMessageLimitReached,
    /// A record attachment slot already holds a file. Record slots are
    /// write-once, so a second write is refused whatever its bytes are.
    #[error("the record attachment slot already holds a file")]
    AttachmentSlotWriteOnce,
    #[error("the supporting document slot has reached its file limit")]
    AttachmentLimitReached,
    #[error("the Action does not declare this additional form")]
    FormUndeclared,
    #[error("the submission has reached the entry limit for this form")]
    FormLimitReached,
    #[error("the required attachment slot is empty")]
    AttachmentRequired { slot: String },
    /// A file sits in a slot whose `allowedWhen` condition does not hold.
    #[error("the attachment slot does not accept a file for this submission")]
    AttachmentNotAllowed { slot: String },
    /// A file states no document type its slot declares, or states one to a
    /// slot that declares none.
    #[error("the attachment does not state a document type its slot accepts")]
    AttachmentDocumentType { slot: String },
    #[error("the attachment is awaiting verification")]
    AttachmentVerificationPending { slot: String },
    #[error("the attachment was rejected by verification")]
    AttachmentVerificationRejected { slot: String },
    /// A file is larger than its attachment slot's `maximumBytes`.
    #[error("the file is larger than the attachment slot accepts")]
    AttachmentTooLarge,
    /// A file's declared media type is not in its slot's `contentTypes`.
    #[error("the file media type is not one the attachment slot accepts")]
    AttachmentContentType,
    /// A file's bytes do not hash to the SHA-256 digest the request declared.
    #[error("the file content does not match its declared digest")]
    AttachmentDigestMismatch,
    #[error("idempotency key is already bound to another request")]
    IdempotencyConflict,
    /// The exact request already committed under this key and its held
    /// response is past the receipt horizon. The key stays spent.
    #[error("idempotency key is spent and its held response has expired")]
    IdempotencyExpired,
    #[error("mutation service is unavailable")]
    Unavailable,
    #[error("mutation transaction was aborted by PostgreSQL concurrency control")]
    RetryableConflict,
    /// The transaction reached its commit and its outcome is not proven: the
    /// commit itself failed, or an audit append that follows it did. The
    /// attempt is answered `unfinished`, never refused, and callers see
    /// `Unavailable`.
    #[error("mutation commit outcome is not proven")]
    CommitUnresolved,
    #[error("action handler produced no effects")]
    ActionHandlerFailure(crate::action_handler::ActionHandlerError),
    #[error("the declared Evidence dependency could not be accepted")]
    ActionEvidenceFailure {
        capability: Option<String>,
        failure: EvidenceFailure,
    },
    #[error("action was refused by its declared handler")]
    ActionRefusal(crate::action_handler::ActionHandlerRefusal),
    /// M1 does not allow one timer Action to arm a successor generation. The
    /// timer boundary settles this value-free, fact-dependent condition as a
    /// terminal business refusal.
    #[error("the timer Action would arm another generation")]
    TimerGenerationUnsupported,
    #[error("field does not conform to its declared storage pattern")]
    FieldPatternViolation {
        entity_id: String,
        field_id: String,
        api_name: String,
    },
    #[error("mutation violates a declared row-local constraint")]
    RowLocalConstraintViolation(Box<RowLocalConstraintViolation>),
    #[error("a field rule was not satisfied")]
    FieldRuleFailed(Box<FieldRuleFailure>),
    /// A field rule refused a Proposal submit that changes an existing Record.
    /// HTTP names the rule only after the disclosure check a failed commit
    /// guard takes.
    #[error("a field rule was not satisfied")]
    ProposalFieldRuleFailed(Box<ProposalFieldRuleFailure>),
    #[error("field-encryption key state is unavailable for this operation")]
    FieldEncryptionUnavailable,
    /// A durable ingestion run refused the chunk under its own invariants.
    /// The refusal kind travels with the error so the HTTP surface answers
    /// with the closed run vocabulary, never with chunk bytes or row values.
    #[error("ingestion run refused the chunk")]
    IngestionRefusal(IngestionRefusal),
    /// Another session held the exclusive migration lock past the lock
    /// timeout when an operator maintenance transaction took it, so an
    /// apply, an instance claim adoption, or other registry maintenance is
    /// in progress.
    /// Only operator maintenance, such as action Evidence retention, takes
    /// that lock and can produce this cause.
    #[error("another session held the exclusive migration lock past the lock timeout")]
    MigrationLockHeld,
    /// The package at `package.root` is not the one the runtime file's
    /// `package.expectedDigest` pins. Both digests are package identities,
    /// not secrets, so the refusal names them. Only operator maintenance
    /// loads the configured package through this error and can produce it.
    #[error("{0}")]
    PackagePinMismatch(registry_platform_config::blocks::PackageDigestMismatch),
}

impl From<crate::proposal_workflow::RetiredEvaluationContract> for MutationError {
    fn from(_: crate::proposal_workflow::RetiredEvaluationContract) -> Self {
        Self::ProposalEvaluationContractRetired
    }
}

impl From<crate::acting_for::PartyScopeViolation> for MutationError {
    fn from(error: crate::acting_for::PartyScopeViolation) -> Self {
        match error {
            crate::acting_for::PartyScopeViolation::Outside => Self::ActingForTargetOutsideParty,
            crate::acting_for::PartyScopeViolation::Transfer => Self::ActingForTransferRefused,
        }
    }
}

impl MutationError {
    fn evidence_refusal_reason(&self) -> Option<&'static str> {
        let Self::ActionEvidenceFailure { failure, .. } = self else {
            return None;
        };
        Some(match failure.recovery_class() {
            EvidenceRecoveryClass::Outage => "evidence_outage",
            EvidenceRecoveryClass::NotAccepted => "evidence_not_accepted",
            EvidenceRecoveryClass::NotSatisfied => "evidence_not_satisfied",
        })
    }

    /// The immutable acquisition already passed this check at receipt. Only
    /// the evaluation time changes at commit, so a fresh request can recover.
    pub(crate) fn stale_evidence(capability: Option<String>) -> Self {
        Self::ActionEvidenceFailure {
            capability,
            failure: EvidenceFailure::Dependency(EvidenceRecoveryClass::Outage),
        }
    }

    /// The check a refused caller failed, for the operator only. `None` for an
    /// error that does not refuse the caller. The match names every variant,
    /// so a new one must decide.
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub(crate) fn failed_check(&self) -> Option<registry_platform_authcommon::FailedCheck> {
        use registry_platform_authcommon::FailedCheck;
        match self {
            Self::AuthorizationRefused(check) => Some(*check),
            Self::WriteOutsideBoundary => Some(FailedCheck::RowBoundary),
            Self::ProposalSubjectNotCaller => Some(FailedCheck::Ownership),
            Self::MembershipWriteOutsideBoundary | Self::ActingForNotHeld => {
                Some(FailedCheck::Membership)
            }
            Self::ProposalEvaluationContractRetired => None,
            Self::FieldGuardFailed { .. } | Self::ProposalGuardFailed(_) => {
                Some(FailedCheck::ActionGuard)
            }
            Self::InvalidRequest
            | Self::ActingForNotApplicable
            | Self::InvalidRequestAt(_)
            | Self::InvalidTimerWindow { .. }
            | Self::ProposalRequired { .. }
            | Self::PreconditionFailed
            | Self::MembershipPreconditionFailed
            | Self::ReplayOutsideBoundary
            | Self::MembershipKeyDrift
            | Self::ProposalTargetChanged
            | Self::ProposalReviewResultMismatch
            | Self::ActionReceiptAbsent
            | Self::Conflict
            | Self::MembershipValidityOverlap
            | Self::HierarchyCycle
            | Self::HierarchyTooDeep
            | Self::HierarchyMoveTooLarge
            | Self::ProposalUniqueConflict
            | Self::ProposalIdentifierExhausted
            | Self::ProposalRejected
            | Self::ActingForTargetOutsideParty
            | Self::ActingForTransferRefused
            | Self::ProposalSubjectChanged
            | Self::ProposalStartAuthorityRefused
            | Self::ProposalMessageLimitReached
            | Self::AttachmentSlotWriteOnce
            | Self::AttachmentTooLarge
            | Self::AttachmentLimitReached
            | Self::FormUndeclared
            | Self::FormLimitReached
            | Self::AttachmentRequired { .. }
            | Self::AttachmentNotAllowed { .. }
            | Self::AttachmentDocumentType { .. }
            | Self::AttachmentVerificationPending { .. }
            | Self::AttachmentVerificationRejected { .. }
            | Self::AttachmentContentType
            | Self::AttachmentDigestMismatch
            | Self::IdempotencyConflict
            | Self::IdempotencyExpired
            | Self::Unavailable
            | Self::RetryableConflict
            | Self::CommitUnresolved
            | Self::ActionHandlerFailure(_)
            | Self::ActionEvidenceFailure { .. }
            | Self::ActionRefusal(_)
            | Self::TimerGenerationUnsupported
            | Self::FieldPatternViolation { .. }
            | Self::RowLocalConstraintViolation(_)
            | Self::FieldRuleFailed(_)
            | Self::ProposalFieldRuleFailed(_)
            | Self::FieldEncryptionUnavailable
            | Self::IngestionRefusal(_)
            | Self::MigrationLockHeld
            | Self::PostureMismatch { .. }
            | Self::PackagePinMismatch(_) => None,
        }
    }
}

/// PostgreSQL allocation schema entry point exposed only to the real-database
/// test target. Production installation is conditional on the compiled
/// registry using generated identifiers.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn install_generated_identifier_schema_for_test(
    migration: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> Result<(), MutationError> {
    crate::generated_identifiers::install(migration, runtime_role)
        .await
        .map_err(MutationError::from)?;
    let revoke = crate::postgres::RuntimeRevoke::detect(migration, runtime_role)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    migration
        .batch_execute(&format!(
            "REVOKE ALL ON SCHEMA registry_internal FROM {};
             GRANT USAGE ON SCHEMA registry_internal TO \"{}\";",
            revoke.with_public(),
            runtime_role.as_str(),
        ))
        .await
        .map_err(|_| MutationError::Unavailable)
}

/// PostgreSQL allocation entry point exposed only to the real-database test
/// target. Production callers use the crate-private allocator from the owning
/// mutation, Action, or Proposal transaction.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn reserve_generated_identifiers_for_test(
    transaction: &Transaction<'_>,
    entity: &CompiledEntity,
    fields: &mut Map<String, Value>,
) -> Result<(), MutationError> {
    crate::generated_identifiers::reserve_for_create(transaction, entity, fields)
        .await
        .map_err(MutationError::from)
}

/// Value-free identifiers for one compiler-owned row-local constraint.
///
/// Construction stays inside the PostgreSQL error mapper, after its physical
/// constraint name matches the exact compiled inventory and every referenced
/// field is readable through the selected access profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RowLocalConstraintViolation {
    Compare {
        record_type: String,
        constraint_id: String,
        left: String,
        right: String,
        field_path: String,
    },
    IntRange {
        record_type: String,
        constraint_id: String,
        field: String,
        field_path: String,
    },
    Vocabulary {
        record_type: String,
        constraint_id: String,
        field: String,
        field_path: String,
    },
}

/// Value-free refusal details for `422 field.rule-failed`.
///
/// When disclosure is withheld (for example, an Action or Proposal intake
/// profile that cannot read every field referenced by the rule), `rule` and
/// `constraint` stay `None` and `field_path` is present only when an Action
/// input maps to the governed field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldRuleFailure {
    pub field_path: Option<String>,
    pub rule: Option<&'static str>,
    pub constraint: Option<FieldRuleConstraint>,
}

/// A field rule that a Proposal's candidate for an existing Record broke. The
/// rule may test stored values the caller never sent, so it carries both
/// answers and HTTP picks one. It carries no stored Record value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalFieldRuleFailure {
    pub(crate) entity_id: String,
    pub(crate) record_id: Uuid,
    /// The Record revision the rule was tested against.
    pub(crate) record_revision: i64,
    /// Every field that a conditional field rule of the Record type governs or
    /// tests.
    pub(crate) rule_fields: BTreeSet<String>,
    pub(crate) named: FieldRuleFailure,
    pub(crate) unnamed: FieldRuleFailure,
}

/// Constraint locator carried inside a disclosed `422 field.rule-failed` problem.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldRuleConstraint {
    pub record_type: String,
    pub constraint_id: String,
    pub field: Option<String>,
    pub left: Option<String>,
    pub right: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NativeMutationOperation {
    Create,
    Patch,
    Tombstone,
    Action,
    Proposal,
    Batch,
    Ingestion,
}

#[cfg(feature = "postgres-test")]
impl NativeMutationOperation {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Patch => "patch",
            Self::Tombstone => "tombstone",
            Self::Action => "action",
            Self::Proposal => "proposal",
            Self::Batch => "batch",
            Self::Ingestion => "ingestion",
        }
    }
}

#[cfg(feature = "postgres-test")]
#[derive(Clone, Debug)]
pub struct NativeMutationCheckpoint {
    instance_id: String,
    observed_path: std::path::PathBuf,
    release_path: std::path::PathBuf,
}

#[cfg(feature = "postgres-test")]
impl NativeMutationCheckpoint {
    pub fn new(
        instance_id: &str,
        observed_path: std::path::PathBuf,
        release_path: std::path::PathBuf,
    ) -> Result<Self, &'static str> {
        const MAX_PATH_BYTES: usize = 4096;
        if instance_id.is_empty()
            || instance_id.len() > 128
            || instance_id.chars().any(char::is_control)
            || !observed_path.is_absolute()
            || !release_path.is_absolute()
            || observed_path == release_path
            || observed_path.as_os_str().to_str().is_none_or(|path| {
                path.is_empty() || path.len() > MAX_PATH_BYTES || path.chars().any(char::is_control)
            })
            || release_path.as_os_str().to_str().is_none_or(|path| {
                path.is_empty() || path.len() > MAX_PATH_BYTES || path.chars().any(char::is_control)
            })
        {
            return Err("invalid native mutation checkpoint binding");
        }
        Ok(Self {
            instance_id: instance_id.to_owned(),
            observed_path,
            release_path,
        })
    }

    async fn observe_and_wait(
        &self,
        operation: NativeMutationOperation,
    ) -> Result<(), MutationError> {
        let marker = canonicalize_json(&json!({
            "instanceId": self.instance_id,
            "operation": operation.as_str(),
            "processId": std::process::id(),
        }))
        .map_err(|_| MutationError::Unavailable)?;
        let parent = self
            .observed_path
            .parent()
            .ok_or(MutationError::Unavailable)?;
        let name = self
            .observed_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(MutationError::Unavailable)?;
        let temporary = parent.join(format!(".{name}.{}.tmp", std::process::id()));
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|_| MutationError::Unavailable)?;
        {
            use std::io::Write as _;
            file.write_all(&marker)
                .map_err(|_| MutationError::Unavailable)?;
        }
        file.sync_all().map_err(|_| MutationError::Unavailable)?;
        std::fs::rename(&temporary, &self.observed_path).map_err(|_| MutationError::Unavailable)?;
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match std::fs::symlink_metadata(&self.release_path) {
                    Ok(metadata) if metadata.file_type().is_file() => return Ok(()),
                    Ok(_) => return Err(MutationError::Unavailable),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    Err(_) => return Err(MutationError::Unavailable),
                }
            }
        })
        .await
        .map_err(|_| MutationError::Unavailable)?
    }
}

#[cfg(feature = "postgres-test")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MutationFaultPoint {
    AfterClaim,
    BeforeCurrentRow,
    BeforeRevision,
    BeforeOutbox,
    AfterFirstBatchItem,
    BeforeTerminalAudit,
    BeforeIdempotency,
    BeforeCommit,
    AfterCommitBeforeResponseRelease,
}

#[cfg(not(feature = "postgres-test"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MutationFaultPoint {
    BeforeCurrentRow,
    BeforeRevision,
    BeforeOutbox,
    BeforeTerminalAudit,
    BeforeIdempotency,
    BeforeCommit,
    AfterCommitBeforeResponseRelease,
}

#[derive(Clone, Copy)]
pub(crate) enum FaultControl {
    Disabled,
    #[cfg(feature = "postgres-test")]
    At(MutationFaultPoint),
}

impl FaultControl {
    fn fail_at(self, point: MutationFaultPoint) -> Result<(), MutationError> {
        #[cfg(feature = "postgres-test")]
        if matches!(self, Self::At(configured) if configured == point) {
            return Err(MutationError::Unavailable);
        }
        let _ = (self, point);
        Ok(())
    }

    fn is_enabled(self) -> bool {
        #[cfg(feature = "postgres-test")]
        if matches!(self, Self::At(_)) {
            return true;
        }
        false
    }
}

#[derive(Clone)]
pub(crate) struct CurrentRow {
    record_uuid: Uuid,
    record_id: String,
    record_revision: i64,
    predecessor_revision: Option<i64>,
    record_lifecycle: String,
    before_data: Option<Map<String, Value>>,
    data: Map<String, Value>,
}

/// Capture only local Record identity and the changed configured field names.
/// The durable plan inventory decides which changes matter. Creates and
/// tombstones pass an empty field set, which deliberately matches every plan
/// for the Record type. The call is skipped entirely for packages without an
/// indexed projection, including packages created before the queue existed.
pub(super) fn external_refresh_capture(
    entity_id: &str,
    current: &CurrentRow,
) -> LocalRecordCapture {
    let changed_fields = match (&current.before_data, current.record_lifecycle.as_str()) {
        (Some(before), "active") => before
            .keys()
            .chain(current.data.keys())
            .filter(|field| before.get(*field) != current.data.get(*field))
            .cloned()
            .collect::<BTreeSet<_>>(),
        _ => BTreeSet::new(),
    };
    LocalRecordCapture {
        entity_id: entity_id.to_owned(),
        record_id: current.record_uuid,
        changed_fields,
    }
}

/// Stage refresh work inside a savepoint. A failed capture is rolled back to
/// the savepoint and logged by category and entity id only; the Record write
/// still commits. A view read joins cached values by the Record's current link
/// value, so the Record answers `unavailable` until the next sweep covers it.
pub(super) async fn capture_external_refresh_rows(
    transaction: &Transaction<'_>,
    captures: &[LocalRecordCapture],
    enabled: bool,
) -> Result<(), MutationError> {
    const SAVEPOINT: &str = "external_refresh_capture";
    let Some(first) = captures.first() else {
        return Ok(());
    };
    if !enabled {
        return Ok(());
    }
    transaction
        .batch_execute(&format!("SAVEPOINT {SAVEPOINT}"))
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let error = match capture_local_records(transaction, captures).await {
        Ok(_) => {
            return transaction
                .batch_execute(&format!("RELEASE SAVEPOINT {SAVEPOINT}"))
                .await
                .map_err(|_| MutationError::Unavailable);
        }
        Err(error) => error,
    };
    transaction
        .batch_execute(&format!("ROLLBACK TO SAVEPOINT {SAVEPOINT}"))
        .await
        .map_err(|_| MutationError::Unavailable)?;
    // The queue error's text is a fixed, value-free reason ("input is
    // invalid" or "unavailable").
    tracing::warn!(
        category = "external_refresh.capture_failed",
        entity_id = %first.entity_id,
        records = captures.len(),
        reason = %error,
        "external refresh capture failed; the next sweep covers the Record"
    );
    Ok(())
}

/// Acquire every admitted existing batch target in canonical UUID order before the
/// first row is changed. Timer staging takes its shared control lock first,
/// so ordinary writers and workers cannot invert control, Record, and
/// generation locks when callers submit the same targets in different order.
async fn prelock_batch_current_rows(
    transaction: &Transaction<'_>,
    request: &BatchMutationRequest<'_>,
    membership: Option<&RecordMembership<'_>>,
) -> Result<(), MutationError> {
    let mut record_ids = BTreeSet::new();
    for item in &request.items {
        if item.operation() != Operation::Patch {
            continue;
        }
        let (record_id, _, _) = item.request_parts();
        let record_id = record_id.ok_or(MutationError::InvalidRequest)?;
        if !valid_uuid(record_id) {
            return Err(MutationError::InvalidRequest);
        }
        if membership
            .is_some_and(|membership| membership.authorize_existing(Some(record_id)).is_err())
        {
            continue;
        }
        record_ids.insert(Uuid::parse_str(record_id).map_err(|_| MutationError::InvalidRequest)?);
    }
    if record_ids.is_empty() {
        return Ok(());
    }
    let table = quote_identifier(&request.plan.entity.physical_table);
    let sql = format!(
        "SELECT record_id
           FROM registry_data.{table}
          WHERE record_id = ANY($1::uuid[])
            AND record_lifecycle = 'active'
          ORDER BY record_id
          FOR UPDATE"
    );
    let record_ids = record_ids.into_iter().collect::<Vec<_>>();
    transaction
        .query(&sql, &[&record_ids])
        .await
        .map_err(map_database_error)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn apply_current_row(
    guarded: &mut crate::postgres::GuardedTransaction<'_>,
    request: &MutationRequest<'_>,
    audit_profile: &AuditProfile,
    package_revision: &str,
    field_encryption: Option<&FieldEncryptionService>,
    membership: Option<&RecordMembership<'_>>,
) -> Result<CurrentRow, MutationError> {
    if request
        .plan
        .entity
        .change_control
        .as_ref()
        .is_some_and(|control| {
            control.required_for.contains(&request.plan.route.operation)
                && !(request.plan.imported_item
                    && request.plan.route.operation == Operation::Create)
        })
    {
        return Err(MutationError::ProposalRequired {
            operation: request.plan.route.operation,
        });
    }
    match request.plan.route.operation {
        Operation::Create => {
            let record_uuid = Uuid::new_v4();
            let record_id = record_uuid.to_string();
            let MutationBody::Create(data) = &request.body else {
                return Err(MutationError::InvalidRequest);
            };
            let mut data = data.clone();
            if let Some(membership) = membership {
                membership.authorize_proposed(&data)?;
                match request.claims.authorizes_record_snapshot_before_allocation(
                    &request.plan.entity,
                    &data,
                    record_uuid,
                ) {
                    Ok(true) => {}
                    Ok(false) => return Err(MutationError::WriteOutsideBoundary),
                    Err(_) => return Err(MutationError::Unavailable),
                }
            }
            guarded
                .reset_policy_role()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            let reserved = crate::generated_identifiers::reserve_for_create(
                guarded.transaction(),
                &request.plan.entity,
                &mut data,
            )
            .await;
            guarded
                .switch_policy_role(
                    crate::generated_ddl::PolicyRoleKind::Record,
                    request.claims.access_profile(),
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            reserved?;
            let transaction = guarded.transaction();
            authorize_record_snapshot(request, &data, record_uuid)?;
            let profile = selected_profile(request)?;
            for (field_id, value) in &data {
                validate_polygon_topology(
                    transaction,
                    &request.plan.entity.fields[field_id].field_type,
                    value,
                    || {
                        MutationError::InvalidRequestAt(data_field_location(
                            &request.plan.entity,
                            profile,
                            field_id,
                        ))
                    },
                )
                .await?;
            }
            let row =
                apply_create_row(transaction, request, &record_id, &data, field_encryption).await?;
            Ok(row)
        }
        Operation::Patch => {
            let transaction = guarded.transaction();
            if let Some(membership) = membership {
                membership.authorize_existing(request.record_id)?;
            }
            let current = load_current_row_for_update(transaction, request).await?;
            let expected = request
                .expected_etag
                .ok_or(MutationError::InvalidRequest)?
                .as_bytes();
            let current_etag = strong_record_etag_for_representation(
                audit_profile,
                request.claims,
                package_revision,
                &current.record_id,
                current.record_revision,
                &request.response_fields,
                request.representation,
            )?;
            if expected.ct_eq(current_etag.as_bytes()).unwrap_u8() != 1 {
                return Err(MutationError::PreconditionFailed);
            }
            if let Some(membership) = membership {
                membership.verify_locked(&current)?;
            }
            let before_data = current.data.clone();
            let data =
                apply_patch_document(transaction, request, &current.data, membership).await?;
            let mut admitted_intake = current.data.clone();
            admitted_intake.extend(data.clone());
            authorize_record_snapshot(request, &admitted_intake, current.record_uuid)?;
            let mut row = apply_patch_row(
                transaction,
                request,
                current.record_revision,
                &before_data,
                data,
                field_encryption,
            )
            .await?;
            row.predecessor_revision = Some(current.record_revision);
            row.before_data = Some(before_data);
            Ok(row)
        }
        Operation::Tombstone => {
            let transaction = guarded.transaction();
            if let Some(membership) = membership {
                membership.authorize_existing(request.record_id)?;
            }
            let current = load_tombstone_row_for_update(transaction, request).await?;
            let expected = request
                .expected_etag
                .ok_or(MutationError::InvalidRequest)?
                .as_bytes();
            let current_etag = strong_record_etag_for_representation(
                audit_profile,
                request.claims,
                package_revision,
                &current.record_id,
                current.record_revision,
                &request.response_fields,
                request.representation,
            )?;
            if expected.ct_eq(current_etag.as_bytes()).unwrap_u8() != 1 {
                return Err(MutationError::PreconditionFailed);
            }
            if let Some(membership) = membership {
                membership.verify_locked(&current)?;
            }
            match crate::disclosure::plan(&request.plan.entity, request.claims.access_profile())
                .refuses_tombstone(&current.data)
            {
                Ok(false) => {}
                Ok(true) => return Err(MutationError::WriteOutsideBoundary),
                Err(_) => return Err(MutationError::Unavailable),
            }
            apply_tombstone_row(transaction, request, current).await
        }
        _ => Err(MutationError::InvalidRequest),
    }
}

fn authorize_record_snapshot(
    request: &MutationRequest<'_>,
    data: &Map<String, Value>,
    record_id: Uuid,
) -> Result<(), MutationError> {
    match request
        .claims
        .authorizes_record_snapshot(&request.plan.entity, data, record_id)
    {
        Ok(true) => Ok(()),
        Ok(false) => Err(MutationError::WriteOutsideBoundary),
        Err(_) => Err(MutationError::Unavailable),
    }
}

async fn apply_create_row(
    transaction: &Transaction<'_>,
    request: &MutationRequest<'_>,
    record_id: &str,
    data: &Map<String, Value>,
    field_encryption: Option<&FieldEncryptionService>,
) -> Result<CurrentRow, MutationError> {
    // The parent writer retains its create-return authority context.
    transaction
        .execute(
            "SELECT set_config('registry.created_entity_id', $1, true),
                    set_config('registry.created_record_id', $2, true)",
            &[&request.plan.entity.id, &record_id],
        )
        .await
        .map_err(map_database_error)?;
    let profile = selected_profile(request)?;
    insert_current_row(
        transaction,
        &request.plan.entity,
        record_id,
        data,
        field_encryption,
        Some(ConstraintDisclosure::DeclaredFields {
            physical_names: &request.plan.constraint_names,
            readable_fields: &profile.readable_fields,
        }),
    )
    .await
}

async fn apply_patch_row(
    transaction: &Transaction<'_>,
    request: &MutationRequest<'_>,
    expected_revision: i64,
    before: &Map<String, Value>,
    data: Map<String, Value>,
    field_encryption: Option<&FieldEncryptionService>,
) -> Result<CurrentRow, MutationError> {
    let record_id = request.record_id.ok_or(MutationError::InvalidRequest)?;
    let profile = selected_profile(request)?;
    let disclosure = crate::disclosure::plan(&request.plan.entity, request.claims.access_profile());
    check_update_disclosure(&disclosure, before, &data)?;
    update_current_row(
        transaction,
        &request.plan.entity,
        record_id,
        expected_revision,
        data,
        field_encryption,
        Some(ConstraintDisclosure::DeclaredFields {
            physical_names: &request.plan.constraint_names,
            readable_fields: &profile.readable_fields,
        }),
    )
    .await
}

/// Write one validated plan target inside its owning controller's transaction.
/// The controller installs and checks its own authority context before this
/// call. PostgreSQL RLS remains active for both Action and Proposal writers.
#[allow(clippy::too_many_arguments)]
pub(super) async fn write_plan_row(
    transaction: &Transaction<'_>,
    entity: &CompiledEntity,
    writer: &str,
    record_uuid: Uuid,
    expected_revision: Option<i64>,
    fields: Map<String, Value>,
    before: Option<&Map<String, Value>>,
    field_encryption: Option<&FieldEncryptionService>,
    origin: PlanWriteOrigin,
) -> Result<CurrentRow, MutationError> {
    if fields.is_empty()
        || fields
            .keys()
            .any(|field| !entity.fields.contains_key(field))
        || expected_revision.is_some()
            && fields
                .keys()
                .any(|field| entity.is_generated_identifier_immutable(field))
    {
        return Err(MutationError::InvalidRequest);
    }
    for (field_id, value) in &fields {
        validate_polygon_topology(
            transaction,
            &entity.fields[field_id].field_type,
            value,
            || MutationError::InvalidRequest,
        )
        .await?;
    }
    let disclosure = crate::disclosure::plan(entity, writer);
    let PlanWriteDisclosure::RecordVisible { update } =
        plan_write_disclosure(&disclosure, before, &fields)
    else {
        return Err(MutationError::PreconditionFailed);
    };
    let record_id = record_uuid.to_string();
    let mut current = match expected_revision {
        None => {
            if before.is_some()
                || entity
                    .fields
                    .values()
                    .any(|field| field.required && !fields.contains_key(&field.id))
            {
                return Err(MutationError::InvalidRequest);
            }
            insert_current_row(
                transaction,
                entity,
                &record_id,
                &fields,
                field_encryption,
                origin.constraint_disclosure(),
            )
            .await
            .map_err(post_guard_plan_error)?
        }
        Some(revision) => {
            if before.is_none() || revision < 1 {
                return Err(MutationError::InvalidRequest);
            }
            update.map_err(post_guard_plan_error)?;
            update_current_row(
                transaction,
                entity,
                &record_id,
                revision,
                fields,
                field_encryption,
                origin.constraint_disclosure(),
            )
            .await
            .map_err(post_guard_plan_error)?
        }
    };
    current.predecessor_revision = expected_revision;
    current.before_data = before.cloned();
    Ok(current)
}

/// The answer for a boundary or disclosure refusal once the guards were
/// evaluated.
pub(super) fn post_guard_plan_error(error: MutationError) -> MutationError {
    match error {
        MutationError::WriteOutsideBoundary => MutationError::PreconditionFailed,
        MutationError::MembershipWriteOutsideBoundary => {
            MutationError::MembershipPreconditionFailed
        }
        other => other,
    }
}

/// The disclosure check of an Action or Proposal write before its guards. It
/// answers `403 write.outside-boundary`. [`write_plan_row`] runs after the
/// guards and answers `412 precondition.failed` for the same refusal.
pub(super) fn precheck_plan_write_disclosure(
    entity: &CompiledEntity,
    writer: &str,
    before: Option<&Map<String, Value>>,
    fields: &Map<String, Value>,
    before_allocation: bool,
) -> Result<(), MutationError> {
    let disclosure = crate::disclosure::plan(entity, writer);
    if disclosure.is_empty() {
        return Ok(());
    }
    if before_allocation {
        return if disclosure
            .withholds_record_before_allocation(fields)
            .unwrap_or(true)
        {
            Err(MutationError::WriteOutsideBoundary)
        } else {
            Ok(())
        };
    }
    match plan_write_disclosure(&disclosure, before, fields) {
        PlanWriteDisclosure::RecordVisible { update } => update,
        PlanWriteDisclosure::RecordWithheld => Err(MutationError::WriteOutsideBoundary),
    }
}

enum PlanWriteDisclosure {
    RecordWithheld,
    RecordVisible { update: Result<(), MutationError> },
}

fn plan_write_disclosure(
    disclosure: &crate::disclosure::DisclosurePlan<'_>,
    before: Option<&Map<String, Value>>,
    fields: &Map<String, Value>,
) -> PlanWriteDisclosure {
    if disclosure.is_empty() {
        return PlanWriteDisclosure::RecordVisible { update: Ok(()) };
    }
    // A `record` condition withholds the resulting state before the
    // restrictive row policy can refuse it. An unevaluable state is withheld.
    let mut after = before.cloned().unwrap_or_default();
    after.extend(
        fields
            .iter()
            .map(|(field, value)| (field.clone(), value.clone())),
    );
    if disclosure.withholds_record(&after).unwrap_or(true) {
        return PlanWriteDisclosure::RecordWithheld;
    }
    PlanWriteDisclosure::RecordVisible {
        update: before.map_or(Ok(()), |before| {
            check_update_disclosure(disclosure, before, fields)
        }),
    }
}

/// Refuse lifting a disclosure mark or writing a withheld field before
/// persistence can answer with a constraint conflict.
fn check_update_disclosure(
    disclosure: &crate::disclosure::DisclosurePlan<'_>,
    before: &Map<String, Value>,
    data: &Map<String, Value>,
) -> Result<(), MutationError> {
    match disclosure.refuses_write(before, data) {
        Ok(false) => Ok(()),
        Ok(true) => Err(MutationError::WriteOutsideBoundary),
        Err(_) => Err(MutationError::Unavailable),
    }
}

#[derive(Clone, Copy)]
pub(super) enum PlanWriteOrigin {
    ImmediateAction,
    ProposalApplication,
}

impl PlanWriteOrigin {
    fn constraint_disclosure(self) -> Option<ConstraintDisclosure<'static>> {
        match self {
            Self::ImmediateAction => None,
            Self::ProposalApplication => Some(ConstraintDisclosure::ProposalApplication),
        }
    }
}

async fn insert_current_row(
    transaction: &Transaction<'_>,
    entity: &CompiledEntity,
    record_id: &str,
    data: &Map<String, Value>,
    field_encryption: Option<&FieldEncryptionService>,
    constraint_disclosure: Option<ConstraintDisclosure<'_>>,
) -> Result<CurrentRow, MutationError> {
    let submitted_fields = entity
        .fields
        .values()
        .filter(|field| data.contains_key(&field.id))
        .collect::<Vec<_>>();
    let mut values = Vec::<BoundValue>::with_capacity(submitted_fields.len() + 1);
    values.push(BoundValue::Text(Some(record_id.to_owned())));
    let mut field_columns = Vec::with_capacity(submitted_fields.len());
    let mut field_parameters = Vec::with_capacity(submitted_fields.len());
    for field in &submitted_fields {
        if let Some(encryption) = &field.encryption {
            let sealed = encrypted_column_values(
                entity,
                field,
                encryption,
                record_id,
                &data[&field.id],
                field_encryption,
            )?;
            values.push(BoundValue::Bytea(sealed.envelope));
            field_columns.push(quote_identifier(&field.physical_name));
            field_parameters.push(bytea_parameter(values.len()));
            if let Some(blind) = &encryption.blind_index {
                values.push(BoundValue::Bytea(sealed.blind_index));
                field_columns.push(quote_identifier(&blind.physical_name));
                field_parameters.push(bytea_parameter(values.len()));
            }
            continue;
        }
        values.push(BoundValue::Text(written_sql_value(
            entity,
            field,
            &data[&field.id],
        )?));
        field_columns.push(quote_identifier(&field.physical_name));
        field_parameters.push(typed_parameter(values.len(), &field.field_type));
    }
    let parameters = values
        .iter()
        .map(BoundValue::as_parameter)
        .collect::<Vec<_>>();
    let table = quote_identifier(&entity.physical_table);
    let returning = returning_projection(entity);
    let mut columns = vec![
        "record_id".to_owned(),
        "record_revision".to_owned(),
        "record_lifecycle".to_owned(),
    ];
    columns.extend(field_columns);
    let mut placeholders = vec![
        "$1::text::uuid".to_owned(),
        "1".to_owned(),
        "'active'".to_owned(),
    ];
    placeholders.extend(field_parameters);
    let sql = format!(
        "INSERT INTO registry_data.{table} ({}) VALUES ({}) RETURNING {returning}",
        columns.join(", "),
        placeholders.join(", ")
    );
    if entity.hierarchy.is_some() {
        crate::hierarchy::acquire_hierarchy_lock(transaction, &entity.id)
            .await
            .map_err(map_database_error)?;
    }
    let row = transaction
        .query_one(&sql, &parameters)
        .await
        .map_err(|error| map_field_database_error(error, entity, constraint_disclosure))?;
    row_to_current(entity, &row)
}

/// Persist an update after the caller has checked write disclosure.
#[allow(clippy::too_many_arguments)]
async fn update_current_row(
    transaction: &Transaction<'_>,
    entity: &CompiledEntity,
    record_id: &str,
    expected_revision: i64,
    data: Map<String, Value>,
    field_encryption: Option<&FieldEncryptionService>,
    constraint_disclosure: Option<ConstraintDisclosure<'_>>,
) -> Result<CurrentRow, MutationError> {
    let submitted_fields = entity
        .fields
        .values()
        .filter(|field| data.contains_key(&field.id))
        .collect::<Vec<_>>();
    if submitted_fields.is_empty() {
        return Err(MutationError::InvalidRequest);
    }
    let mut values = Vec::<BoundValue>::with_capacity(submitted_fields.len() + 2);
    values.push(BoundValue::Text(Some(record_id.to_owned())));
    let mut assignments = Vec::with_capacity(submitted_fields.len());
    for field in &submitted_fields {
        if let Some(encryption) = &field.encryption {
            let sealed = encrypted_column_values(
                entity,
                field,
                encryption,
                record_id,
                &data[&field.id],
                field_encryption,
            )?;
            values.push(BoundValue::Bytea(sealed.envelope));
            assignments.push(format!(
                "{} = {}",
                quote_identifier(&field.physical_name),
                bytea_parameter(values.len())
            ));
            if let Some(blind) = &encryption.blind_index {
                values.push(BoundValue::Bytea(sealed.blind_index));
                assignments.push(format!(
                    "{} = {}",
                    quote_identifier(&blind.physical_name),
                    bytea_parameter(values.len())
                ));
            }
            continue;
        }
        values.push(BoundValue::Text(written_sql_value(
            entity,
            field,
            &data[&field.id],
        )?));
        assignments.push(format!(
            "{} = {}",
            quote_identifier(&field.physical_name),
            typed_parameter(values.len(), &field.field_type)
        ));
    }
    values.push(BoundValue::Text(Some(expected_revision.to_string())));
    let parameters = values
        .iter()
        .map(BoundValue::as_parameter)
        .collect::<Vec<_>>();
    let table = quote_identifier(&entity.physical_table);
    let expected_parameter = values.len();
    let returning = returning_projection(entity);
    let sql = format!(
        "UPDATE registry_data.{table}
         SET record_revision = record_revision + 1,
             active_package_revision = DEFAULT,
             updated_at = transaction_timestamp(),
             {}
         WHERE record_id = $1::text::uuid
           AND record_revision = ${expected_parameter}::text::bigint
           AND record_lifecycle = 'active'
         RETURNING {returning}",
        assignments.join(", ")
    );
    if entity.hierarchy.is_some() {
        crate::hierarchy::acquire_hierarchy_lock(transaction, &entity.id)
            .await
            .map_err(map_database_error)?;
    }
    let row = transaction
        .query_opt(&sql, &parameters)
        .await
        .map_err(|error| map_field_database_error(error, entity, constraint_disclosure))?
        .ok_or(MutationError::PreconditionFailed)?;
    row_to_current(entity, &row)
}

/// One bound SQL parameter of a record statement: typed text for plaintext
/// columns, raw bytes for encrypted envelope and blind-index columns.
pub(crate) enum BoundValue {
    Text(Option<String>),
    Bytea(Option<Vec<u8>>),
    UuidArray(Vec<Uuid>),
}

impl BoundValue {
    pub(crate) fn as_parameter(&self) -> &(dyn ToSql + Sync) {
        match self {
            Self::Text(value) => value,
            Self::Bytea(value) => value,
            Self::UuidArray(value) => value,
        }
    }

    /// The PostgreSQL parameter type this value binds as.
    pub(crate) fn postgres_type(&self) -> tokio_postgres::types::Type {
        use tokio_postgres::types::Type;
        match self {
            Self::Text(_) => Type::TEXT,
            Self::Bytea(_) => Type::BYTEA,
            Self::UuidArray(_) => Type::UUID_ARRAY,
        }
    }
}

/// The `$n::bytea` placeholder an envelope or blind-index column binds.
fn bytea_parameter(index: usize) -> String {
    format!("${index}::bytea")
}

/// The sealed bytes one encrypted field binds: the envelope column's value and,
/// when the author declared a lookup, the blind-index column's value.
struct EncryptedColumnValues {
    envelope: Option<Vec<u8>>,
    blind_index: Option<Vec<u8>>,
}

/// Seal one encrypted field's submitted value into the bytes its physical
/// columns bind. The plaintext is validated, canonicalized, and checked against
/// the encryption size limit in Rust. No plaintext of an encrypted field ever
/// reaches SQL.
fn encrypted_column_values(
    entity: &CompiledEntity,
    field: &CompiledField,
    encryption: &CompiledFieldEncryption,
    record_id: &str,
    value: &Value,
    field_encryption: Option<&FieldEncryptionService>,
) -> Result<EncryptedColumnValues, MutationError> {
    let service = field_encryption.ok_or(MutationError::FieldEncryptionUnavailable)?;
    if value.is_null() {
        return Ok(EncryptedColumnValues {
            envelope: None,
            blind_index: None,
        });
    }
    let plaintext = sql_value(value, &field.field_type)?.ok_or(MutationError::InvalidRequest)?;
    if plaintext.len() > MAX_FIELD_PLAINTEXT_BYTES {
        return Err(MutationError::InvalidRequest);
    }
    let envelope = service
        .seal(&entity.id, &field.id, record_id, plaintext.as_bytes())
        .map_err(|error| match error {
            FieldCryptoError::FieldTooLarge => MutationError::InvalidRequest,
            _ => MutationError::FieldEncryptionUnavailable,
        })?;
    let blind_index = encryption.blind_index.as_ref().map(|blind| {
        let normalized = FieldEncryptionService::normalize(&blind.normalization, &plaintext);
        service
            .blind_index(&entity.id, &field.id, &normalized)
            .to_vec()
    });
    Ok(EncryptedColumnValues {
        envelope: Some(envelope),
        blind_index,
    })
}

async fn apply_tombstone_row(
    transaction: &Transaction<'_>,
    request: &MutationRequest<'_>,
    current: CurrentRow,
) -> Result<CurrentRow, MutationError> {
    let _ = request.record_id.ok_or(MutationError::InvalidRequest)?;
    let table = quote_identifier(&request.plan.entity.physical_table);
    let next_revision = current
        .record_revision
        .checked_add(1)
        .ok_or(MutationError::Unavailable)?;
    if request.plan.entity.hierarchy.is_some() {
        crate::hierarchy::acquire_hierarchy_lock(transaction, &request.plan.entity.id)
            .await
            .map_err(map_database_error)?;
    }
    let changed = transaction
        .execute(
            &format!(
                "UPDATE registry_data.{table}
                 SET record_revision = $1::bigint,
                     record_lifecycle = 'tombstoned',
                     active_package_revision = DEFAULT,
                     updated_at = transaction_timestamp()
                 WHERE CURRENT OF {TOMBSTONE_CURSOR}"
            ),
            &[&next_revision],
        )
        .await
        .map_err(map_database_error)?;
    if changed != 1 {
        return Err(MutationError::PreconditionFailed);
    }
    Ok(CurrentRow {
        record_uuid: current.record_uuid,
        record_id: current.record_id,
        record_revision: next_revision,
        predecessor_revision: Some(current.record_revision),
        record_lifecycle: "tombstoned".to_owned(),
        before_data: Some(current.data.clone()),
        data: current.data,
    })
}

async fn load_current_row_for_update(
    transaction: &Transaction<'_>,
    request: &MutationRequest<'_>,
) -> Result<CurrentRow, MutationError> {
    let record_id = request.record_id.ok_or(MutationError::InvalidRequest)?;
    if !valid_uuid(record_id) {
        return Err(MutationError::InvalidRequest);
    }
    if request.plan.entity.hierarchy.is_some() {
        crate::hierarchy::acquire_hierarchy_lock(transaction, &request.plan.entity.id)
            .await
            .map_err(map_database_error)?;
    }
    let table = quote_identifier(&request.plan.entity.physical_table);
    let returning = returning_projection(&request.plan.entity);
    let sql = format!(
        "SELECT {returning}
         FROM registry_data.{table}
         WHERE record_id = $1::text::uuid
           AND record_lifecycle = 'active'
         FOR UPDATE"
    );
    let row = transaction
        .query_opt(&sql, &[&record_id])
        .await
        .map_err(map_database_error)?
        .ok_or(MutationError::PreconditionFailed)?;
    row_to_current(&request.plan.entity, &row)
}

async fn load_tombstone_row_for_update(
    transaction: &Transaction<'_>,
    request: &MutationRequest<'_>,
) -> Result<CurrentRow, MutationError> {
    let record_id = request.record_id.ok_or(MutationError::InvalidRequest)?;
    if !valid_uuid(record_id) {
        return Err(MutationError::InvalidRequest);
    }
    if request.plan.entity.hierarchy.is_some() {
        crate::hierarchy::acquire_hierarchy_lock(transaction, &request.plan.entity.id)
            .await
            .map_err(map_database_error)?;
    }
    let table = quote_identifier(&request.plan.entity.physical_table);
    let returning = returning_projection(&request.plan.entity);
    let declare = format!(
        "DECLARE {TOMBSTONE_CURSOR} NO SCROLL CURSOR FOR
         SELECT {returning}
         FROM registry_data.{table}
         WHERE record_id = $1::text::uuid
           AND record_lifecycle = 'active'
         FOR UPDATE"
    );
    transaction
        .execute(&declare, &[&record_id])
        .await
        .map_err(map_database_error)?;
    let fetch = format!("FETCH FORWARD 1 FROM {TOMBSTONE_CURSOR}");
    let row = transaction
        .query_opt(&fetch, &[])
        .await
        .map_err(map_database_error)?
        .ok_or(MutationError::PreconditionFailed)?;
    row_to_current(&request.plan.entity, &row)
}

fn normalize_mutation_body(
    entity: &CompiledEntity,
    body: &MutationBody,
) -> Result<MutationBody, MutationError> {
    match body {
        MutationBody::Create(data) => {
            Ok(MutationBody::Create(normalize_create_data(entity, data)?))
        }
        MutationBody::Patch(operations) => {
            normalize_patch(entity, operations).map(MutationBody::Patch)
        }
        MutationBody::Tombstone => Ok(MutationBody::Tombstone),
    }
}

fn normalize_batch_items(
    entity: &CompiledEntity,
    items: &[BatchMutationItem],
) -> Result<Vec<BatchMutationItem>, MutationError> {
    items
        .iter()
        .enumerate()
        .map(|(index, item)| match item {
            BatchMutationItem::Create(data) => Ok(BatchMutationItem::Create(
                normalize_create_data(entity, data)?,
            )),
            BatchMutationItem::Patch {
                record_id,
                expected_etag,
                patch,
            } => Ok(BatchMutationItem::Patch {
                record_id: record_id.clone(),
                expected_etag: expected_etag.clone(),
                patch: normalize_patch(entity, patch)
                    .map_err(|error| error.in_batch_item(index))?,
            }),
        })
        .collect()
}

fn normalize_create_data(
    entity: &CompiledEntity,
    data: &Map<String, Value>,
) -> Result<Map<String, Value>, MutationError> {
    let mut normalized = Map::new();
    for (api_name, value) in data {
        let field_id = field_id_for_api_name(entity, api_name)?;
        if entity.fields[field_id].generate.is_some() {
            return Err(MutationError::InvalidRequest);
        }
        if normalized
            .insert(field_id.to_owned(), value.clone())
            .is_some()
        {
            return Err(MutationError::InvalidRequest);
        }
    }
    Ok(normalized)
}

fn normalize_patch(
    entity: &CompiledEntity,
    operations: &[PatchOperation],
) -> Result<Vec<PatchOperation>, MutationError> {
    operations
        .iter()
        .enumerate()
        .map(|(index, operation)| normalize_patch_operation(entity, index, operation))
        .collect()
}

fn normalize_patch_operation(
    entity: &CompiledEntity,
    index: usize,
    operation: &PatchOperation,
) -> Result<PatchOperation, MutationError> {
    let normalized_path = |path: &str, write: bool| -> Result<String, MutationError> {
        let api_name = patch_field(path)?;
        let field_id = field_id_for_api_name(entity, &api_name)?;
        if write && entity.is_generated_identifier_immutable(field_id) {
            return Err(patch_location(index, PatchMember::Path));
        }
        Ok(format!("/data/{}", encode_pointer_segment(field_id)))
    };
    Ok(match operation {
        PatchOperation::Add { path, value } => PatchOperation::Add {
            path: normalized_path(path, true)?,
            value: value.clone(),
        },
        PatchOperation::Replace { path, value } => PatchOperation::Replace {
            path: normalized_path(path, true)?,
            value: value.clone(),
        },
        PatchOperation::Remove { path } => PatchOperation::Remove {
            path: normalized_path(path, true)?,
        },
        PatchOperation::Test { path, value } => PatchOperation::Test {
            path: normalized_path(path, false)?,
            value: value.clone(),
        },
    })
}

fn field_id_for_api_name<'a>(
    entity: &'a CompiledEntity,
    api_name: &str,
) -> Result<&'a str, MutationError> {
    let mut matches = entity
        .stored_fields
        .iter()
        .filter(|field| field.logical.api_name == api_name);
    let field = matches.next().ok_or(MutationError::InvalidRequest)?;
    if matches.next().is_some() || !entity.fields.contains_key(&field.logical.id) {
        return Err(MutationError::InvalidRequest);
    }
    Ok(&field.logical.id)
}

/// Assemble the response data map, keeping encrypted members sealed.
///
/// The stored map holds tagged envelope members, and so does the map that
/// enters a held response body: the idempotency cache stores ciphertext, and
/// the single authorized HTTP serve edge opens the members for both fresh and
/// replayed bodies.
///
/// A field a bound disclosure condition names is always omitted. The answer
/// never evaluates the record's state, so a response captured or replayed
/// after the record is marked cannot carry a value from before. The strong
/// entity tag still binds the profile's full readable set, so it matches the
/// tag a read of the record returns.
fn response_data(
    entity: &CompiledEntity,
    data: &Map<String, Value>,
    response_fields: &BTreeSet<String>,
    access_profile: &str,
) -> Result<Map<String, Value>, MutationError> {
    let response_fields =
        &crate::disclosure::plan(entity, access_profile).response_fields(response_fields);
    let mut response = Map::new();
    for (field_id, value) in data {
        if !response_fields.contains(field_id) {
            continue;
        }
        let field = entity
            .stored_fields
            .iter()
            .find(|field| field.logical.id == *field_id)
            .ok_or(MutationError::Unavailable)?;
        if response
            .insert(field.logical.api_name.clone(), value.clone())
            .is_some()
        {
            return Err(MutationError::Unavailable);
        }
    }
    Ok(response)
}

async fn apply_patch_document(
    transaction: &Transaction<'_>,
    request: &MutationRequest<'_>,
    current: &Map<String, Value>,
    membership: Option<&RecordMembership<'_>>,
) -> Result<Map<String, Value>, MutationError> {
    let MutationBody::Patch(operations) = &request.body else {
        return Err(MutationError::InvalidRequest);
    };
    if operations.is_empty() {
        return Err(MutationError::InvalidRequest);
    }
    let profile = selected_profile(request)?;
    let mut materialized = current.clone();
    let mut changed = Map::new();
    let mut mutated = false;
    let mut deferred_topology = Vec::new();
    for (index, operation) in operations.iter().enumerate() {
        let at = |member| patch_location(index, member);
        match operation {
            PatchOperation::Add { path, value } | PatchOperation::Replace { path, value } => {
                let field_id = patch_field(path).map_err(|_| at(PatchMember::Path))?;
                let field = request
                    .plan
                    .entity
                    .fields
                    .get(&field_id)
                    .ok_or_else(|| at(PatchMember::Path))?;
                if !profile.writable_fields.contains(&field_id) {
                    return Err(at(PatchMember::Path));
                }
                if value.is_null() && field.required {
                    return Err(at(PatchMember::Value));
                }
                written_sql_value(&request.plan.entity, field, value)
                    .map_err(|_| at(PatchMember::Value))?;
                if membership.is_some()
                    && matches!(field.field_type, FieldTypeSource::Crs84Polygon { .. })
                {
                    deferred_topology.push((index, &field.field_type, value));
                } else {
                    validate_polygon_topology(transaction, &field.field_type, value, || {
                        at(PatchMember::Value)
                    })
                    .await?;
                }
                materialized.insert(field_id.clone(), value.clone());
                changed.insert(field_id, value.clone());
                mutated = true;
            }
            PatchOperation::Remove { path } => {
                let field_id = patch_field(path).map_err(|_| at(PatchMember::Path))?;
                let field = request
                    .plan
                    .entity
                    .fields
                    .get(&field_id)
                    .ok_or_else(|| at(PatchMember::Path))?;
                if !profile.writable_fields.contains(&field_id) {
                    return Err(at(PatchMember::Path));
                }
                if field.required {
                    return Err(at(PatchMember::Op));
                }
                materialized.insert(field_id.clone(), Value::Null);
                changed.insert(field_id, Value::Null);
                mutated = true;
            }
            PatchOperation::Test { path, value } => {
                let field_id = patch_field(path).map_err(|_| at(PatchMember::Path))?;
                let field = request
                    .plan
                    .entity
                    .fields
                    .get(&field_id)
                    .ok_or_else(|| at(PatchMember::Path))?;
                if !testable_fields(request, profile).contains(&field_id) {
                    return Err(at(PatchMember::Path));
                }
                if field.encryption.is_some() {
                    // The stored member is an opaque envelope, so a test
                    // against it can neither pass nor fail honestly; the
                    // operation is refused instead of misreporting.
                    return Err(at(PatchMember::Op));
                }
                if materialized.get(&field_id) != Some(value) {
                    return Err(MutationError::Conflict);
                }
            }
        }
    }
    if !mutated {
        return Err(MutationError::InvalidRequest);
    }
    if let Some(membership) = membership {
        // The patch interpreter has validated the values and run the tests.
        // Check its final key before asking PostgreSQL to check topology.
        membership.authorize_proposed(&materialized)?;
        for (index, field_type, value) in deferred_topology {
            validate_polygon_topology(transaction, field_type, value, || {
                patch_location(index, PatchMember::Value)
            })
            .await?;
        }
    }
    Ok(changed)
}

pub fn parse_json_patch_document(value: Value) -> Result<Vec<PatchOperation>, MutationError> {
    let operations = value.as_array().ok_or(MutationError::InvalidRequest)?;
    if operations.is_empty() || operations.len() > 128 {
        return Err(MutationError::InvalidRequest);
    }
    operations
        .iter()
        .enumerate()
        .map(|(index, operation)| {
            let at = |member| {
                MutationError::InvalidRequestAt(RequestLocation::patch_operation(index, member))
            };
            let object = operation.as_object().ok_or_else(|| at(None))?;
            let op = object
                .get("op")
                .and_then(Value::as_str)
                .ok_or_else(|| at(Some(PatchMember::Op)))?;
            let path = object
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| at(Some(PatchMember::Path)))?;
            match op {
                "add" | "replace" | "test" if object.len() == 3 && object.contains_key("value") => {
                    let value = object["value"].clone();
                    match op {
                        "add" => Ok(PatchOperation::Add {
                            path: path.to_owned(),
                            value,
                        }),
                        "replace" => Ok(PatchOperation::Replace {
                            path: path.to_owned(),
                            value,
                        }),
                        "test" => Ok(PatchOperation::Test {
                            path: path.to_owned(),
                            value,
                        }),
                        _ => unreachable!(),
                    }
                }
                "remove" if object.len() == 2 => Ok(PatchOperation::Remove {
                    path: path.to_owned(),
                }),
                // A member beside the fixed ones is caller-named, so the
                // location stops at the operation.
                "add" | "replace" | "test" if !object.contains_key("value") => {
                    Err(at(Some(PatchMember::Value)))
                }
                "add" | "replace" | "test" | "remove" => Err(at(None)),
                _ => Err(at(Some(PatchMember::Op))),
            }
        })
        .collect()
}

fn patch_field(path: &str) -> Result<String, MutationError> {
    let suffix = path
        .strip_prefix("/data/")
        .ok_or(MutationError::InvalidRequest)?;
    if suffix.is_empty() || suffix.contains('/') {
        return Err(MutationError::InvalidRequest);
    }
    decode_pointer_segment(suffix)
}

fn decode_pointer_segment(value: &str) -> Result<String, MutationError> {
    let mut decoded = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(character) = chars.next() {
        if character != '~' {
            decoded.push(character);
            continue;
        }
        match chars.next() {
            Some('0') => decoded.push('~'),
            Some('1') => decoded.push('/'),
            _ => return Err(MutationError::InvalidRequest),
        }
    }
    Ok(decoded)
}

fn encode_pointer_segment(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}

fn returning_projection(entity: &CompiledEntity) -> String {
    let mut expressions = vec![
        "record_id::text".to_owned(),
        "record_revision".to_owned(),
        "record_lifecycle".to_owned(),
    ];
    expressions.extend(entity.fields.values().map(field_json_projection));
    expressions.join(", ")
}

pub(crate) fn field_json_projection(field: &crate::model::CompiledField) -> String {
    let column = quote_identifier(&field.physical_name);
    if field.encryption.is_some() {
        // PostgreSQL wraps long base64 output at 76 characters. Strip those
        // transport newlines before row decode turns the envelope into its
        // tagged JSON member. No plaintext cast exists for this column.
        return format!("to_jsonb(replace(encode({column}, 'base64'), E'\\n', ''))");
    }
    match field.field_type {
        FieldTypeSource::Decimal { .. } => format!("to_jsonb({column}::text)"),
        _ => format!("to_jsonb({column})"),
    }
}

/// Decode one encrypted column's projected base64 into the tagged JSON member.
/// A null projection stays null; anything but a base64 string is refused.
pub(crate) fn envelope_member_from_projection(value: Value) -> Result<Value, MutationError> {
    use base64::Engine as _;
    if value.is_null() {
        return Ok(Value::Null);
    }
    let encoded = value.as_str().ok_or(MutationError::Unavailable)?;
    // PostgreSQL's base64 encoding breaks its output every 76 characters;
    // those line breaks carry no data.
    let envelope = base64::engine::general_purpose::STANDARD
        .decode(encoded.replace('\n', ""))
        .map_err(|_| MutationError::Unavailable)?;
    Ok(envelope_member_json(&envelope))
}

fn row_to_current(
    entity: &CompiledEntity,
    row: &tokio_postgres::Row,
) -> Result<CurrentRow, MutationError> {
    let record_id = row
        .try_get::<_, String>(0)
        .map_err(|_| MutationError::Unavailable)?;
    let record_revision = row
        .try_get::<_, i64>(1)
        .map_err(|_| MutationError::Unavailable)?;
    let record_lifecycle = row
        .try_get::<_, String>(2)
        .map_err(|_| MutationError::Unavailable)?;
    let record_uuid = Uuid::parse_str(&record_id).map_err(|_| MutationError::Unavailable)?;
    if record_uuid.to_string() != record_id
        || record_revision <= 0
        || !matches!(record_lifecycle.as_str(), "active" | "tombstoned")
        || row.len() != entity.fields.len() + 3
    {
        return Err(MutationError::Unavailable);
    }
    let mut data = Map::new();
    for (index, field) in entity.fields.values().enumerate() {
        let value = row
            .try_get::<_, Option<Value>>(index + 3)
            .map_err(|_| MutationError::Unavailable)?
            .unwrap_or(Value::Null);
        // Encrypted columns project their base64 envelope; the row keeps the
        // tagged member, unopened, so journal snapshots and captured rows
        // canonicalize byte-identically. Opening happens at the response edge.
        let value = if field.encryption.is_some() {
            envelope_member_from_projection(value)?
        } else {
            value
        };
        data.insert(field.id.clone(), value);
    }
    Ok(CurrentRow {
        record_uuid,
        record_id,
        record_revision,
        predecessor_revision: None,
        record_lifecycle,
        before_data: None,
        data,
    })
}

fn validate_request(
    request: &MutationRequest<'_>,
    expected: &ExpectedRegistryIdentity,
) -> Result<(), MutationError> {
    expected
        .validate()
        .map_err(|_| MutationError::InvalidRequest)?;
    request
        .claims
        .validate()
        .map_err(|_| MutationError::InvalidRequest)?;
    let profile = selected_profile(request)?;
    let submitted_fields = request.body.submitted_fields()?;
    if request.claims.task_grant().is_some()
        || request.claims.entity_id() != request.plan.entity.id
        || request.claims.principal().is_none()
        || request.plan.route.id.is_empty()
        || request.plan.route.id.len() > MAX_LOGICAL_ID_BYTES
        || request.plan.entity.id.is_empty()
        || request.plan.entity.id.len() > MAX_LOGICAL_ID_BYTES
        || submitted_fields
            .iter()
            .any(|field| !request.plan.entity.fields.contains_key(field))
        || submitted_fields
            .iter()
            .any(|field| !profile.writable_fields.contains(field))
        || request.response_fields.is_empty()
        || !request.response_fields.is_subset(&profile.readable_fields)
    {
        return Err(MutationError::InvalidRequest);
    }
    match request.plan.route.operation {
        Operation::Create
            if request.record_id.is_none()
                && request.expected_etag.is_none()
                && matches!(request.body, MutationBody::Create(_)) =>
        {
            let MutationBody::Create(data) = &request.body else {
                unreachable!("create request body matched above")
            };
            if let Some(field) = request.plan.entity.fields.values().find(|field| {
                field.required && field.generate.is_none() && !data.contains_key(&field.id)
            }) {
                return Err(MutationError::InvalidRequestAt(data_field_location(
                    &request.plan.entity,
                    profile,
                    &field.id,
                )));
            }
        }
        Operation::Patch
            if request.record_id.is_some_and(valid_uuid)
                && request.expected_etag.is_some_and(valid_strong_etag)
                && matches!(&request.body, MutationBody::Patch(operations) if !operations.is_empty()) =>
            {}
        Operation::Tombstone
            if request.record_id.is_some_and(valid_uuid)
                && request.expected_etag.is_some_and(valid_strong_etag)
                && matches!(request.body, MutationBody::Tombstone) => {}
        _ => return Err(MutationError::InvalidRequest),
    }
    if let MutationBody::Create(data) = &request.body {
        for (field_id, value) in data {
            let field = &request.plan.entity.fields[field_id];
            let location = || {
                MutationError::InvalidRequestAt(data_field_location(
                    &request.plan.entity,
                    profile,
                    field_id,
                ))
            };
            if value.is_null() && field.required {
                return Err(location());
            }
            written_sql_value(&request.plan.entity, field, value).map_err(|_| location())?;
        }
    }
    Ok(())
}

/// Refuse the first submitted name the selected grant does not admit, before
/// any other member check reads the body. An unknown name and a name the
/// grant withholds take the same branch, so neither the refusal nor its
/// location depends on whether a withheld field exists: a create body stops
/// at `/data`, and a patch operation at its own `path`.
fn admit_submitted_names(
    plan: &MutationPlan,
    claims: &ClaimContext,
    body: &MutationBody,
) -> Result<(), MutationError> {
    // A request refused for who is asking, not for what it sent, is refused
    // unlocated by `validate_request`: a profile without an entry, a missing
    // principal, or a route that does not serve the profile.
    let Some(profile) = plan.entity.access_profiles.get(claims.access_profile()) else {
        return Ok(());
    };
    if claims.principal().is_none()
        || claims.entity_id() != plan.entity.id
        || !plan
            .route
            .access_profiles
            .iter()
            .any(|candidate| candidate == claims.access_profile())
    {
        return Ok(());
    }
    let testable = crate::disclosure::plan(&plan.entity, claims.access_profile())
        .response_fields(&profile.readable_fields);
    let admitted = |api_name: &str, write: bool| {
        field_id_for_api_name(&plan.entity, api_name).is_ok_and(|field_id| {
            if write {
                profile.writable_fields.contains(field_id)
            } else {
                testable.contains(field_id)
            }
        })
    };
    match body {
        MutationBody::Create(data) => {
            if data.keys().any(|api_name| !admitted(api_name, true)) {
                return Err(MutationError::InvalidRequestAt(RequestLocation::data()));
            }
        }
        MutationBody::Patch(operations) => {
            for (index, operation) in operations.iter().enumerate() {
                let (path, write) = match operation {
                    PatchOperation::Add { path, .. }
                    | PatchOperation::Replace { path, .. }
                    | PatchOperation::Remove { path } => (path, true),
                    PatchOperation::Test { path, .. } => (path, false),
                };
                if !patch_field(path).is_ok_and(|api_name| admitted(&api_name, write)) {
                    return Err(patch_location(index, PatchMember::Path));
                }
            }
        }
        MutationBody::Tombstone => {}
    }
    Ok(())
}

/// Name one field of a create body only when the grant admits writing it.
fn data_field_location(
    entity: &CompiledEntity,
    profile: &AccessProfileSource,
    field_id: &str,
) -> RequestLocation {
    entity
        .stored_fields
        .iter()
        .find(|field| field.logical.id == field_id)
        .filter(|_| profile.writable_fields.contains(field_id))
        .map_or_else(RequestLocation::data, |field| {
            RequestLocation::data_field(&field.logical.api_name)
        })
}

fn patch_location(index: usize, member: PatchMember) -> MutationError {
    MutationError::InvalidRequestAt(RequestLocation::patch_operation(index, Some(member)))
}

impl BatchMutationItem {
    fn operation(&self) -> Operation {
        match self {
            Self::Create(_) => Operation::Create,
            Self::Patch { .. } => Operation::Patch,
        }
    }

    fn request_parts(&self) -> (Option<&str>, Option<&str>, MutationBody) {
        match self {
            Self::Create(data) => (None, None, MutationBody::Create(data.clone())),
            Self::Patch {
                record_id,
                expected_etag,
                patch,
            } => (
                Some(record_id),
                Some(expected_etag),
                MutationBody::Patch(patch.clone()),
            ),
        }
    }

    fn canonical_json(&self) -> Value {
        match self {
            Self::Create(data) => json!({"operation": "create", "data": data}),
            Self::Patch {
                record_id,
                expected_etag,
                patch,
            } => json!({
                "operation": "patch",
                "recordId": record_id,
                "ifMatch": expected_etag,
                "patch": mutation_body_json(&MutationBody::Patch(patch.clone())),
            }),
        }
    }
}

fn validate_batch_request(
    request: &BatchMutationRequest<'_>,
    expected: &ExpectedRegistryIdentity,
) -> Result<(), MutationError> {
    expected
        .validate()
        .map_err(|_| MutationError::InvalidRequest)?;
    request
        .claims
        .validate()
        .map_err(|_| MutationError::InvalidRequest)?;
    let batch = request
        .plan
        .entity
        .batch
        .as_ref()
        .ok_or(MutationError::InvalidRequest)?;
    let profile = request
        .plan
        .entity
        .access_profiles
        .get(request.claims.access_profile())
        .ok_or(MutationError::InvalidRequest)?;
    // An `import` route executes only as a chunk of a durable ingestion run,
    // whose binding the transaction checks under the run lock.
    let bulk_route = match request.plan.route.operation {
        Operation::Batch => true,
        Operation::Import => request.ingestion.is_some(),
        _ => false,
    };
    if !bulk_route
        || request.plan.route.method != HttpMethod::Post
        || request.claims.entity_id() != request.plan.entity.id
        || request.claims.principal().is_none()
        || !profile.operations.contains(&request.plan.route.operation)
        || !request
            .plan
            .route
            .access_profiles
            .iter()
            .any(|candidate| candidate == request.claims.access_profile())
        || request.items.is_empty()
        || request.items.len() > usize::from(batch.maximum_items)
        || request.body_bytes == 0
        || request.body_bytes > batch.maximum_bytes as usize
        || request.response_fields.is_empty()
        || !request.response_fields.is_subset(&profile.readable_fields)
    {
        return Err(MutationError::InvalidRequest);
    }

    for (index, item) in request.items.iter().enumerate() {
        let item_granted = match request.plan.route.operation {
            Operation::Import => item.operation() == Operation::Create,
            _ => profile.operations.contains(&item.operation()),
        };
        if !item_granted
            || item.operation() == Operation::Patch
                && request.plan.entity.mutation_mode != MutationMode::Mutable
        {
            return Err(MutationError::InvalidRequestAt(
                RequestLocation::batch_item(index, Some(BatchItemMember::Operation)),
            ));
        }
        let item_plan = request
            .plan
            .batch_item(item.operation(), request.claims.access_profile())?;
        let (record_id, expected_etag, body) = item.request_parts();
        let item_request = MutationRequest {
            plan: &item_plan,
            idempotency_key: request.idempotency_key,
            claims: request.claims,
            record_id,
            expected_etag,
            body,
            response_fields: request.response_fields.clone(),
            representation: RecordRepresentation::Json,
            correlation: request.correlation.clone(),
        };
        validate_request(&item_request, expected).map_err(|error| error.in_batch_item(index))?;
        if let MutationBody::Patch(operations) = &item_request.body {
            validate_patch_static(&item_request, operations)
                .map_err(|error| error.in_batch_item(index))?;
        }
    }
    Ok(())
}

/// The fields a JSON Patch `test` may compare. A field a bound disclosure
/// condition names is never testable, whatever the record's state: a test
/// against a withheld value would answer a guess about it.
fn testable_fields(
    request: &MutationRequest<'_>,
    profile: &AccessProfileSource,
) -> BTreeSet<String> {
    crate::disclosure::plan(&request.plan.entity, request.claims.access_profile())
        .response_fields(&profile.readable_fields)
}

fn validate_patch_static(
    request: &MutationRequest<'_>,
    operations: &[PatchOperation],
) -> Result<(), MutationError> {
    let profile = selected_profile(request)?;
    let mut mutated = false;
    for (index, operation) in operations.iter().enumerate() {
        let at = |member| patch_location(index, member);
        let path = match operation {
            PatchOperation::Add { path, .. }
            | PatchOperation::Replace { path, .. }
            | PatchOperation::Remove { path }
            | PatchOperation::Test { path, .. } => path,
        };
        let field_id = patch_field(path).map_err(|_| at(PatchMember::Path))?;
        let field = request
            .plan
            .entity
            .fields
            .get(&field_id)
            .ok_or_else(|| at(PatchMember::Path))?;
        match operation {
            PatchOperation::Add { value, .. } | PatchOperation::Replace { value, .. } => {
                if !profile.writable_fields.contains(&field_id) {
                    return Err(at(PatchMember::Path));
                }
                if value.is_null() && field.required {
                    return Err(at(PatchMember::Value));
                }
                written_sql_value(&request.plan.entity, field, value)
                    .map_err(|_| at(PatchMember::Value))?;
                mutated = true;
            }
            PatchOperation::Remove { .. } => {
                if !profile.writable_fields.contains(&field_id) {
                    return Err(at(PatchMember::Path));
                }
                if field.required {
                    return Err(at(PatchMember::Op));
                }
                mutated = true;
            }
            PatchOperation::Test { value, .. } => {
                if !testable_fields(request, profile).contains(&field_id) {
                    return Err(at(PatchMember::Path));
                }
                if !value.is_null() {
                    sql_value(value, &field.field_type).map_err(|_| at(PatchMember::Value))?;
                }
            }
        }
    }
    if !mutated {
        return Err(MutationError::InvalidRequest);
    }
    Ok(())
}

fn selected_profile<'a>(
    request: &'a MutationRequest<'a>,
) -> Result<&'a AccessProfileSource, MutationError> {
    let profile = request
        .plan
        .entity
        .access_profiles
        .get(request.claims.access_profile())
        .ok_or(MutationError::InvalidRequest)?;
    if !request
        .plan
        .route
        .access_profiles
        .iter()
        .any(|candidate| candidate == request.claims.access_profile())
    {
        return Err(MutationError::InvalidRequest);
    }
    Ok(profile)
}

fn canonical_request_digest(request: &MutationRequest<'_>) -> Result<[u8; 32], MutationError> {
    let canonical = canonicalize_json(&json!({
        "method": method_name(request.plan.route.method),
        "route": request.plan.route.path,
        "targetRecord": request.record_id,
        "expectedEtag": request.expected_etag,
        "mutationBody": mutation_body_json(&request.body),
        "responseRepresentation": request.representation.content_type(),
    }))
    .map_err(|_| MutationError::InvalidRequest)?;
    Ok(Sha256::digest(canonical).into())
}

fn canonical_batch_request_digest(
    request: &BatchMutationRequest<'_>,
) -> Result<[u8; 32], MutationError> {
    let canonical = canonicalize_json(&json!({
        "method": method_name(request.plan.route.method),
        "route": request.plan.route.path,
        "changeContextDigest": request.change_context.as_ref().map(|context| hex_bytes(&context.digest())),
        "items": request.items.iter().map(BatchMutationItem::canonical_json).collect::<Vec<_>>(),
    }))
    .map_err(|_| MutationError::InvalidRequest)?;
    Ok(Sha256::digest(canonical).into())
}

impl MutationBody {
    fn submitted_fields(&self) -> Result<Vec<String>, MutationError> {
        match self {
            Self::Create(data) => Ok(data.keys().cloned().collect()),
            Self::Patch(operations) => operations
                .iter()
                .filter_map(|operation| match operation {
                    PatchOperation::Add { path, .. }
                    | PatchOperation::Replace { path, .. }
                    | PatchOperation::Remove { path } => Some(patch_field(path)),
                    PatchOperation::Test { .. } => None,
                })
                .collect(),
            Self::Tombstone => Ok(Vec::new()),
        }
    }
}

fn mutation_body_json(body: &MutationBody) -> Value {
    match body {
        MutationBody::Create(data) => json!({"create": data}),
        MutationBody::Patch(operations) => Value::Array(
            operations
                .iter()
                .map(|operation| match operation {
                    PatchOperation::Add { path, value } => {
                        json!({"op": "add", "path": path, "value": value})
                    }
                    PatchOperation::Replace { path, value } => {
                        json!({"op": "replace", "path": path, "value": value})
                    }
                    PatchOperation::Remove { path } => json!({"op": "remove", "path": path}),
                    PatchOperation::Test { path, value } => {
                        json!({"op": "test", "path": path, "value": value})
                    }
                })
                .collect(),
        ),
        MutationBody::Tombstone => json!({"tombstone": true}),
    }
}

pub(crate) fn valid_strong_etag(value: &str) -> bool {
    value.len() > 7
        && value.len() <= 256
        && value.starts_with("\"breg-")
        && value.ends_with('"')
        && value.as_bytes()[1..value.len() - 1]
            .iter()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x7e))
}

fn record_reference(
    profile: &AuditProfile,
    package_revision: &str,
    record_id: &str,
) -> Result<String, MutationError> {
    profile
        .key_hasher()
        .audit_reference_hash("breg-record-v1", package_revision, record_id)
        .map_err(|_| MutationError::Unavailable)
}

/// The SQL text of a value written to `field`, refusing a link key an
/// external view could not send to its source. Every record write passes
/// through here, so the check holds on each write path.
fn written_sql_value(
    entity: &CompiledEntity,
    field: &CompiledField,
    value: &Value,
) -> Result<Option<String>, MutationError> {
    if link_key_refused(entity, &field.id, value) {
        return Err(MutationError::InvalidRequest);
    }
    sql_value(value, &field.field_type)
}

/// Check topology only after bounding the geometry. The flags overload avoids
/// emitting PostGIS NOTICEs containing coordinates of invalid geometries.
async fn validate_polygon_topology(
    client: &(impl GenericClient + Sync),
    field_type: &FieldTypeSource,
    value: &Value,
    invalid: impl FnOnce() -> MutationError,
) -> Result<(), MutationError> {
    if !matches!(field_type, FieldTypeSource::Crs84Polygon { .. }) || value.is_null() {
        return Ok(());
    }
    if !validate_field_value(FieldValue::Json(value), field_type) {
        return Err(invalid());
    }
    use crate::generated_ddl::POSTGIS_EXTENSION_SCHEMA;
    let row = client
        .query_one(
            &format!(
                "SELECT {POSTGIS_EXTENSION_SCHEMA}.ST_IsValid(
            {POSTGIS_EXTENSION_SCHEMA}.ST_GeomFromGeoJSON($1::jsonb), 0)"
            ),
            &[value],
        )
        .await
        .map_err(map_database_error)?;
    if !row.try_get::<_, bool>(0).map_err(map_database_error)? {
        return Err(invalid());
    }
    Ok(())
}

async fn check_action_input_constraints(
    client: &(impl GenericClient + Sync),
    action: &CompiledAction,
    inputs: &Map<String, Value>,
) -> Result<(), MutationError> {
    crate::input_patterns::check_input_patterns(client, action, inputs).await?;
    for input in &action.inputs {
        if let Some(value) = inputs.get(&input.id) {
            validate_polygon_topology(client, &input.field_type, value, || {
                MutationError::InvalidRequestAt(RequestLocation::action_input(&input.api_name))
            })
            .await?;
        }
    }
    Ok(())
}

/// Evaluate conditional `requiredWhen` / `allowedWhen` rules declared or derived
/// on Action inputs using the unified two-valued predicate evaluator.
pub(crate) fn action_profile_discloses_derived_rules(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    access_profile: &str,
) -> bool {
    if action.handler.is_some() {
        return false;
    }
    action.effects.iter().all(|effect| {
        registry
            .entities()
            .get(&effect.target.entity_id)
            .is_some_and(|entity| {
                crate::predicate::profile_reads_every_field_rule(entity, access_profile)
            })
    })
}

pub(crate) fn check_action_input_field_rules(
    action: &CompiledAction,
    registry: &CompiledRegistry,
    inputs: &Map<String, Value>,
    trusted_now: time::OffsetDateTime,
    disclose_derived_rules: bool,
) -> Result<(), MutationError> {
    use registry_platform_predicate::{
        allowed_when_satisfied, required_when_satisfied, CheckedPredicate, EvalContext,
    };

    let has_rules = action.inputs.iter().any(|input| {
        input.required_when.is_some()
            || input.allowed_when.is_some()
            || input.derived_required_when.is_some()
            || input.derived_allowed_when.is_some()
    });
    if !has_rules {
        return Ok(());
    }

    let subject_types = action
        .inputs
        .iter()
        .map(|input| {
            (
                input.id.clone(),
                crate::predicate::breg_neutral_type(&input.field_type),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let needs_today = action.inputs.iter().any(|input| {
        [
            input.required_when.as_ref(),
            input.allowed_when.as_ref(),
            input.derived_required_when.as_ref(),
            input.derived_allowed_when.as_ref(),
        ]
        .into_iter()
        .flatten()
        .any(|expr| expr.uses_today())
    });
    let ctx = if needs_today {
        let today = crate::predicate::registry_local_date(registry, trusted_now)
            .ok_or(MutationError::Unavailable)?;
        EvalContext::with_today(today)
    } else {
        EvalContext::empty()
    };

    let make_checked = |expr: &registry_platform_predicate::PredicateExpr| CheckedPredicate {
        expr: expr.clone(),
        subject_types: subject_types.clone(),
        referenced_subjects: expr.subjects(),
        referenced_inputs: expr.inputs(),
        uses_today: expr.uses_today(),
    };
    let refuse = |input: &crate::model::CompiledActionInput, rule: Option<&'static str>| {
        MutationError::FieldRuleFailed(Box::new(FieldRuleFailure {
            field_path: Some(format!(
                "/{}",
                registry_platform_yaml::escape_pointer_segment(&input.api_name)
            )),
            rule,
            constraint: None,
        }))
    };

    for input in &action.inputs {
        if let Some(expr) = &input.required_when {
            if !required_when_satisfied(&make_checked(expr), &input.id, inputs, &ctx) {
                return Err(refuse(input, Some("required-when")));
            }
        }
        if let Some(expr) = &input.allowed_when {
            if !allowed_when_satisfied(&make_checked(expr), &input.id, inputs, &ctx) {
                return Err(refuse(input, Some("allowed-when")));
            }
        }
        if let Some(expr) = &input.derived_required_when {
            if !required_when_satisfied(&make_checked(expr), &input.id, inputs, &ctx) {
                return Err(refuse(
                    input,
                    disclose_derived_rules.then_some("required-when"),
                ));
            }
        }
        if let Some(expr) = &input.derived_allowed_when {
            if !allowed_when_satisfied(&make_checked(expr), &input.id, inputs, &ctx) {
                return Err(refuse(
                    input,
                    disclose_derived_rules.then_some("allowed-when"),
                ));
            }
        }
    }
    Ok(())
}

/// Whether `value` written to `field_id` is a link key an external view could
/// not send to its source. Proposal preparation and action input apply it
/// beside the type check, so a malformed key is refused before anything is
/// stored rather than at apply time.
pub(crate) fn link_key_refused(entity: &CompiledEntity, field_id: &str, value: &Value) -> bool {
    entity.external_link_fields.contains(field_id)
        && matches!(value, Value::String(key) if !crate::external_views::link_key_acceptable(key))
}

pub(crate) fn sql_value(
    value: &Value,
    field_type: &FieldTypeSource,
) -> Result<Option<String>, MutationError> {
    if value.is_null() {
        return Ok(None);
    }
    if !validate_field_value(FieldValue::Json(value), field_type) {
        return Err(MutationError::InvalidRequest);
    }
    let value = match field_type {
        FieldTypeSource::Boolean => value.as_bool().map(|value| value.to_string()),
        FieldTypeSource::Int64 => value.as_i64().map(|value| value.to_string()),
        FieldTypeSource::Decimal { .. } => value.as_str().map(str::to_owned),
        FieldTypeSource::String { .. }
        | FieldTypeSource::Text { .. }
        | FieldTypeSource::VocabularyCode { .. }
        | FieldTypeSource::Date
        | FieldTypeSource::Timestamp
        | FieldTypeSource::Uuid
        | FieldTypeSource::Reference { .. } => value.as_str().map(str::to_owned),
        FieldTypeSource::Crs84Point { .. }
        | FieldTypeSource::Crs84Polygon { .. }
        | FieldTypeSource::Structured { .. } => canonicalize_json(value)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok().filter(|_| !value.is_null())),
    }
    .ok_or(MutationError::InvalidRequest)?;
    Ok(Some(value))
}

pub(crate) fn typed_parameter(index: usize, field_type: &FieldTypeSource) -> String {
    let cast = match field_type {
        FieldTypeSource::Boolean => "boolean",
        FieldTypeSource::String { .. }
        | FieldTypeSource::Text { .. }
        | FieldTypeSource::VocabularyCode { .. } => "text",
        FieldTypeSource::Int64 => "bigint",
        FieldTypeSource::Decimal {
            precision, scale, ..
        } => {
            return format!("${index}::text::numeric({precision},{scale})");
        }
        FieldTypeSource::Date => "date",
        FieldTypeSource::Timestamp => "timestamptz",
        FieldTypeSource::Uuid | FieldTypeSource::Reference { .. } => "uuid",
        FieldTypeSource::Crs84Point { .. }
        | FieldTypeSource::Crs84Polygon { .. }
        | FieldTypeSource::Structured { .. } => "jsonb",
    };
    format!("${index}::text::{cast}")
}

fn mutation_trigger(operation: Operation) -> EventTrigger {
    match operation {
        Operation::Create => EventTrigger::Created,
        Operation::Patch => EventTrigger::Patched,
        Operation::Tombstone => EventTrigger::Tombstoned,
        _ => unreachable!("mutation plans admit only create, patch, and tombstone"),
    }
}

fn mutation_kind(operation: Operation) -> &'static str {
    match operation {
        Operation::Create => "create",
        Operation::Patch => "patch",
        Operation::Tombstone => "tombstone",
        _ => unreachable!("mutation plans admit only create, patch, and tombstone"),
    }
}

#[derive(Clone, Copy)]
enum ConstraintTiming {
    Deferred,
    Immediate,
}

impl ConstraintTiming {
    fn as_sql(self) -> &'static str {
        match self {
            Self::Deferred => "DEFERRED",
            Self::Immediate => "IMMEDIATE",
        }
    }
}

async fn set_temporal_exclusion_constraints(
    transaction: &Transaction<'_>,
    entity: &CompiledEntity,
    constraint_names: &[String],
    timing: ConstraintTiming,
) -> Result<(), MutationError> {
    if constraint_names.is_empty() {
        return Ok(());
    }
    validate_temporal_exclusion_constraints(transaction, entity, constraint_names).await?;
    let qualified = constraint_names
        .iter()
        .map(|name| format!("registry_data.{}", quote_identifier(name)))
        .collect::<Vec<_>>()
        .join(", ");
    transaction
        .batch_execute(&format!("SET CONSTRAINTS {qualified} {}", timing.as_sql()))
        .await
        .map_err(map_database_error)?;
    Ok(())
}

async fn validate_temporal_exclusion_constraints(
    transaction: &Transaction<'_>,
    entity: &CompiledEntity,
    constraint_names: &[String],
) -> Result<(), MutationError> {
    if !valid_physical_identifier(&entity.physical_table)
        || constraint_names
            .iter()
            .any(|name| !valid_physical_identifier(name))
    {
        return Err(MutationError::InvalidRequest);
    }
    let rows = transaction
        .query(
            "SELECT constraint_row.conname
               FROM pg_catalog.pg_constraint AS constraint_row
               JOIN pg_catalog.pg_class AS relation
                 ON relation.oid = constraint_row.conrelid
               JOIN pg_catalog.pg_namespace AS namespace
                 ON namespace.oid = relation.relnamespace
              WHERE namespace.nspname = 'registry_data'
                AND relation.relname = $1
                AND constraint_row.conname = ANY($2)
                AND constraint_row.contype = 'x'
                AND constraint_row.condeferrable",
            &[&entity.physical_table, &constraint_names],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let found = rows
        .iter()
        .map(|row| row.get::<_, String>(0))
        .collect::<BTreeSet<_>>();
    if found.len() != constraint_names.len()
        || constraint_names
            .iter()
            .any(|name| !found.contains(name.as_str()))
    {
        return Err(MutationError::Unavailable);
    }
    Ok(())
}

fn method_name(method: HttpMethod) -> &'static str {
    match method {
        HttpMethod::Delete => "DELETE",
        HttpMethod::Get => "GET",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Post => "POST",
    }
}

#[derive(Clone, Copy)]
enum ConstraintDisclosure<'a> {
    DeclaredFields {
        physical_names: &'a BTreeMap<String, String>,
        readable_fields: &'a BTreeSet<String>,
    },
    ProposalApplication,
}

/// The physical name prefix the compiler gives every declared constraint. Of
/// those, only `compare`, `int-range` and `vocabulary` are stored as a CHECK:
/// a unique or temporal constraint fails with its own SQLSTATE.
const DECLARED_CONSTRAINT_PREFIX: &str = "breg_c_";

fn map_field_database_error(
    error: tokio_postgres::Error,
    entity: &CompiledEntity,
    disclosure: Option<ConstraintDisclosure<'_>>,
) -> MutationError {
    if violates_record_disclosure_policy(&error, entity) {
        return MutationError::WriteOutsideBoundary;
    }
    if matches!(disclosure, Some(ConstraintDisclosure::ProposalApplication))
        && (error.code() == Some(&SqlState::UNIQUE_VIOLATION)
            || violates_declared_non_overlap(&error))
    {
        return MutationError::ProposalUniqueConflict;
    }
    if error.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE) {
        if let Some(constraint) = error.as_db_error().and_then(|error| error.constraint()) {
            if crate::membership::is_within_update_constraint(constraint) {
                return MutationError::WriteOutsideBoundary;
            }
        }
    }
    if error.code() == Some(&SqlState::CHECK_VIOLATION) {
        if let Some(constraint) = error.as_db_error().and_then(|error| error.constraint()) {
            if entity.hierarchy.is_some() {
                match crate::hierarchy::classify_constraint(&entity.id, constraint) {
                    Some(crate::hierarchy::HierarchyConstraintKind::Cycle) => {
                        return MutationError::HierarchyCycle;
                    }
                    Some(crate::hierarchy::HierarchyConstraintKind::TooDeep) => {
                        return MutationError::HierarchyTooDeep;
                    }
                    Some(crate::hierarchy::HierarchyConstraintKind::MoveTooLarge) => {
                        return MutationError::HierarchyMoveTooLarge;
                    }
                    None => {}
                }
            }
            for field in entity.fields.values() {
                if field.pattern.is_some()
                    && constraint
                        == crate::generated_ddl::field_pattern_constraint_name(
                            &entity.id, &field.id,
                        )
                {
                    let api_name = entity
                        .api_field_name(&field.id)
                        .unwrap_or(&field.id)
                        .to_owned();
                    return MutationError::FieldPatternViolation {
                        entity_id: entity.id.clone(),
                        field_id: field.id.clone(),
                        api_name,
                    };
                }
                for (kind, expr) in [
                    ("required-when", field.required_when.as_ref()),
                    ("allowed-when", field.allowed_when.as_ref()),
                ] {
                    let Some(expr) = expr else {
                        continue;
                    };
                    if constraint
                        == crate::predicate::field_rule_constraint_name(&entity.id, &field.id, kind)
                    {
                        let disclose_rule = matches!(
                            disclosure,
                            Some(ConstraintDisclosure::DeclaredFields {
                                readable_fields, ..
                            }) if crate::predicate::field_rule_is_readable(
                                readable_fields, &field.id, expr
                            )
                        );
                        let failure = if disclose_rule {
                            let api_name = entity.api_field_name(&field.id).unwrap_or(&field.id);
                            FieldRuleFailure {
                                field_path: Some(format!(
                                    "/{}",
                                    registry_platform_yaml::escape_pointer_segment(api_name)
                                )),
                                rule: Some(kind),
                                constraint: Some(FieldRuleConstraint {
                                    record_type: entity.id.clone(),
                                    constraint_id: crate::predicate::field_rule_id(&field.id, kind),
                                    field: Some(field.id.clone()),
                                    left: None,
                                    right: None,
                                }),
                            }
                        } else {
                            FieldRuleFailure {
                                field_path: None,
                                rule: None,
                                constraint: None,
                            }
                        };
                        return MutationError::FieldRuleFailed(Box::new(failure));
                    }
                }
            }
            if let Some(ConstraintDisclosure::DeclaredFields {
                physical_names,
                readable_fields,
            }) = disclosure
            {
                for (constraint_id, declared) in &entity.constraints {
                    if physical_names
                        .get(constraint_id)
                        .is_none_or(|physical| physical != constraint)
                    {
                        continue;
                    }
                    let violation = match declared {
                        crate::contract::ConstraintSource::Compare { left, right, .. }
                            if readable_fields.contains(left)
                                && readable_fields.contains(right) =>
                        {
                            let api_name = entity.api_field_name(left).unwrap_or(left);
                            Some(RowLocalConstraintViolation::Compare {
                                record_type: entity.id.clone(),
                                constraint_id: constraint_id.clone(),
                                left: left.clone(),
                                right: right.clone(),
                                field_path: format!(
                                    "/{}",
                                    registry_platform_yaml::escape_pointer_segment(api_name)
                                ),
                            })
                        }
                        crate::contract::ConstraintSource::IntRange { field, .. }
                            if readable_fields.contains(field) =>
                        {
                            let api_name = entity.api_field_name(field).unwrap_or(field);
                            Some(RowLocalConstraintViolation::IntRange {
                                record_type: entity.id.clone(),
                                constraint_id: constraint_id.clone(),
                                field: field.clone(),
                                field_path: format!(
                                    "/{}",
                                    registry_platform_yaml::escape_pointer_segment(api_name)
                                ),
                            })
                        }
                        crate::contract::ConstraintSource::Vocabulary { field, .. }
                            if readable_fields.contains(field) =>
                        {
                            let api_name = entity.api_field_name(field).unwrap_or(field);
                            Some(RowLocalConstraintViolation::Vocabulary {
                                record_type: entity.id.clone(),
                                constraint_id: constraint_id.clone(),
                                field: field.clone(),
                                field_path: format!(
                                    "/{}",
                                    registry_platform_yaml::escape_pointer_segment(api_name)
                                ),
                            })
                        }
                        crate::contract::ConstraintSource::Unique { .. }
                        | crate::contract::ConstraintSource::TemporalNonOverlap { .. }
                        | crate::contract::ConstraintSource::Compare { .. }
                        | crate::contract::ConstraintSource::IntRange { .. }
                        | crate::contract::ConstraintSource::Vocabulary { .. } => None,
                    };
                    if let Some(violation) = violation {
                        return MutationError::RowLocalConstraintViolation(Box::new(violation));
                    }
                    if matches!(
                        declared,
                        crate::contract::ConstraintSource::Compare { .. }
                            | crate::contract::ConstraintSource::IntRange { .. }
                            | crate::contract::ConstraintSource::Vocabulary { .. }
                    ) {
                        return MutationError::FieldRuleFailed(Box::new(FieldRuleFailure {
                            field_path: None,
                            rule: None,
                            constraint: None,
                        }));
                    }
                }
            } else if constraint.starts_with(DECLARED_CONSTRAINT_PREFIX) {
                // An Action or Proposal write names no rule, as `requiredWhen`
                // above does not.
                return MutationError::FieldRuleFailed(Box::new(FieldRuleFailure {
                    field_path: None,
                    rule: None,
                    constraint: None,
                }));
            }
        }
    }
    map_database_error(error)
}

/// Whether `error` is a `temporal-non-overlap` constraint that the project
/// declares. The membership window has its own exclusion constraint, its own
/// name prefix and its own answer.
fn violates_declared_non_overlap(error: &tokio_postgres::Error) -> bool {
    error.code() == Some(&SqlState::EXCLUSION_VIOLATION)
        && error
            .as_db_error()
            .and_then(|error| error.constraint())
            .is_some_and(|name| name.starts_with(DECLARED_CONSTRAINT_PREFIX))
}

/// Whether `error` is the restrictive row policy of one of `entity`'s `record`
/// conditions refusing a written state. Every write path checks that state
/// against the writer first, so this answers, as the boundary refusal it is, a
/// state that the writer's check allows but the database context's profile
/// does not. Only that policy's violation qualifies: any other insufficient
/// privilege stays a fault. The policy name is matched because PostgreSQL may
/// translate the message around it but not the name.
fn violates_record_disclosure_policy(
    error: &tokio_postgres::Error,
    entity: &CompiledEntity,
) -> bool {
    if error.code() != Some(&SqlState::INSUFFICIENT_PRIVILEGE) {
        return false;
    }
    let Some(message) = error.as_db_error().map(|error| error.message()) else {
        return false;
    };
    entity
        .disclosure_conditions
        .iter()
        .filter(|condition| condition.withhold == crate::model::DisclosureWithhold::Record)
        .any(|condition| {
            message.contains(&crate::generated_ddl::disclosure_policy_name(
                &entity.id,
                &condition.id,
            ))
        })
}

/// A guarded boundary records a refusal only for a failure that proves the
/// mutation did not commit. An unresolved commit is answered `unfinished` by
/// the attempt's drop instead, consistent with ingestion's `reach_commit`.
impl MutationError {
    /// Place a located refusal of one batch item inside that item.
    #[must_use]
    pub(crate) fn in_batch_item(self, index: usize) -> Self {
        match self {
            Self::InvalidRequestAt(location) => {
                Self::InvalidRequestAt(location.in_batch_item(index))
            }
            other => other,
        }
    }
}

pub(crate) fn failure_is_refusal<T>(result: &Result<T, MutationError>) -> bool {
    matches!(result, Err(error) if *error != MutationError::CommitUnresolved)
}

fn map_database_error(error: tokio_postgres::Error) -> MutationError {
    match error.code() {
        Some(code)
            if code == &SqlState::T_R_SERIALIZATION_FAILURE
                || code == &SqlState::T_R_DEADLOCK_DETECTED =>
        {
            MutationError::RetryableConflict
        }
        Some(code) if code == &SqlState::EXCLUSION_VIOLATION => {
            if error
                .as_db_error()
                .and_then(|db| db.constraint())
                .is_some_and(|name| name.starts_with("breg_membership_window_"))
            {
                MutationError::MembershipValidityOverlap
            } else {
                MutationError::Conflict
            }
        }
        Some(code)
            if code == &SqlState::UNIQUE_VIOLATION
                || code == &SqlState::FOREIGN_KEY_VIOLATION
                || code == &SqlState::CHECK_VIOLATION
                || code == &SqlState::NOT_NULL_VIOLATION =>
        {
            MutationError::Conflict
        }
        _ => MutationError::Unavailable,
    }
}

fn valid_physical_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte == b'_' || byte.is_ascii_lowercase())
        && bytes.all(|byte| byte == b'_' || byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value.len() <= 63
}

fn quote_identifier(value: &str) -> String {
    debug_assert!(valid_physical_identifier(value));
    format!("\"{value}\"")
}

fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
        && Uuid::parse_str(value).is_ok_and(|identifier| identifier.to_string() == value)
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

impl From<IdempotencyError> for MutationError {
    fn from(error: IdempotencyError) -> Self {
        match error {
            IdempotencyError::InvalidInput => Self::InvalidRequest,
            IdempotencyError::Conflict => Self::IdempotencyConflict,
            IdempotencyError::Expired => Self::IdempotencyExpired,
            // Only maintenance erasure reads a cached response body back, so
            // this classification names a state a mutation cannot reach. The
            // mutation surface answers it as the outage its callers retry.
            IdempotencyError::CachedResponseUnreadable
            | IdempotencyError::Timeout
            | IdempotencyError::Unavailable => Self::Unavailable,
        }
    }
}

impl From<RevisionError> for MutationError {
    fn from(error: RevisionError) -> Self {
        match error {
            RevisionError::InvalidSnapshot => Self::InvalidRequest,
            RevisionError::Unavailable => Self::Unavailable,
        }
    }
}

impl From<OutboxError> for MutationError {
    fn from(error: OutboxError) -> Self {
        match error {
            OutboxError::InvalidProjection => Self::InvalidRequest,
            OutboxError::EventTooLarge { .. } => {
                tracing::warn!(reason = %error, "a configured event refused the mutation");
                Self::InvalidRequest
            }
            OutboxError::Unavailable => Self::Unavailable,
        }
    }
}

impl From<RegistryAuditError> for MutationError {
    fn from(error: RegistryAuditError) -> Self {
        match error {
            RegistryAuditError::InvalidContext => Self::InvalidRequest,
            RegistryAuditError::Unavailable => Self::Unavailable,
        }
    }
}

impl From<HistoryCommitError> for MutationError {
    fn from(error: HistoryCommitError) -> Self {
        match error {
            HistoryCommitError::InvalidInput => Self::InvalidRequest,
            HistoryCommitError::NotReady
            | HistoryCommitError::UnknownReference
            | HistoryCommitError::WrongLineage
            | HistoryCommitError::FutureReference
            | HistoryCommitError::Unavailable => Self::Unavailable,
        }
    }
}

#[cfg(all(test, feature = "postgres-test"))]
mod tests {
    use super::*;

    /// Activation refuses to record a replaced block its event cannot name.
    #[test]
    fn a_blocked_event_names_every_block_an_activation_can_replace() {
        use std::collections::BTreeSet;
        assert_eq!(
            BTreeSet::from(crate::proposal_hooks::PROPOSAL_EVENT_REPLACED_BLOCK_REASONS),
            ApplicationRefusal::ALL
                .map(ApplicationRefusal::storage_code)
                .into_iter()
                .chain([REVIEW_ENDED_BLOCK])
                .collect()
        );
    }

    /// Every refusal Retry cannot cure keeps its code from the error to the
    /// stored block and back, and names its next step; an outage names none.
    #[test]
    fn retry_proof_refusals_round_trip_through_their_stored_code() {
        for (error, code, status) in [
            (
                MutationError::ProposalTargetChanged,
                "application-rebase",
                ("application-refused", "rebase"),
            ),
            (
                MutationError::ProposalUniqueConflict,
                "application-refused",
                ("application-refused", "revise"),
            ),
            (
                MutationError::ActingForTargetOutsideParty,
                "target-outside-party",
                ("target-outside-party", "cancel"),
            ),
            (
                MutationError::ActingForTransferRefused,
                "transfer-refused",
                ("transfer-refused", "cancel"),
            ),
        ] {
            let refusal = ApplicationRefusal::for_error(&error).expect(code);
            assert_eq!(refusal.storage_code(), code);
            let stored = ApplicationRefusal::from_storage(code).expect(code);
            assert_eq!(stored.storage_code(), code);
            assert_eq!(stored.status(), status);
        }
        for error in [MutationError::Unavailable, MutationError::CommitUnresolved] {
            assert!(ApplicationRefusal::for_error(&error).is_none());
        }
    }

    #[test]
    fn evidence_refusal_audit_names_only_the_recovery_class() {
        use EvidenceFailure::{Cancelled, Dependency, UnmetPredicate};
        use EvidenceRecoveryClass::{NotAccepted, NotSatisfied, Outage};

        for (failure, reason) in [
            (Dependency(Outage), "evidence_outage"),
            (Cancelled, "evidence_outage"),
            (Dependency(NotAccepted), "evidence_not_accepted"),
            (Dependency(NotSatisfied), "evidence_not_satisfied"),
            (UnmetPredicate, "evidence_not_satisfied"),
        ] {
            let error = MutationError::ActionEvidenceFailure {
                capability: Some("private-alias".to_owned()),
                failure,
            };
            assert_eq!(error.evidence_refusal_reason(), Some(reason));
        }
        for error in [
            MutationError::ProposalTargetChanged,
            MutationError::PreconditionFailed,
            MutationError::Unavailable,
        ] {
            assert_eq!(error.evidence_refusal_reason(), None);
        }
    }

    /// A failed capture must not fail the Record write: the write commits, the
    /// failure is logged under a fixed category with the entity id and no
    /// values, and the next sweep picks the Record up.
    #[tokio::test]
    async fn a_failed_external_refresh_capture_leaves_the_record_write_committed() {
        use crate::postgres::{
            begin_registry_transaction,
            external_projection::postgres_tests::Activated,
            external_refresh_queue::{register_plans, PlanRegistration},
            external_view_query::tests::{compile_project, project},
        };
        use tracing::Level;

        let mut source = project();
        source["accessProfiles"].as_object_mut().unwrap().insert(
            "writer".to_owned(),
            serde_json::json!({"principalClaim":"registry_principal",
                "requiredScopes":["registry.write"],"requiredPurposes":["consultation"],
                "permissions":{"records":[{
                    "recordType":"local-record","operations":["create","get"],
                    "readableFields":["tenant"],"writableFields":["subject-key","tenant"],
                    "rowBoundaries":[{"field":"tenant","claim":"tenant","operator":"equals"}]
                }]}
            }),
        );
        let registry = compile_project(&source);
        let fixture = Activated::new(&registry).await;
        let scope = fixture
            .bind(&registry, "projection", "binding", "grant", 60)
            .await
            .unwrap();
        let lock = RegistryLockKey::derive(registry.registry_id()).unwrap();
        let timeout = Duration::from_secs(10);
        let mut setup_client = fixture.pool.get().await.unwrap();
        let setup = begin_registry_transaction(&mut setup_client, lock, timeout, &fixture.expected)
            .await
            .unwrap();
        register_plans(
            &setup,
            &[PlanRegistration {
                plan_id: "plan".to_owned(),
                package_digest: fixture.expected.package_digest.clone(),
                activation_id: fixture.expected.activation_uuid().unwrap(),
                authority_digest: "authority".to_owned(),
                root_entity_id: "local-record".to_owned(),
                watched_fields: BTreeSet::from(["subject-key".to_owned()]),
                projection_epochs: vec![scope.epoch],
                interval_seconds: 900,
                page_size: 50,
                max_pending: 100,
            }],
        )
        .await
        .unwrap();
        setup.commit().await.unwrap();
        drop(setup_client);
        fixture
            .migration
            .batch_execute(&format!(
                "REVOKE EXECUTE ON FUNCTION registry_internal.capture_external_refresh_records(jsonb)
                 FROM PUBLIC, \"{}\"",
                fixture.database.runtime_role.as_str()
            ))
            .await
            .unwrap();

        let audit = fixture.database.audit(
            registry_platform_audit::AuditProfile::production_from_secret_bytes(
                vec![0x5a; 32].into(),
            )
            .unwrap(),
        );
        let coordinator =
            MutationTransaction::new(lock, timeout, fixture.expected.clone(), "instance", audit);
        let plan = MutationPlan::from_compiled(&registry, "records.local-record.create").unwrap();
        assert!(plan.external_refresh_enabled);
        let claims = ClaimContext::for_compiled(
            &registry,
            "local-record",
            Some("principal-canary".to_owned()),
            "writer",
            Some("consultation".to_owned()),
            vec![crate::postgres::RowBoundaryContext::Equals {
                field: "tenant".to_owned(),
                value: "tenant-canary".to_owned(),
            }],
        )
        .unwrap();
        let request = MutationRequest {
            plan: &plan,
            idempotency_key: "capture-failure-key",
            claims: &claims,
            record_id: None,
            expected_etag: None,
            body: MutationBody::Create(Map::from_iter([
                (
                    "subjectKey".to_owned(),
                    Value::String("subject-canary".to_owned()),
                ),
                (
                    "tenant".to_owned(),
                    Value::String("tenant-canary".to_owned()),
                ),
            ])),
            response_fields: BTreeSet::from(["tenant".to_owned()]),
            representation: crate::record_profile::RecordRepresentation::Json,
            correlation: crate::correlation::RequestCorrelation::breg_created(),
        };
        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        let outcome = {
            let _guard =
                tracing::dispatcher::set_default(&captured.subscriber_with_max_level(Level::WARN));
            let mut client = fixture.pool.get_for_test().await.unwrap();
            coordinator.execute(&mut client, request).await
        };
        let table = &registry.entities()["local-record"].physical_table;
        let records: i64 = fixture
            .database
            .admin
            .query_one(
                &format!("SELECT count(*) FROM registry_data.\"{table}\""),
                &[],
            )
            .await
            .unwrap()
            .get(0);
        let work: i64 = fixture
            .migration
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_external_refresh_work",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        fixture.cleanup().await;

        outcome.expect("the Record write commits although the capture failed");
        assert_eq!(records, 1, "the Record write is committed");
        assert_eq!(
            work, 0,
            "no refresh work row is written for the failed capture"
        );
        let logs = captured.text();
        assert_eq!(logs.lines().count(), 1, "one warning: {logs}");
        assert!(logs.contains(r#""level":"WARN""#), "{logs}");
        assert!(logs.contains("external_refresh.capture_failed"), "{logs}");
        assert!(logs.contains("local-record"), "{logs}");
        assert!(
            logs.contains("external refresh queue is unavailable"),
            "{logs}"
        );
        for value in ["subject-canary", "tenant-canary", "principal-canary"] {
            assert!(!logs.contains(value), "{value} reached the log: {logs}");
        }
    }

    /// Every record write converts its values here. A value a caller never
    /// submitted (a proposal prepared before a view linked the field, applied
    /// as stored) reaches the write without the earlier located checks, so this
    /// is the check that holds for it.
    #[test]
    fn the_write_path_refuses_a_malformed_link_key_on_the_linked_field_only() {
        let project = crate::contract::parse_project_yaml(include_bytes!(
            "../tests/fixtures/fixed-optional-action-input.yaml"
        ))
        .unwrap();
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .unwrap();
        let unlinked = registry.entities()["entry"].clone();
        let mut linked = unlinked.clone();
        linked.external_link_fields.insert("label".to_owned());
        let field = &unlinked.fields["label"];
        for malformed in [" padded", "trailing ", "bell\u{7}key"] {
            let value = Value::String(malformed.to_owned());
            assert_eq!(
                written_sql_value(&linked, field, &value),
                Err(MutationError::InvalidRequest),
                "{malformed:?} is refused on the linked field"
            );
            assert_eq!(
                written_sql_value(&unlinked, field, &value),
                Ok(Some(malformed.to_owned())),
                "the same value is written to an unlinked field"
            );
        }
        assert_eq!(
            written_sql_value(&linked, field, &Value::String("key-1".to_owned())),
            Ok(Some("key-1".to_owned()))
        );
        assert_eq!(written_sql_value(&linked, field, &Value::Null), Ok(None));
    }

    #[test]
    fn response_etag_binds_package_authority_boundary_and_projection() {
        let profile = AuditProfile::production_from_secret_bytes(vec![0x4d; 32].into())
            .expect("test profile is strongly keyed");
        let baseline = ClaimContext::kernel_for_test(
            "principal".to_owned(),
            "operator".to_owned(),
            Some("purpose-a".to_owned()),
            "zone-a".to_owned(),
        )
        .expect("baseline context is valid");
        let changed_purpose = ClaimContext::kernel_for_test(
            "principal".to_owned(),
            "operator".to_owned(),
            Some("purpose-b".to_owned()),
            "zone-a".to_owned(),
        )
        .expect("changed-purpose context is valid");
        let changed_boundary = ClaimContext::kernel_for_test(
            "principal".to_owned(),
            "operator".to_owned(),
            Some("purpose-a".to_owned()),
            "zone-b".to_owned(),
        )
        .expect("changed-boundary context is valid");
        let changed_profile = ClaimContext::kernel_for_test(
            "principal".to_owned(),
            "review-operator".to_owned(),
            Some("purpose-a".to_owned()),
            "zone-a".to_owned(),
        )
        .expect("changed-profile context is valid");
        let baseline_fields = BTreeSet::from(["label".to_owned()]);
        let changed_fields = BTreeSet::from(["label".to_owned(), "quantity".to_owned()]);
        let etag = |claims, package_revision, response_fields| {
            strong_record_etag(
                &profile,
                claims,
                package_revision,
                "00000000-0000-0000-0000-000000000001",
                1,
                response_fields,
            )
            .expect("ETag context is canonical")
        };

        let baseline_etag = etag(&baseline, "package-1", &baseline_fields);
        assert_ne!(
            baseline_etag,
            etag(&baseline, "package-2", &baseline_fields)
        );
        assert_ne!(
            baseline_etag,
            etag(&changed_profile, "package-1", &baseline_fields)
        );
        assert_ne!(
            baseline_etag,
            etag(&changed_purpose, "package-1", &baseline_fields)
        );
        assert_ne!(
            baseline_etag,
            etag(&changed_boundary, "package-1", &baseline_fields)
        );
        assert_ne!(baseline_etag, etag(&baseline, "package-1", &changed_fields));

        let staff = baseline
            .clone()
            .with_caller_issuer("https://staff.example")
            .expect("staff issuer");
        let partner = baseline
            .clone()
            .with_caller_issuer("https://partner.example")
            .expect("partner issuer");
        let staff_etag = etag(&staff, "package-1", &baseline_fields);
        let partner_etag = etag(&partner, "package-1", &baseline_fields);
        assert_ne!(staff_etag, partner_etag);
        assert_ne!(staff_etag, baseline_etag);
    }

    #[test]
    fn mutation_scalar_validation_refuses_invalid_lexical_values_before_sql() {
        for (field_type, value) in [
            (FieldTypeSource::Uuid, "not-a-uuid"),
            (
                FieldTypeSource::Reference {
                    target: "entry".to_owned(),
                    on_delete: Default::default(),
                },
                "still-not-a-uuid",
            ),
            (FieldTypeSource::Date, "2026-02-30"),
            (FieldTypeSource::Timestamp, "2026-08-29 12:00:00"),
        ] {
            assert_eq!(
                sql_value(&Value::String(value.to_owned()), &field_type),
                Err(MutationError::InvalidRequest)
            );
        }
        assert_eq!(
            sql_value(
                &Value::String("too-long".to_owned()),
                &FieldTypeSource::String {
                    min_length: 1,
                    max_length: 3,
                },
            ),
            Err(MutationError::InvalidRequest)
        );
        assert_eq!(
            sql_value(
                &Value::String("01.20".to_owned()),
                &FieldTypeSource::Decimal {
                    precision: 4,
                    scale: 2,
                    minimum: Some("0.00".to_owned()),
                    maximum: Some("9.99".to_owned()),
                },
            ),
            Err(MutationError::InvalidRequest)
        );
        assert_eq!(
            sql_value(
                &Value::String("10.00".to_owned()),
                &FieldTypeSource::Decimal {
                    precision: 4,
                    scale: 2,
                    minimum: Some("0.00".to_owned()),
                    maximum: Some("9.99".to_owned()),
                },
            ),
            Err(MutationError::InvalidRequest)
        );
        assert_eq!(
            sql_value(
                &json!({"type":"Point","coordinates":[100.123,10.12345]}),
                &FieldTypeSource::Crs84Point {
                    precision: 4,
                    bbox: None,
                },
            ),
            Err(MutationError::InvalidRequest)
        );
        assert_eq!(
            sql_value(
                &json!({"code":"ok","extra":"refused"}),
                &FieldTypeSource::Structured {
                    max_bytes: 128,
                    schema: json!({
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {"code": {"type": "string"}},
                        "required": ["code"]
                    }),
                },
            ),
            Err(MutationError::InvalidRequest)
        );
        assert_eq!(
            sql_value(
                &json!({"code":"ok"}),
                &FieldTypeSource::Structured {
                    max_bytes: 8,
                    schema: json!({
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {"code": {"type": "string"}},
                        "required": ["code"]
                    }),
                },
            ),
            Err(MutationError::InvalidRequest)
        );
        assert!(sql_value(
            &json!({"type":"Point","coordinates":[100.1234,10.1234]}),
            &FieldTypeSource::Crs84Point {
                precision: 4,
                bbox: None,
            },
        )
        .is_ok());
    }

    /// PostgreSQL's `encode(..., 'base64')` breaks its output every 76
    /// characters, so a projected envelope longer than 57 bytes reaches row
    /// decode on several lines.
    #[test]
    fn a_projected_envelope_decodes_across_postgresql_line_breaks() {
        use base64::Engine as _;
        let envelope = (0..=200).collect::<Vec<u8>>();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&envelope);
        let wrapped = encoded
            .as_bytes()
            .chunks(76)
            .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            envelope_member_from_projection(Value::String(wrapped)),
            Ok(envelope_member_json(&envelope))
        );
        assert_eq!(
            envelope_member_from_projection(Value::String(format!(" {encoded}"))),
            Err(MutationError::Unavailable)
        );
    }
}
