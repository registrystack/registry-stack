// SPDX-License-Identifier: Apache-2.0

//! Product-owned ingestion-run bookkeeping.
//!
//! One ingestion run is the durable, caller-driven account of a bulk import:
//! the binding it was created under, the committed chunk prefix, and the
//! receipt of every committed chunk. The source rows themselves never reach
//! these tables. A chunk receipt holds exactly what the ordinary batch route
//! answers the same authorized caller with, and it is erased with the record
//! history it describes.

use std::collections::BTreeMap;
use std::fmt;

use registry_platform_audit::AuditEntry;
use registry_platform_canonical_json::parse_json_strict;
use serde_json::{json, Value};
use tokio_postgres::GenericClient;
use uuid::Uuid;

use crate::audit::{DirectPartyBasis, RegistryAudit, RegistryAuditError};
use crate::model::CompiledRegistry;
use crate::open_work_report::OpenImportRunImpact;
use crate::postgres::{ClaimContext, SqlIdentifier};

/// The product-owned ingestion tables and the privileges the runtime role
/// holds on them. Catalog closure consumes this exact list.
pub(crate) const INGESTION_TABLES: &[(&str, &[&str])] = &[
    ("registry_ingestion_runs", &["INSERT", "SELECT", "UPDATE"]),
    (
        "registry_ingestion_run_chunks",
        &["INSERT", "SELECT", "UPDATE"],
    ),
    (
        "registry_ingestion_run_chunk_records",
        &["INSERT", "SELECT"],
    ),
];

/// One chunk receipt is the batch answer for one bounded chunk, so it holds
/// no more than the idempotency cache it accompanies.
const MAX_RECEIPT_BYTES: usize = crate::idempotency::MAX_HELD_BODY_BYTES;
/// One canonical map entry: a quoted api name, a colon, a quoted field id,
/// and the comma that separates it from the next entry. The compiler bounds a
/// field id (`validate_id`) and an api name (`valid_api_name`) at 64 bytes.
const FIELD_BINDING_ENTRY_BYTES: usize = 2 + 64 + 1 + 2 + 64 + 1;
/// The member-to-field-identity map stored beside a receipt: one identifier
/// pair per committed answer member. The ceiling is computed from the
/// compiler's bounds, not assumed: the widest map one valid projection can
/// carry binds the contract's full per-entity field scale
/// (`MAX_ENCRYPTED_FIELDS_PER_ENTITY`) at maximum-width names, commas
/// between entries, braces around them.
pub(crate) const MAX_FIELD_BINDINGS_BYTES: usize =
    2 + crate::contract::MAX_ENCRYPTED_FIELDS_PER_ENTITY * FIELD_BINDING_ENTRY_BYTES - 1;
/// Runs are operator-driven and few; one page stays explicitly bounded.
pub(crate) use crate::ingestion_artifacts::{DEFAULT_RUN_PAGE_SIZE, MAX_RUN_PAGE_SIZE};

const RUN_DIGEST_PATTERN: &str = "^[0-9a-f]{64}$";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum IngestionRunStatus {
    Open,
    Complete,
    Cancelled,
    Blocked,
}

impl IngestionRunStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Complete => "complete",
            Self::Cancelled => "cancelled",
            Self::Blocked => "blocked",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "complete" => Some(Self::Complete),
            "cancelled" => Some(Self::Cancelled),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum IngestionBlockedReason {
    ActivePackageChanged,
    /// The import authority an `import` run consumes is no longer open or
    /// has no room for the next chunk.
    ImportAuthorityClosed,
}

impl IngestionBlockedReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ActivePackageChanged => "active_package_changed",
            Self::ImportAuthorityClosed => "import_authority_closed",
        }
    }

    /// The wire form the run document answers with; storage stays snake_case.
    pub(crate) fn wire_str(self) -> &'static str {
        match self {
            Self::ActivePackageChanged => "activePackageChanged",
            Self::ImportAuthorityClosed => "importAuthorityClosed",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "active_package_changed" => Some(Self::ActivePackageChanged),
            "import_authority_closed" => Some(Self::ImportAuthorityClosed),
            _ => None,
        }
    }
}

/// The bounded, value-free classification of the last chunk attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum IngestionAttemptOutcome {
    Committed,
    Replayed,
    InvalidItem,
    Refused,
    BindingChanged,
    /// The import authority the run consumes admitted no further chunk, so
    /// the run blocked.
    ImportAuthorityClosed,
    ChunkMismatch,
    RunNotOpen,
    Unavailable,
}

impl IngestionAttemptOutcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::Replayed => "replayed",
            Self::InvalidItem => "invalid_item",
            Self::Refused => "refused",
            Self::BindingChanged => "binding_changed",
            Self::ImportAuthorityClosed => "import_authority_closed",
            Self::ChunkMismatch => "chunk_mismatch",
            Self::RunNotOpen => "run_not_open",
            Self::Unavailable => "unavailable",
        }
    }

    /// The wire form the run document answers with; storage stays snake_case.
    pub(crate) fn wire_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::Replayed => "replayed",
            Self::InvalidItem => "invalidItem",
            Self::Refused => "refused",
            Self::BindingChanged => "bindingChanged",
            Self::ImportAuthorityClosed => "importAuthorityClosed",
            Self::ChunkMismatch => "chunkMismatch",
            Self::RunNotOpen => "runNotOpen",
            Self::Unavailable => "unavailable",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "committed" => Some(Self::Committed),
            "replayed" => Some(Self::Replayed),
            "invalid_item" => Some(Self::InvalidItem),
            "refused" => Some(Self::Refused),
            "binding_changed" => Some(Self::BindingChanged),
            "import_authority_closed" => Some(Self::ImportAuthorityClosed),
            "chunk_mismatch" => Some(Self::ChunkMismatch),
            "run_not_open" => Some(Self::RunNotOpen),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// One durable run row.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct IngestionRunRecord {
    pub(crate) run_id: Uuid,
    /// The issuer the runtime scopes callers under and the verified principal
    /// that created the run. They alone decide who may list, read, continue,
    /// or cancel it.
    pub(crate) created_issuer: String,
    pub(crate) created_subject: String,
    /// The audit pseudonym of the creator, carried by the run's audit records
    /// only. It is keyed under `audit.hashKeyRef` and decides nothing.
    pub(crate) created_principal_reference: String,
    /// The digest of the package the run was planned against. A client plans
    /// from the package it holds, so a run binds that digest rather than the
    /// activation id the database records for it.
    pub(crate) package_revision: String,
    pub(crate) schema_fingerprint: String,
    pub(crate) entity_id: String,
    pub(crate) operation: String,
    pub(crate) profile_id: String,
    /// The unkeyed reference of the claim context the run was created under.
    /// Chunk submissions and receipt reads must resolve the same reference,
    /// so a drifted context cannot replay or continue another context's run.
    pub(crate) bound_context_reference: String,
    pub(crate) input_digest: String,
    pub(crate) input_length: i64,
    pub(crate) item_count: i64,
    pub(crate) chunk_count: i64,
    pub(crate) chunk_algorithm_version: String,
    pub(crate) maximum_items: i64,
    pub(crate) maximum_bytes: i64,
    /// The import authority an `import` run consumes, absent for a `batch`
    /// run. Every chunk of the run is admitted and counted against it.
    pub(crate) import_authority_id: Option<Uuid>,
    pub(crate) status: IngestionRunStatus,
    pub(crate) blocked_reason: Option<IngestionBlockedReason>,
    pub(crate) next_chunk_index: i64,
    pub(crate) committed_items: i64,
    pub(crate) committed_prefix_digest: String,
    pub(crate) last_attempt_outcome: Option<IngestionAttemptOutcome>,
    pub(crate) last_attempt_chunk_index: Option<i64>,
    pub(crate) created_at: chrono::DateTime<chrono::Utc>,
    pub(crate) updated_at: chrono::DateTime<chrono::Utc>,
}

impl fmt::Debug for IngestionRunRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IngestionRunRecord")
            .field("run_id", &self.run_id)
            .field("status", &self.status)
            .field("entity_id", &self.entity_id)
            .field("operation", &self.operation)
            .field("next_chunk_index", &self.next_chunk_index)
            .field("committed_items", &self.committed_items)
            .finish_non_exhaustive()
    }
}

impl IngestionRunRecord {
    /// Whether the run was planned against the package a process serves. A
    /// run may span an activation that changes none of its rules, so this
    /// decides nothing about whether the run continues.
    pub(crate) fn planned_against(&self, package_revision: &str) -> bool {
        self.package_revision == package_revision
    }

    /// Render the operational, value-free view of one run.
    pub(crate) fn response_json(&self) -> Value {
        json!({
            "runId": self.run_id.to_string(),
            "status": self.status.as_str(),
            "blockedReason": self.blocked_reason.map(IngestionBlockedReason::wire_str),
            "recordType": self.entity_id,
            "operation": self.operation,
            "profileId": self.profile_id,
            "packageRevision": self.package_revision,
            "schemaFingerprint": self.schema_fingerprint,
            "inputDigest": self.input_digest,
            "inputLength": self.input_length,
            "itemCount": self.item_count,
            "chunkCount": self.chunk_count,
            "chunkAlgorithmVersion": self.chunk_algorithm_version,
            "maximumItems": self.maximum_items,
            "maximumBytes": self.maximum_bytes,
            "nextChunkIndex": self.next_chunk_index,
            "committedItems": self.committed_items,
            "committedPrefixDigest": self.committed_prefix_digest,
            "lastAttempt": match self.last_attempt_outcome {
                Some(outcome) => json!({
                    "outcome": outcome.wire_str(),
                    "chunkIndex": self.last_attempt_chunk_index,
                }),
                None => Value::Null,
            },
            "createdAt": self.created_at.to_rfc3339(),
            "updatedAt": self.updated_at.to_rfc3339(),
            "complete": self.status == IngestionRunStatus::Complete,
        })
    }
}

/// The binding a new run is created under.
pub(crate) struct NewIngestionRun {
    pub(crate) created_issuer: String,
    pub(crate) created_subject: String,
    pub(crate) created_principal_reference: String,
    pub(crate) package_revision: String,
    pub(crate) schema_fingerprint: String,
    pub(crate) entity_id: String,
    pub(crate) operation: String,
    pub(crate) profile_id: String,
    pub(crate) bound_context_reference: String,
    pub(crate) input_digest: String,
    pub(crate) input_length: i64,
    pub(crate) item_count: i64,
    pub(crate) chunk_count: i64,
    pub(crate) chunk_algorithm_version: String,
    pub(crate) maximum_items: i64,
    pub(crate) maximum_bytes: i64,
    pub(crate) import_authority_id: Option<Uuid>,
    /// The contract of the Record type and profile the run writes under. An
    /// activation that changes it blocks the run.
    pub(crate) contract_reference: String,
}

/// One committed chunk and the receipt that proves it.
pub(crate) struct IngestionChunkCommit {
    pub(crate) run_id: Uuid,
    pub(crate) chunk_index: i64,
    pub(crate) chunk_digest: String,
    pub(crate) prefix_digest: String,
    pub(crate) item_count: i64,
    pub(crate) end_item: i64,
    /// The exact canonical batch answer for this chunk. It carries what the
    /// ordinary batch route answers the same authorized caller with and is
    /// erased with the record history it describes.
    pub(crate) receipt: Vec<u8>,
    /// The canonical JSON map binding each receipt data member to the logical
    /// field id that produced it, derived from the same answer the receipt
    /// stores. Every later release of the stored answer re-checks each member
    /// against the field identity it was committed under.
    pub(crate) receipt_field_bindings: String,
}

/// One stored chunk receipt, either live or erased.
pub(crate) struct StoredChunkReceipt {
    pub(crate) chunk_index: i64,
    pub(crate) chunk_digest: String,
    pub(crate) prefix_digest: String,
    pub(crate) item_count: i64,
    pub(crate) end_item: i64,
    pub(crate) receipt: Option<Vec<u8>>,
    /// The stored member-to-field-identity map of the committed answer.
    /// Value-free metadata: it survives receipt erasure, and a live receipt
    /// without it is stored corruption.
    pub(crate) field_bindings: Option<std::collections::BTreeMap<String, String>>,
    pub(crate) erased: bool,
}

impl StoredChunkReceipt {
    /// The committed-window shape a recovered receipt must still carry. A row
    /// that fails this is stored corruption, answered as an outage rather
    /// than replayed to the caller.
    pub(crate) fn committed_shape_is_valid(&self) -> bool {
        self.item_count > 0
            && self.end_item >= self.item_count
            && self.prefix_digest.len() == 64
            && self
                .prefix_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum IngestionStoreError {
    #[error("ingestion run input is invalid")]
    InvalidInput,
    #[error("ingestion run state is unavailable")]
    Unavailable,
}

/// The run-bound context one ingestion-driven batch execution carries into
/// the mutation transaction. The transaction holds it while the run row lock
/// is held, so the checkpoint and the mutation cannot diverge. The committed
/// window end is derived from the locked run row rather than announced, so a
/// stale announcement can never move it.
pub struct IngestionChunkBinding {
    pub(crate) run_id: Uuid,
    pub(crate) chunk_index: i64,
    pub(crate) chunk_digest: String,
    pub(crate) prefix_digest: String,
    pub(crate) item_count: i64,
    /// The run creator principal reference, so transaction-appended run audit
    /// records stay attributable without the caller claims at hand.
    pub(crate) created_principal_reference: String,
}

impl IngestionChunkBinding {
    /// The announced chunk shape the submission path admits before any lock.
    pub(crate) fn shape_is_valid(&self) -> bool {
        self.chunk_index >= 0
            && self.item_count > 0
            && self.chunk_digest.len() == 64
            && self
                .chunk_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && self.prefix_digest.len() == 64
            && self
                .prefix_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && !self.created_principal_reference.is_empty()
    }
}

/// The closed refusal vocabulary the chunk submission path answers with. It
/// is bounded and value-free: no chunk bytes, row values, or bearer material
/// travel with it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IngestionRefusal {
    #[error("ingestion run is not open for the requested transition")]
    RunNotOpen,
    #[error("ingestion chunk does not match the expected next chunk")]
    ChunkMismatch,
    #[error("the import authority the run consumes admits no further chunk")]
    AuthorityClosed,
    #[error("the stored receipt of the committed chunk was erased")]
    ReceiptErased,
}

pub(crate) const INDEXES: &[crate::postgres::prepared_indexes::StaticInternalIndexSpec] = &[
    crate::postgres::prepared_indexes::InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_ingestion_run_chunk_records_erased_record",
        "registry_internal.registry_ingestion_run_chunk_records",
        "CREATE INDEX registry_ingestion_run_chunk_records_erased_record
             ON registry_internal.registry_ingestion_run_chunk_records
                 (record_id, record_revision)",
    ),
];

pub(crate) async fn install(
    migration: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> Result<(), IngestionStoreError> {
    migration
        .batch_execute(&format!(
            "CREATE TABLE IF NOT EXISTS registry_internal.registry_ingestion_runs (
                 run_id uuid PRIMARY KEY,
                 created_issuer text NOT NULL CHECK (created_issuer <> ''),
                 created_subject text NOT NULL CHECK (created_subject <> ''),
                 created_principal_reference text NOT NULL
                     CHECK (created_principal_reference <> ''),
                 package_revision text NOT NULL CHECK (package_revision <> ''),
                 schema_fingerprint text NOT NULL CHECK (schema_fingerprint <> ''),
                 entity_id text NOT NULL CHECK (entity_id <> ''),
                 operation text NOT NULL CHECK (operation IN ('create', 'patch')),
                 profile_id text NOT NULL CHECK (profile_id <> ''),
                 bound_context_reference text NOT NULL
                     CHECK (bound_context_reference <> ''),
                 input_digest text NOT NULL CHECK (input_digest ~ '{RUN_DIGEST_PATTERN}'),
                 input_length bigint NOT NULL CHECK (input_length > 0),
                 item_count bigint NOT NULL CHECK (item_count > 0),
                 chunk_count bigint NOT NULL CHECK (chunk_count > 0),
                 chunk_algorithm_version text NOT NULL CHECK (chunk_algorithm_version <> ''),
                 maximum_items int NOT NULL CHECK (maximum_items > 0),
                 maximum_bytes bigint NOT NULL CHECK (maximum_bytes > 0),
                 import_authority_id uuid
                     REFERENCES registry_internal.registry_import_authorities(authority_id),
                 status text NOT NULL
                     CONSTRAINT registry_ingestion_runs_status_values
                     CHECK (status IN ('open', 'complete', 'cancelled', 'blocked')),
                 blocked_reason text
                     CONSTRAINT registry_ingestion_runs_blocked_reason_values
                     CHECK (blocked_reason IS NULL OR
                         blocked_reason IN ('active_package_changed', 'import_authority_closed')),
                 next_chunk_index bigint NOT NULL CHECK (next_chunk_index >= 0),
                 committed_items bigint NOT NULL CHECK (committed_items >= 0),
                 committed_prefix_digest text NOT NULL
                     CHECK (committed_prefix_digest ~ '{RUN_DIGEST_PATTERN}'),
                 last_attempt_outcome text
                     CONSTRAINT registry_ingestion_runs_attempt_values
                     CHECK (last_attempt_outcome IS NULL OR last_attempt_outcome IN
                         ('committed', 'replayed', 'invalid_item', 'refused',
                          'binding_changed', 'import_authority_closed', 'chunk_mismatch',
                          'run_not_open', 'unavailable')),
                 last_attempt_chunk_index bigint
                     CHECK (last_attempt_chunk_index IS NULL OR last_attempt_chunk_index >= 0),
                 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 CONSTRAINT registry_ingestion_runs_blocked_shape CHECK (
                     (status = 'blocked') = (blocked_reason IS NOT NULL)
                 ),
                 CONSTRAINT registry_ingestion_runs_prefix_shape CHECK (
                     (next_chunk_index = 0 AND committed_items = 0) OR next_chunk_index > 0
                 )
             );
             ALTER TABLE registry_internal.registry_ingestion_runs
                 ADD COLUMN IF NOT EXISTS contract_reference text;
             CREATE TABLE IF NOT EXISTS registry_internal.registry_ingestion_run_chunks (
                 run_id uuid NOT NULL
                     REFERENCES registry_internal.registry_ingestion_runs(run_id)
                     ON DELETE CASCADE,
                 chunk_index bigint NOT NULL CHECK (chunk_index >= 0),
                 chunk_digest text NOT NULL CHECK (chunk_digest ~ '{RUN_DIGEST_PATTERN}'),
                 prefix_digest text NOT NULL CHECK (prefix_digest ~ '{RUN_DIGEST_PATTERN}'),
                 item_count bigint NOT NULL CHECK (item_count > 0),
                 end_item bigint NOT NULL CHECK (end_item > 0),
                 receipt bytea,
                 receipt_field_bindings text
                     CONSTRAINT registry_ingestion_run_chunks_field_bindings_shape CHECK (
                         receipt IS NULL OR (
                             receipt_field_bindings IS NOT NULL
                             AND octet_length(receipt_field_bindings) > 0
                             AND octet_length(receipt_field_bindings)
                                 <= {MAX_FIELD_BINDINGS_BYTES})
                     ),
                 erased_at timestamptz,
                 committed_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 PRIMARY KEY (run_id, chunk_index),
                 CONSTRAINT registry_ingestion_run_chunks_erasure_shape CHECK (
                     (receipt IS NULL AND erased_at IS NOT NULL)
                     OR (receipt IS NOT NULL AND erased_at IS NULL
                         AND octet_length(receipt) > 0
                         AND octet_length(receipt) <= {MAX_RECEIPT_BYTES})
                 )
             );
             CREATE TABLE IF NOT EXISTS registry_internal.registry_ingestion_run_chunk_records (
                 run_id uuid NOT NULL
                     REFERENCES registry_internal.registry_ingestion_runs(run_id)
                     ON DELETE CASCADE,
                 chunk_index bigint NOT NULL CHECK (chunk_index >= 0),
                 record_id uuid NOT NULL,
                 record_revision bigint NOT NULL CHECK (record_revision > 0),
                 PRIMARY KEY (run_id, chunk_index, record_id)
             );
             REVOKE ALL ON registry_internal.registry_ingestion_runs,
                 registry_internal.registry_ingestion_run_chunks,
                 registry_internal.registry_ingestion_run_chunk_records FROM PUBLIC;
             GRANT INSERT, SELECT, UPDATE ON registry_internal.registry_ingestion_runs
                 TO \"{role}\";
             GRANT INSERT, SELECT, UPDATE ON registry_internal.registry_ingestion_run_chunks
                 TO \"{role}\";
             GRANT INSERT, SELECT
                 ON registry_internal.registry_ingestion_run_chunk_records TO \"{role}\";",
            role = runtime_role.as_str(),
        ))
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    crate::postgres::prepared_indexes::ensure_static_internal_indexes(migration, INDEXES)
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    Ok(())
}

fn parse_run_row(row: &tokio_postgres::Row) -> Option<IngestionRunRecord> {
    let status: String = row.get("status");
    Some(IngestionRunRecord {
        run_id: row.get("run_id"),
        created_issuer: row.get("created_issuer"),
        created_subject: row.get("created_subject"),
        created_principal_reference: row.get("created_principal_reference"),
        package_revision: row.get("package_revision"),
        schema_fingerprint: row.get("schema_fingerprint"),
        entity_id: row.get("entity_id"),
        operation: row.get("operation"),
        profile_id: row.get("profile_id"),
        bound_context_reference: row.get("bound_context_reference"),
        input_digest: row.get("input_digest"),
        input_length: row.get("input_length"),
        item_count: row.get("item_count"),
        chunk_count: row.get("chunk_count"),
        chunk_algorithm_version: row.get("chunk_algorithm_version"),
        maximum_items: i64::from(row.get::<_, i32>("maximum_items")),
        maximum_bytes: row.get("maximum_bytes"),
        import_authority_id: row.get("import_authority_id"),
        status: IngestionRunStatus::parse(&status)?,
        blocked_reason: row
            .try_get::<_, Option<String>>("blocked_reason")
            .ok()
            .flatten()
            .as_deref()
            .and_then(IngestionBlockedReason::parse),
        next_chunk_index: row.get("next_chunk_index"),
        committed_items: row.get("committed_items"),
        committed_prefix_digest: row.get("committed_prefix_digest"),
        last_attempt_outcome: row
            .try_get::<_, Option<String>>("last_attempt_outcome")
            .ok()
            .flatten()
            .as_deref()
            .and_then(IngestionAttemptOutcome::parse),
        last_attempt_chunk_index: row
            .try_get::<_, Option<i64>>("last_attempt_chunk_index")
            .ok()
            .flatten(),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

const RUN_COLUMNS: &str =
    "run_id, created_issuer, created_subject, created_principal_reference, package_revision,
    schema_fingerprint,
    entity_id, operation, profile_id, bound_context_reference, input_digest, input_length,
    item_count, chunk_count, chunk_algorithm_version, maximum_items, maximum_bytes,
    import_authority_id, status, blocked_reason, next_chunk_index, committed_items, committed_prefix_digest,
    last_attempt_outcome, last_attempt_chunk_index, created_at, updated_at";

pub(crate) fn validate_new_run(run: &NewIngestionRun) -> Result<(), IngestionStoreError> {
    let digest = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    if run.created_issuer.is_empty()
        || run.created_subject.is_empty()
        || run.created_principal_reference.is_empty()
        || run.package_revision.is_empty()
        || run.schema_fingerprint.is_empty()
        || run.entity_id.is_empty()
        || run.profile_id.is_empty()
        || run.bound_context_reference.is_empty()
        || run.contract_reference.is_empty()
        || !matches!(run.operation.as_str(), "create" | "patch")
        || !digest(&run.input_digest)
        || run.input_length <= 0
        || run.item_count <= 0
        || run.chunk_count <= 0
        || run.chunk_algorithm_version.is_empty()
        || run.maximum_items <= 0
        || run.maximum_bytes <= 0
        || run.maximum_items > i64::from(u16::MAX)
        // The greedy chunker emits at least one item per chunk and at most
        // maximum_items, so the announced counts must respect both bounds.
        // The minimum count is the ceiling of item_count over
        // maximum_items; `1 + (item_count - 1) / maximum_items` computes it
        // without overflow, where `item_count + maximum_items - 1` wraps
        // near i64::MAX, and both operands are positive because the clause
        // above has already refused non-positive values.
        || run.chunk_count > run.item_count
        || run.chunk_count < 1 + (run.item_count - 1) / run.maximum_items
    {
        return Err(IngestionStoreError::InvalidInput);
    }
    Ok(())
}

pub(crate) async fn insert_run(
    client: &impl GenericClient,
    run: &NewIngestionRun,
) -> Result<IngestionRunRecord, IngestionStoreError> {
    let run_id = Uuid::new_v4();
    // The column is int4, so the parameter must bind as i32; validation has
    // already capped the value far below the i32 range.
    let maximum_items =
        i32::try_from(run.maximum_items).map_err(|_| IngestionStoreError::InvalidInput)?;
    let row = client
        .query_one(
            &format!(
                "INSERT INTO registry_internal.registry_ingestion_runs
                     (run_id, created_principal_reference, package_revision, schema_fingerprint,
                      entity_id, operation, profile_id, bound_context_reference, input_digest,
                      input_length, item_count, chunk_count, chunk_algorithm_version,
                      maximum_items, maximum_bytes, import_authority_id, status, blocked_reason,
                      next_chunk_index, committed_items, committed_prefix_digest,
                      last_attempt_outcome, last_attempt_chunk_index, created_issuer,
                      created_subject, contract_reference)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
                         $17, 'open', NULL, 0, 0, $16, NULL, NULL, $18, $19, $20)
                 RETURNING {RUN_COLUMNS}",
            ),
            &[
                &run_id,
                &run.created_principal_reference,
                &run.package_revision,
                &run.schema_fingerprint,
                &run.entity_id,
                &run.operation,
                &run.profile_id,
                &run.bound_context_reference,
                &run.input_digest,
                &run.input_length,
                &run.item_count,
                &run.chunk_count,
                &run.chunk_algorithm_version,
                &maximum_items,
                &run.maximum_bytes,
                &empty_digest_hex(),
                &run.import_authority_id,
                &run.created_issuer,
                &run.created_subject,
                &run.contract_reference,
            ],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    parse_run_row(&row).ok_or(IngestionStoreError::Unavailable)
}

/// The sha256 of the empty input, the committed prefix digest of a run that
/// has committed no chunk.
fn empty_digest_hex() -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest([]);
    let mut encoded = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    encoded
}

pub(crate) async fn load_run(
    client: &impl GenericClient,
    run_id: Uuid,
) -> Result<Option<IngestionRunRecord>, IngestionStoreError> {
    let row = client
        .query_opt(
            &format!(
                "SELECT {RUN_COLUMNS}
                   FROM registry_internal.registry_ingestion_runs
                  WHERE run_id = $1",
            ),
            &[&run_id],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    row.as_ref().and_then(parse_run_row).pipe_some()
}

trait PipeSome<T> {
    fn pipe_some(self) -> Result<Option<T>, IngestionStoreError>;
}

impl<T> PipeSome<T> for Option<T> {
    fn pipe_some(self) -> Result<Option<T>, IngestionStoreError> {
        Ok(self)
    }
}

/// Load one run for the chunk submission path, holding the row lock that
/// serializes every concurrent submission against the same run. The lock is
/// taken inside the caller's record transaction, so it is released with it.
pub(crate) async fn lock_run(
    transaction: &tokio_postgres::Transaction<'_>,
    run_id: Uuid,
) -> Result<Option<IngestionRunRecord>, IngestionStoreError> {
    let row = transaction
        .query_opt(
            &format!(
                "SELECT {RUN_COLUMNS}
                   FROM registry_internal.registry_ingestion_runs
                  WHERE run_id = $1
                  FOR UPDATE",
            ),
            &[&run_id],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    row.as_ref().and_then(parse_run_row).pipe_some()
}

/// The filters one bounded, creator-scoped run listing accepts.
pub(crate) struct IngestionRunListFilter<'a> {
    /// The verified caller: the issuer the runtime scopes callers under and
    /// the verified principal. A run appears only to the caller that created
    /// it.
    pub(crate) created_issuer: &'a str,
    pub(crate) created_subject: &'a str,
    /// The reference of the access context the listing caller presents.
    /// A run appears only to the context that created it, so the listing
    /// exposes no more than the per-run surfaces already answer that same
    /// context with.
    pub(crate) bound_context_reference: &'a str,
    pub(crate) entity_id: Option<&'a str>,
    pub(crate) profile_id: Option<&'a str>,
    pub(crate) status: Option<IngestionRunStatus>,
    pub(crate) input_digest: Option<&'a str>,
    /// Keyset paging: return only runs ordered before this run id. The
    /// caller resolves the id to its sort key first, so an unknown cursor is
    /// refused as input rather than silently matching nothing.
    pub(crate) after: Option<(chrono::DateTime<chrono::Utc>, Uuid)>,
    pub(crate) limit: i64,
}

/// One bounded page of runs together with the active binding the page was
/// read under. The listing statement reads the binding beside its rows, so an
/// instance a successor activation left stale recognizes the page as one it
/// may not serve.
pub(crate) struct IngestionRunPage {
    pub(crate) runs: Vec<IngestionRunRecord>,
    /// The `(package_revision, schema_fingerprint)` pair every row of the
    /// statement's snapshot carries; empty pages carry none.
    pub(crate) active_binding: Option<(String, String)>,
    pub(crate) has_more: bool,
}

pub(crate) async fn list_runs(
    client: &impl GenericClient,
    filter: &IngestionRunListFilter<'_>,
) -> Result<IngestionRunPage, IngestionStoreError> {
    if filter.created_issuer.is_empty()
        || filter.created_subject.is_empty()
        || filter.bound_context_reference.is_empty()
        || filter.limit <= 0
        || filter.limit > MAX_RUN_PAGE_SIZE
        || filter.input_digest.is_some_and(|digest| {
            digest.len() != 64
                || !digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    {
        return Err(IngestionStoreError::InvalidInput);
    }
    let status = filter.status.map(|status| status.as_str().to_owned());
    let after_created_at = filter.after.map(|(created_at, _)| created_at);
    let after_run_id = filter.after.map(|(_, run_id)| run_id);
    let rows = client
        .query(
            &format!(
                "SELECT {RUN_COLUMNS},
                        active.state_package_revision, active.state_schema_fingerprint
                   FROM registry_internal.registry_ingestion_runs
                  CROSS JOIN (
                       SELECT active_package_digest AS state_package_revision,
                              schema_fingerprint AS state_schema_fingerprint
                         FROM registry_internal.registry_state
                        WHERE singleton
                   ) AS active
                  WHERE created_issuer = $1
                    AND created_subject = $10
                    AND bound_context_reference = $9
                    AND ($2::text IS NULL OR entity_id = $2)
                    AND ($3::text IS NULL OR profile_id = $3)
                    AND ($4::text IS NULL OR status = $4)
                    AND ($5::text IS NULL OR input_digest = $5)
                    AND ($7::timestamptz IS NULL OR (created_at, run_id) < ($7, $8))
                  ORDER BY created_at DESC, run_id DESC
                  LIMIT $6",
            ),
            &[
                &filter.created_issuer,
                &filter.entity_id,
                &filter.profile_id,
                &status,
                &filter.input_digest,
                &(filter.limit + 1),
                &after_created_at,
                &after_run_id,
                &filter.bound_context_reference,
                &filter.created_subject,
            ],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    let has_more = rows.len() > filter.limit as usize;
    // Every row of one statement shares the CROSS JOINed singleton row, so
    // the first row's binding is the snapshot the whole page was filtered
    // and read under.
    let active_binding = rows.first().map(|row| {
        (
            row.get::<_, String>("state_package_revision"),
            row.get::<_, String>("state_schema_fingerprint"),
        )
    });
    let runs = rows
        .into_iter()
        .take(filter.limit as usize)
        .filter_map(|row| parse_run_row(&row))
        .collect::<Vec<_>>();
    if runs.len() != filter.limit as usize && has_more {
        return Err(IngestionStoreError::Unavailable);
    }
    Ok(IngestionRunPage {
        runs,
        active_binding,
        has_more,
    })
}

/// Record the bounded outcome of one refused chunk attempt. The refusal
/// itself is already audited by the ordinary batch boundary audit, so this
/// writes operational metadata only.
pub(crate) async fn record_attempt(
    client: &impl GenericClient,
    run_id: Uuid,
    outcome: IngestionAttemptOutcome,
    chunk_index: i64,
) -> Result<(), IngestionStoreError> {
    if chunk_index < 0 {
        return Err(IngestionStoreError::InvalidInput);
    }
    client
        .execute(
            "UPDATE registry_internal.registry_ingestion_runs
                SET last_attempt_outcome = $2,
                    last_attempt_chunk_index = $3,
                    updated_at = transaction_timestamp()
              WHERE run_id = $1",
            &[&run_id, &outcome.as_str(), &chunk_index],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    Ok(())
}

/// The open runs the activation of `registry` as `package_digest` blocks,
/// because it changes a rule of the run's Record type or access profile, or
/// removes one of them. A run from an earlier release names no contract and
/// continues only under the package it was planned against.
///
/// Every activation blocks a patch run, also one of the same package. Its
/// remaining items name Records by an `ETag` of the activation that answered
/// it, and the run's input digest fixes them, so none could commit again.
pub(crate) async fn changed_run_ids(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    package_digest: &str,
) -> Result<Vec<Uuid>, IngestionStoreError> {
    let rows = client
        .query(
            // A plan reads the table as an earlier release may have left it,
            // before this release added the column.
            "SELECT run_id, entity_id, profile_id, operation,
                    to_jsonb(run) ->> 'contract_reference' AS contract_reference
               FROM registry_internal.registry_ingestion_runs AS run
              WHERE status = 'open' AND (package_revision <> $1 OR operation = 'patch')
              ORDER BY run_id",
            &[&package_digest],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    let mut contracts = BTreeMap::new();
    let mut changed = Vec::new();
    for row in &rows {
        if row.get::<_, &str>("operation") == "patch" {
            changed.push(row.get("run_id"));
            continue;
        }
        let run_contract: Option<String> = row.get("contract_reference");
        let key: (String, String) = (row.get("entity_id"), row.get("profile_id"));
        let current = contracts
            .entry(key)
            .or_insert_with_key(|(entity_id, profile_id)| {
                crate::record_contract::registry_record_contract(registry, entity_id, profile_id)
            });
        if run_contract.is_none() || run_contract != *current {
            changed.push(row.get("run_id"));
        }
    }
    Ok(changed)
}

/// What the activation of `registry` as `package_digest` does to the open
/// runs, as [`changed_run_ids`] decides it.
pub(crate) async fn open_run_impact(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    package_digest: &str,
) -> Result<OpenImportRunImpact, IngestionStoreError> {
    let installed: bool = client
        .query_one(
            "SELECT to_regclass('registry_internal.registry_ingestion_runs') IS NOT NULL",
            &[],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?
        .get(0);
    if !installed {
        return Ok(OpenImportRunImpact::default());
    }
    let changed = changed_run_ids(client, registry, package_digest).await?;
    let row = client
        .query_one(
            "SELECT count(*) FILTER (WHERE NOT run_id = ANY($1))::bigint,
                    count(*) FILTER (WHERE run_id = ANY($1))::bigint,
                    min(created_at) FILTER (WHERE run_id = ANY($1))
               FROM registry_internal.registry_ingestion_runs
              WHERE status = 'open'",
            &[&changed],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    let count = |index: usize| {
        u64::try_from(row.get::<_, i64>(index)).map_err(|_| IngestionStoreError::Unavailable)
    };
    Ok(OpenImportRunImpact {
        continues: count(0)?,
        blocked: count(1)?,
        oldest_blocked_at: row.get(2),
    })
}

/// Block the open runs the activation changed a rule of, in the transaction
/// that makes it active, and answer their audit entries. The committed chunks
/// stay, and no remaining source byte is read under another rule.
pub(crate) async fn block_changed_runs(
    transaction: &tokio_postgres::Transaction<'_>,
    registry: &CompiledRegistry,
    package_digest: &str,
) -> Result<Vec<AuditEntry>, IngestionStoreError> {
    let changed = changed_run_ids(transaction, registry, package_digest).await?;
    if changed.is_empty() {
        return Ok(Vec::new());
    }
    transaction
        .query(
            &format!(
                "UPDATE registry_internal.registry_ingestion_runs
                    SET status = 'blocked',
                        blocked_reason = $2,
                        updated_at = transaction_timestamp()
                  WHERE run_id = ANY($1) AND status = 'open'
                  RETURNING {RUN_COLUMNS}",
            ),
            &[
                &changed,
                &IngestionBlockedReason::ActivePackageChanged.as_str(),
            ],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?
        .iter()
        .map(|row| {
            let run = parse_run_row(row).ok_or(IngestionStoreError::Unavailable)?;
            run_audit_entry(run_audit_record(
                "blocked",
                &run,
                package_digest,
                &run.created_principal_reference,
                None,
                None,
            ))
        })
        .collect()
}

/// Mark a run blocked for writes because the authority it consumes admits no
/// further chunk. The run remains inspectable under its retention policy.
/// Returns the number of rows changed: zero means the run was no longer
/// stored open, so the caller must answer the stored status instead of
/// writing a blocked transition that never happened.
pub(crate) async fn mark_blocked(
    client: &impl GenericClient,
    run_id: Uuid,
) -> Result<u64, IngestionStoreError> {
    client
        .execute(
            "UPDATE registry_internal.registry_ingestion_runs
                SET status = 'blocked',
                    blocked_reason = $2,
                    updated_at = transaction_timestamp()
              WHERE run_id = $1
                AND status = 'open'",
            &[
                &run_id,
                &IngestionBlockedReason::ImportAuthorityClosed.as_str(),
            ],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)
}

/// Cancel an open or blocked run, preserving the committed chunk prefix.
pub(crate) async fn cancel_run(
    client: &impl GenericClient,
    run_id: Uuid,
    outcome: IngestionAttemptOutcome,
) -> Result<Option<IngestionRunRecord>, IngestionStoreError> {
    let row = client
        .query_opt(
            &format!(
                "UPDATE registry_internal.registry_ingestion_runs
                    SET status = 'cancelled',
                        blocked_reason = NULL,
                        last_attempt_outcome = $2,
                        last_attempt_chunk_index = NULL,
                        updated_at = transaction_timestamp()
                  WHERE run_id = $1
                    AND status IN ('open', 'blocked')
                  RETURNING {RUN_COLUMNS}",
            ),
            &[&run_id, &outcome.as_str()],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    row.as_ref().and_then(parse_run_row).pipe_some()
}

/// Load the stored receipt of one committed chunk.
pub(crate) async fn load_chunk(
    client: &impl GenericClient,
    run_id: Uuid,
    chunk_index: i64,
) -> Result<Option<StoredChunkReceipt>, IngestionStoreError> {
    let row = client
        .query_opt(
            "SELECT chunk_index, chunk_digest, prefix_digest, item_count, end_item, receipt,
                    receipt_field_bindings, erased_at
               FROM registry_internal.registry_ingestion_run_chunks
              WHERE run_id = $1
                AND chunk_index = $2",
            &[&run_id, &chunk_index],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let erased_at: Option<chrono::DateTime<chrono::Utc>> = row.get("erased_at");
    Ok(Some(StoredChunkReceipt {
        chunk_index: row.get("chunk_index"),
        chunk_digest: row.get("chunk_digest"),
        prefix_digest: row.get("prefix_digest"),
        item_count: row.get("item_count"),
        end_item: row.get("end_item"),
        receipt: row.try_get("receipt").ok(),
        // A malformed stored map reads as absent, so the release refuses the
        // receipt as stored corruption instead of trusting a partial map.
        field_bindings: row
            .try_get::<_, Option<String>>("receipt_field_bindings")
            .ok()
            .flatten()
            .as_deref()
            .and_then(parse_field_bindings),
        erased: erased_at.is_some(),
    }))
}

/// Commit one chunk receipt and advance the run checkpoint. The caller holds
/// the run row lock inside the same transaction, so the guarded update must
/// advance exactly one row.
pub(crate) async fn commit_chunk(
    transaction: &tokio_postgres::Transaction<'_>,
    commit: &IngestionChunkCommit,
    outcome: IngestionAttemptOutcome,
) -> Result<(), IngestionStoreError> {
    if commit.chunk_index < 0
        || commit.item_count <= 0
        || commit.end_item < commit.item_count
        || commit.receipt.is_empty()
        || commit.receipt.len() > MAX_RECEIPT_BYTES
        || !valid_receipt(&commit.receipt)
        || commit.receipt_field_bindings.is_empty()
        || commit.receipt_field_bindings.len() > MAX_FIELD_BINDINGS_BYTES
        || parse_field_bindings(&commit.receipt_field_bindings).is_none()
    {
        return Err(IngestionStoreError::InvalidInput);
    }
    transaction
        .execute(
            "INSERT INTO registry_internal.registry_ingestion_run_chunks
                 (run_id, chunk_index, chunk_digest, prefix_digest, item_count, end_item,
                  receipt, receipt_field_bindings, erased_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL)",
            &[
                &commit.run_id,
                &commit.chunk_index,
                &commit.chunk_digest,
                &commit.prefix_digest,
                &commit.item_count,
                &commit.end_item,
                &commit.receipt,
                &commit.receipt_field_bindings,
            ],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    let records = receipt_records(&commit.receipt).ok_or(IngestionStoreError::InvalidInput)?;
    for (record_id, record_revision) in records {
        transaction
            .execute(
                "INSERT INTO registry_internal.registry_ingestion_run_chunk_records
                     (run_id, chunk_index, record_id, record_revision)
                 VALUES ($1, $2, $3, $4)",
                &[
                    &commit.run_id,
                    &commit.chunk_index,
                    &record_id,
                    &record_revision,
                ],
            )
            .await
            .map_err(|_| IngestionStoreError::Unavailable)?;
    }
    let next_index = commit.chunk_index + 1;
    let changed = transaction
        .execute(
            "UPDATE registry_internal.registry_ingestion_runs
                SET next_chunk_index = $2,
                    committed_items = committed_items + $3,
                    committed_prefix_digest = $4,
                    status = CASE WHEN $2 = chunk_count THEN 'complete' ELSE 'open' END,
                    last_attempt_outcome = $5,
                    last_attempt_chunk_index = $6,
                    updated_at = transaction_timestamp()
              WHERE run_id = $1
                AND next_chunk_index = $6
                AND status = 'open'",
            &[
                &commit.run_id,
                &next_index,
                &commit.item_count,
                &commit.prefix_digest,
                &outcome.as_str(),
                &commit.chunk_index,
            ],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    if changed != 1 {
        return Err(IngestionStoreError::Unavailable);
    }
    Ok(())
}

/// The record links one receipt describes, parsed from its own bounded shape.
/// Every result row of a batch answer carries the record id and revision.
fn receipt_records(receipt: &[u8]) -> Option<Vec<(Uuid, i64)>> {
    let value = parse_json_strict(receipt).ok()?;
    crate::batch_result::results(&value)?
        .iter()
        .map(crate::batch_result::position)
        .collect()
}

fn valid_receipt(receipt: &[u8]) -> bool {
    parse_json_strict(receipt)
        .is_ok_and(|value| value.get("snapshot").is_some_and(Value::is_string))
}

/// The canonical member-to-field-identity map one batch answer was produced
/// under: every data member is keyed by a stored field's api name, so the
/// map binds each member to the logical field id that produced it. A member
/// the active entity does not store refuses the derivation, because a
/// receipt the runtime built never carries one.
pub(crate) fn receipt_field_bindings(
    entity: &crate::model::CompiledEntity,
    receipt: &[u8],
) -> Option<String> {
    let value = parse_json_strict(receipt).ok()?;
    let results = crate::batch_result::results(&value)?;
    let mut bindings = serde_json::Map::new();
    for result in results {
        let data = result.pointer("/record/domainData")?.as_object()?;
        for member in data.keys() {
            let field = entity
                .stored_fields
                .iter()
                .find(|field| field.logical.api_name == *member)
                .map(|field| field.logical.id.clone())?;
            bindings.insert(member.clone(), Value::String(field));
        }
    }
    let canonical =
        registry_platform_canonical_json::canonicalize_json(&Value::Object(bindings)).ok()?;
    String::from_utf8(canonical).ok()
}

/// The stored member-to-field-identity map of one committed answer, parsed
/// strictly: a non-empty object of non-empty string field ids, nothing else.
pub(crate) fn parse_field_bindings(
    raw: &str,
) -> Option<std::collections::BTreeMap<String, String>> {
    let value = parse_json_strict(raw.as_bytes()).ok()?;
    let object = value.as_object()?;
    let mut bindings = std::collections::BTreeMap::new();
    for (member, field) in object {
        let field = field.as_str()?;
        if member.is_empty() || field.is_empty() {
            return None;
        }
        bindings.insert(member.clone(), field.to_owned());
    }
    Some(bindings)
}

/// Tombstone every chunk receipt that describes one erased revision of the
/// record. Called inside the record-history erasure transaction, so a receipt
/// never outlives the history it describes, while a receipt describing only
/// later revisions of the same record survives. The links are indexed by the
/// erased-record predicates, so the update starts from the matching links and
/// reaches only the chunks those links name; a chunk with several matching
/// links is still updated once, and the `erased_at IS NULL` guard keeps an
/// already-erased chunk untouched.
pub(crate) async fn scrub_receipts_for_records(
    transaction: &tokio_postgres::Transaction<'_>,
    entity_id: &str,
    record_id: Uuid,
    erase_through_revision: i64,
) -> Result<u64, IngestionStoreError> {
    if entity_id.is_empty() || erase_through_revision <= 0 {
        return Err(IngestionStoreError::InvalidInput);
    }
    let changed = transaction
        .execute(
            "UPDATE registry_internal.registry_ingestion_run_chunks AS chunk
                SET receipt = NULL,
                    erased_at = transaction_timestamp()
               FROM registry_internal.registry_ingestion_run_chunk_records AS link
               JOIN registry_internal.registry_ingestion_runs AS run
                 ON run.run_id = link.run_id
              WHERE chunk.erased_at IS NULL
                AND link.run_id = chunk.run_id
                AND link.chunk_index = chunk.chunk_index
                AND link.record_id = $2
                AND link.record_revision <= $3
                AND run.entity_id = $1",
            &[&entity_id, &record_id, &erase_through_revision],
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    Ok(changed)
}

/// The audit schema of every ingestion-run lifecycle and receipt-disclosure
/// entry.
pub const INGESTION_AUDIT_SCHEMA: &str = "breg-ingestion-audit/v1";

/// Append one value-free ingestion-run lifecycle or receipt-disclosure record
/// as a `response` entry. Digests and counts are hashes and integers; no source
/// row, chunk body, or bearer material ever appears. Callers append after the
/// transaction that decided the record commits, and release nothing to the
/// caller until the append is accepted. The entry correlates by the record's
/// request correlation, or by its run id when the transition had no request.
pub(crate) async fn append_run_audit(
    audit: &RegistryAudit,
    record: Value,
) -> Result<(), IngestionStoreError> {
    audit
        .append(run_audit_entry(record)?)
        .await
        .map_err(|_| IngestionStoreError::Unavailable)
}

/// The audit entry of one run record, under the request correlation it
/// names or else its run.
pub(crate) fn run_audit_entry(record: Value) -> Result<AuditEntry, IngestionStoreError> {
    let correlation = record
        .get("correlation")
        .or_else(|| record.get("runId"))
        .and_then(Value::as_str)
        .ok_or(IngestionStoreError::InvalidInput)?
        .to_owned();
    Ok(AuditEntry::response(
        INGESTION_AUDIT_SCHEMA,
        correlation,
        record,
    ))
}

/// The party and its basis belong to the current request, including when
/// disclosing a receipt from a run opened under a different basis.
pub(crate) struct RunParty {
    reference: String,
    basis: DirectPartyBasis,
}

impl RunParty {
    pub(crate) fn from_claims(
        audit: &RegistryAudit,
        activation: &str,
        claims: &ClaimContext,
    ) -> Result<Option<Self>, RegistryAuditError> {
        let Some(party) = claims.acting_for() else {
            return Ok(None);
        };
        Ok(Some(Self {
            reference: crate::audit::acting_for_reference(
                &audit.profile().key_hasher(),
                activation,
                party,
            )?,
            basis: DirectPartyBasis::from_context(claims.audit_context()),
        }))
    }
}

fn insert_run_party(record: &mut Value, party: Option<&RunParty>) {
    if let Some(party) = party {
        record["actingForReference"] = json!(party.reference);
        record["basis"] = json!(party.basis);
    }
}

/// The request a run transition is about to serve: what its `request` entry
/// names before the transition's first protected read or write.
pub(crate) struct RunRequest<'a> {
    /// `create`, `cancel`, `submitChunk`, or `chunkReceipt`.
    pub(crate) transition: &'a str,
    pub(crate) run_id: Option<Uuid>,
    pub(crate) chunk_index: Option<i64>,
    pub(crate) package_revision: &'a str,
    pub(crate) entity_id: &'a str,
    pub(crate) profile_id: &'a str,
    pub(crate) principal_reference: &'a str,
    pub(crate) party: Option<&'a RunParty>,
    pub(crate) audit_context: Option<&'a crate::audit::RequestAuditContext>,
    pub(crate) correlation: &'a str,
}

/// The accepted `request` entry of one run transition, which owes its
/// `response` in the ingestion schema.
pub(crate) struct RunAttempt {
    request: registry_platform_audit::AuditRequest,
    record: Value,
}

impl RunAttempt {
    /// Whether the transition's `response` entry was accepted.
    pub(crate) fn is_answered(&self) -> bool {
        self.request.is_answered()
    }

    /// Answer the request with the refusal the transition ended in,
    /// reporting whether the destination accepted it.
    pub(crate) async fn refuse(mut self) -> bool {
        let record = outcome_record(&self.record, "refused");
        self.request.respond(record).await.is_ok()
    }

    /// Answer the request as unfinished: the transition reached its commit,
    /// which either returned an error that does not prove it rolled back or
    /// succeeded before its response entry was accepted, so a refusal would
    /// describe an outcome that did not happen. Reports whether the
    /// destination accepted the answer.
    pub(crate) async fn abandon(mut self) -> bool {
        let record = outcome_record(&self.record, "unfinished");
        self.request.respond(record).await.is_ok()
    }
}

fn outcome_record(request: &Value, outcome: &str) -> Value {
    let mut record = request.clone();
    record["phase"] = json!("terminal");
    record["outcome"] = json!(outcome);
    record
}

/// Append the value-free `request` entry of one run transition, correlated by
/// the request that drives it, and return the handle that owes its
/// `response`. Callers append it before the transition's first protected
/// write and perform none unless it is accepted; the transition's `response`
/// entry, appended after commit, shares the correlation and answers it. A
/// transition that ends without one writes the `unfinished` outcome when the
/// handle is dropped. Only the request entry carries verified call context.
pub(crate) async fn begin_run_request(
    audit: &RegistryAudit,
    request: RunRequest<'_>,
) -> Result<RunAttempt, IngestionStoreError> {
    if !crate::audit::profile_is_keyed(audit.profile()) {
        return Err(IngestionStoreError::Unavailable);
    }
    let mut record = json!({
        "kind": "ingestionRun",
        "phase": "attempt",
        "transition": request.transition,
        "packageRevision": request.package_revision,
        "entityId": request.entity_id,
        "selectedAccessProfile": request.profile_id,
        "principalReference": request.principal_reference,
        "correlation": request.correlation,
    });
    if let Some(run_id) = request.run_id {
        record["runId"] = json!(run_id.to_string());
    }
    if let Some(chunk_index) = request.chunk_index {
        record["chunkIndex"] = json!(chunk_index);
    }
    insert_run_party(&mut record, request.party);
    let mut request_record = record.clone();
    crate::audit::insert_request_call_context(
        &mut request_record,
        request.audit_context,
        audit.profile(),
    )
    .map_err(|_| IngestionStoreError::Unavailable)?;
    let request = audit
        .begin(
            AuditEntry::request(
                INGESTION_AUDIT_SCHEMA,
                request.correlation.to_owned(),
                request_record,
            ),
            outcome_record(&record, "unfinished"),
        )
        .await
        .map_err(|_| IngestionStoreError::Unavailable)?;
    Ok(RunAttempt { request, record })
}

/// The canonical lifecycle record for one run transition.
pub(crate) fn run_audit_record(
    outcome: &str,
    run: &IngestionRunRecord,
    package_revision: &str,
    principal_reference: &str,
    party: Option<&RunParty>,
    correlation: Option<&str>,
) -> Value {
    let mut record = json!({
        "kind": "ingestionRun",
        "phase": "terminal",
        "outcome": outcome,
        "runId": run.run_id.to_string(),
        "packageRevision": package_revision,
        "entityId": run.entity_id,
        "operation": run.operation,
        "selectedAccessProfile": run.profile_id,
        "principalReference": principal_reference,
        "committedItems": run.committed_items,
        "nextChunkIndex": run.next_chunk_index,
        "status": run.status.as_str(),
    });
    insert_run_party(&mut record, party);
    if let Some(authority_id) = run.import_authority_id {
        record["importAuthorityId"] = json!(authority_id.to_string());
    }
    if let Some(reason) = run.blocked_reason {
        record["blockedReason"] = json!(reason.as_str());
    }
    if let Some(correlation) = correlation {
        record["correlation"] = json!(correlation);
    }
    record
}

/// The value-free disclosure record for one retained receipt release: a
/// replay and a recovery both release the stored batch answer a second
/// time, so both owe the journal a record of that disclosure, never the
/// answer itself.
pub(crate) fn receipt_disclosure_record(
    run: &IngestionRunRecord,
    chunk_index: i64,
    principal_reference: &str,
    party: Option<&RunParty>,
    correlation: Option<&str>,
) -> Value {
    let mut record = json!({
        "kind": "ingestionReceipt",
        "phase": "disclosure",
        "runId": run.run_id.to_string(),
        "chunkIndex": chunk_index,
        "packageRevision": run.package_revision,
        "entityId": run.entity_id,
        "operation": run.operation,
        "selectedAccessProfile": run.profile_id,
        "principalReference": principal_reference,
        "status": run.status.as_str(),
    });
    insert_run_party(&mut record, party);
    if let Some(correlation) = correlation {
        record["correlation"] = json!(correlation);
    }
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dropped_run_attempt_keeps_the_party_basis() {
        let profile =
            registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![9; 32].into())
                .unwrap();
        let (audit, capture) = crate::audit::test_support::capturing(profile);
        let party = Uuid::new_v4();
        let claims = ClaimContext::for_compiled(
            &bindings_registry(),
            "entry",
            Some("principal".to_owned()),
            "operator",
            Some("review".to_owned()),
            vec![],
        )
        .unwrap()
        .with_acting_for(Some(party));
        let reference =
            crate::audit::acting_for_reference(&audit.profile().key_hasher(), "activation", party)
                .unwrap();
        let party = RunParty::from_claims(&audit, "activation", &claims).unwrap();
        let attempt = begin_run_request(
            &audit,
            RunRequest {
                transition: "create",
                run_id: None,
                chunk_index: None,
                package_revision: "revision-1",
                entity_id: "entry",
                profile_id: "operator",
                principal_reference: "principal-reference",
                party: party.as_ref(),
                audit_context: claims.audit_context(),
                correlation: "create-request",
            },
        )
        .await
        .unwrap();
        drop(attempt);
        let entries = capture.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1]["record"]["outcome"], "unfinished");
        for entry in entries {
            assert_eq!(entry["record"]["actingForReference"], reference);
            assert_eq!(entry["record"]["basis"], "own-token");
            assert!(entry["record"].get("callContext").is_none());
        }
    }

    #[test]
    fn the_receipt_ceiling_is_the_idempotency_response_ceiling() {
        // A batch answer the coordinator accepts into the idempotency cache
        // must also persist as its chunk receipt; a smaller receipt ceiling
        // would roll a valid chunk back after commit-time acceptance.
        assert_eq!(MAX_RECEIPT_BYTES, crate::idempotency::MAX_HELD_BODY_BYTES);
    }

    fn run() -> NewIngestionRun {
        NewIngestionRun {
            created_issuer: "urn:registry-breg:test-issuer".to_owned(),
            created_subject: "principal".to_owned(),
            created_principal_reference: "principal-reference".to_owned(),
            package_revision: "revision-1".to_owned(),
            schema_fingerprint: "fingerprint-1".to_owned(),
            entity_id: "installation".to_owned(),
            operation: "create".to_owned(),
            profile_id: "facility-operator".to_owned(),
            bound_context_reference: "context-reference".to_owned(),
            input_digest: "a".repeat(64),
            input_length: 640,
            item_count: 5,
            chunk_count: 2,
            chunk_algorithm_version: "greedy-canonical-http-batch-v1".to_owned(),
            maximum_items: 4,
            maximum_bytes: 262_144,
            import_authority_id: None,
            contract_reference: "sha256:contract".to_owned(),
        }
    }

    #[test]
    fn a_consistent_run_binding_is_accepted() {
        assert_eq!(validate_new_run(&run()), Ok(()));
    }

    #[test]
    fn a_run_without_its_verified_creator_is_refused() {
        // Ownership is decided by the creator's issuer and subject, so a run
        // missing either has no owner and must not be stored.
        let mut binding = run();
        binding.created_issuer = String::new();
        assert_eq!(
            validate_new_run(&binding),
            Err(IngestionStoreError::InvalidInput)
        );
        let mut binding = run();
        binding.created_subject = String::new();
        assert_eq!(
            validate_new_run(&binding),
            Err(IngestionStoreError::InvalidInput)
        );
    }

    #[test]
    fn an_inconsistent_chunk_count_is_refused() {
        // Five items with four per chunk need two chunks; one is refused.
        let mut binding = run();
        binding.chunk_count = 1;
        assert_eq!(
            validate_new_run(&binding),
            Err(IngestionStoreError::InvalidInput)
        );
        // More chunks than items is refused the other way.
        let mut binding = run();
        binding.chunk_count = 6;
        assert_eq!(
            validate_new_run(&binding),
            Err(IngestionStoreError::InvalidInput)
        );
    }

    #[test]
    fn an_item_count_near_the_maximum_still_requires_its_minimum_chunk_count() {
        // The minimum chunk count must stay checkable when the announced
        // item count approaches i64::MAX; the ceiling arithmetic must not
        // overflow while refusing one chunk for the whole input.
        let mut binding = run();
        binding.item_count = i64::MAX;
        binding.input_length = i64::MAX;
        binding.chunk_count = 1;
        assert_eq!(
            validate_new_run(&binding),
            Err(IngestionStoreError::InvalidInput)
        );
    }

    #[test]
    fn the_exact_minimum_chunk_count_boundary_is_accepted() {
        // Two hundred items with one hundred per chunk need exactly two
        // chunks; the boundary count is accepted and one below is refused.
        let mut binding = run();
        binding.item_count = 200;
        binding.maximum_items = 100;
        binding.chunk_count = 2;
        assert_eq!(validate_new_run(&binding), Ok(()));
        binding.chunk_count = 1;
        assert_eq!(
            validate_new_run(&binding),
            Err(IngestionStoreError::InvalidInput)
        );
    }

    #[test]
    fn a_malformed_input_digest_is_refused() {
        let mut binding = run();
        binding.input_digest = "A".repeat(64);
        assert_eq!(
            validate_new_run(&binding),
            Err(IngestionStoreError::InvalidInput)
        );
        let mut binding = run();
        binding.input_digest = "a".repeat(63);
        assert_eq!(
            validate_new_run(&binding),
            Err(IngestionStoreError::InvalidInput)
        );
    }

    #[test]
    fn a_run_document_reports_the_stored_status() {
        let mut record = IngestionRunRecord {
            run_id: Uuid::new_v4(),
            created_issuer: "urn:registry-breg:test-issuer".to_owned(),
            created_subject: "principal".to_owned(),
            created_principal_reference: "principal-reference".to_owned(),
            package_revision: "revision-1".to_owned(),
            schema_fingerprint: "fingerprint-1".to_owned(),
            entity_id: "installation".to_owned(),
            operation: "create".to_owned(),
            profile_id: "facility-operator".to_owned(),
            bound_context_reference: "context-reference".to_owned(),
            input_digest: "a".repeat(64),
            input_length: 640,
            item_count: 5,
            chunk_count: 2,
            chunk_algorithm_version: "greedy-canonical-http-batch-v1".to_owned(),
            maximum_items: 4,
            maximum_bytes: 262_144,
            import_authority_id: None,
            status: IngestionRunStatus::Open,
            blocked_reason: None,
            next_chunk_index: 1,
            committed_items: 4,
            committed_prefix_digest: "b".repeat(64),
            last_attempt_outcome: Some(IngestionAttemptOutcome::Committed),
            last_attempt_chunk_index: Some(0),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let rendered = record.response_json();
        assert_eq!(rendered["status"], "open");
        assert_eq!(rendered["blockedReason"], Value::Null);
        assert_eq!(rendered["complete"], false);
        record.status = IngestionRunStatus::Blocked;
        record.blocked_reason = Some(IngestionBlockedReason::ActivePackageChanged);
        let rendered = record.response_json();
        assert_eq!(rendered["status"], "blocked");
        assert_eq!(rendered["blockedReason"], "activePackageChanged");
        assert_eq!(rendered["nextChunkIndex"], 1);
    }

    #[test]
    fn a_receipt_without_record_links_is_refused() {
        let commit = IngestionChunkCommit {
            run_id: Uuid::new_v4(),
            chunk_index: 0,
            chunk_digest: "a".repeat(64),
            prefix_digest: "b".repeat(64),
            item_count: 1,
            end_item: 1,
            receipt: br#"{"snapshot":"ref"}"#.to_vec(),
            receipt_field_bindings: "{}".to_owned(),
        };
        assert_eq!(
            receipt_records(&commit.receipt),
            None,
            "a receipt without results carries no record links and is refused"
        );
    }

    #[test]
    fn a_nested_receipt_links_its_exact_record_revision() {
        let id = Uuid::from_u128(1);
        let receipt = format!(
            r#"{{"results":[{{"operation":"patch","etag":"\"breg-test\"","record":{{"recordId":"{id}","revisionId":"9007199254740993","domainData":{{}}}}}}]}}"#
        );
        assert_eq!(
            receipt_records(receipt.as_bytes()),
            Some(vec![(id, 9_007_199_254_740_993)])
        );
    }

    fn bindings_registry() -> crate::model::CompiledRegistry {
        let fixture = r#"{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"bindings-test","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "datasets":{"test-dataset": {}},"recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable","classification":"internal",
            "fields":[
              {"id":"tenant","type":"string","minimumLength":1,"maximumLength":64,"required":true,"classification":"internal"},
              {"id":"serial-code","apiName":"serialNumber","type":"string","maximumLength":64,"classification":"internal"}
            ]
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],
            "requiredPurposes":["review"],
            "permissions":{"records":[{
              "recordType":"entry","operations":["create"],
              "readableFields":["tenant","serial-code"],
              "writableFields":["tenant","serial-code"],
              "rowBoundaries":"unrestricted"
            }]}
          }}
        }"#;
        let project =
            crate::contract::parse_project_json(fixture.as_bytes()).expect("the fixture parses");
        crate::compiler::compile_project(&project, &[], crate::compiler::CompileProfile::Authoring)
            .expect("the fixture compiles")
    }

    #[test]
    fn a_receipt_derives_the_field_identities_its_members_were_committed_under() {
        let registry = bindings_registry();
        let entity = registry.entities().get("entry").expect("fixture entity");
        let receipt = br#"{"results":[
            {"record":{"recordId":"11111111-1111-4111-8111-111111111111",
             "revisionId":"1","domainData":{"serialNumber":"SN-1","tenant":"a"}}}]}"#;
        let bindings = receipt_field_bindings(entity, receipt).expect("the map derives");
        assert_eq!(
            bindings, r#"{"serialNumber":"serial-code","tenant":"tenant"}"#,
            "each member binds to the logical field id that produced it"
        );
        assert_eq!(
            parse_field_bindings(&bindings).expect("the derived map parses"),
            std::collections::BTreeMap::from([
                ("serialNumber".to_owned(), "serial-code".to_owned()),
                ("tenant".to_owned(), "tenant".to_owned()),
            ])
        );
    }

    #[test]
    fn a_member_the_entity_does_not_store_refuses_the_derivation() {
        let registry = bindings_registry();
        let entity = registry.entities().get("entry").expect("fixture entity");
        assert_eq!(
            receipt_field_bindings(
                entity,
                br#"{"results":[{"record":{"recordId":"11111111-1111-4111-8111-111111111111",
                     "revisionId":"1","domainData":{"ghost":"x"}}}]}"#,
            ),
            None,
            "a member no stored field produces cannot be bound"
        );
        assert_eq!(
            receipt_field_bindings(entity, br#"{"snapshot":"ref"}"#),
            None,
            "an answer without results carries no members to bind"
        );
    }

    #[test]
    fn a_field_bindings_map_parses_strictly() {
        assert_eq!(
            parse_field_bindings(r#"{"serialNumber":"serial-code"}"#),
            Some(std::collections::BTreeMap::from([(
                "serialNumber".to_owned(),
                "serial-code".to_owned()
            )]))
        );
        assert_eq!(parse_field_bindings("{"), None, "malformed JSON refuses");
        assert_eq!(
            parse_field_bindings(r#"["serialNumber"]"#),
            None,
            "a non-object refuses"
        );
        assert_eq!(
            parse_field_bindings(r#"{"serialNumber":7}"#),
            None,
            "a non-string field id refuses"
        );
        assert_eq!(
            parse_field_bindings(r#"{"":"serial-code"}"#),
            None,
            "an empty member name refuses"
        );
        assert_eq!(
            parse_field_bindings(r#"{"serialNumber":""}"#),
            None,
            "an empty field id refuses"
        );
    }

    #[test]
    fn a_full_width_valid_projection_derives_a_map_the_ceiling_admits() {
        // The compiler bounds every field id and api name at 64 bytes and the
        // contract bounds the per-entity field scale at
        // MAX_ENCRYPTED_FIELDS_PER_ENTITY, so this is the widest map one valid
        // chunk answer can carry. A ceiling under that width would roll back
        // every chunk submission of a valid configuration, while the batch
        // answer itself stays within its own bound.
        let field_count = crate::contract::MAX_ENCRYPTED_FIELDS_PER_ENTITY;
        let ids: Vec<String> = (0..field_count)
            .map(|index| format!("f{index:08}{}", "x".repeat(55)))
            .collect();
        let api_names: Vec<String> = (0..field_count)
            .map(|index| format!("m{index:08}{}", "x".repeat(55)))
            .collect();
        let fields = ids
            .iter()
            .zip(&api_names)
            .map(|(id, api_name)| {
                format!(
                    r#"{{"id":"{id}","apiName":"{api_name}","type":"string","maximumLength":1,"classification":"internal"}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let readable = ids
            .iter()
            .map(|id| format!(r#""{id}""#))
            .collect::<Vec<_>>()
            .join(",");
        let fixture = format!(
            r#"{{
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"bindings-test","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
              "datasets":{{"test-dataset": {{}}}},"recordTypes":{{"entry":{{"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable","classification":"internal",
                "fields":[{fields}]
              }}}},
              "accessProfiles":{{"operator":{{"default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],
                "requiredPurposes":["review"],
                "permissions":{{"records":[{{
                  "recordType":"entry","operations":["create"],
                  "readableFields":[{readable}],
                  "writableFields":[{readable}],
                  "rowBoundaries":"unrestricted"
                }}]}}
              }}}}
            }}"#
        );
        let project =
            crate::contract::parse_project_json(fixture.as_bytes()).expect("the fixture parses");
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .expect("the fixture compiles");
        let entity = registry.entities().get("entry").expect("fixture entity");
        let members = api_names
            .iter()
            .map(|name| format!(r#""{name}":1"#))
            .collect::<Vec<_>>()
            .join(",");
        let receipt = format!(
            r#"{{"results":[{{"record":{{"recordId":"11111111-1111-4111-8111-111111111111","revisionId":"1","domainData":{{{members}}}}}}}]}}"#
        );
        let bindings = receipt_field_bindings(entity, receipt.as_bytes()).expect("the map derives");
        // Every entry is a quoted 64-byte api name, a colon, a quoted 64-byte
        // field id, and its comma, inside one object.
        let widest = 2 + field_count * (2 + 64 + 1 + 2 + 64 + 1) - 1;
        assert_eq!(bindings.len(), widest, "the fixture reaches the bound");
        assert!(
            !bindings.is_empty()
                && bindings.len() <= MAX_FIELD_BINDINGS_BYTES
                && parse_field_bindings(&bindings).is_some(),
            "commit_chunk must accept the widest valid projection map: {} bytes against a {}-byte ceiling",
            bindings.len(),
            MAX_FIELD_BINDINGS_BYTES
        );
    }

    #[test]
    fn an_empty_prefix_digest_matches_the_sha256_of_nothing() {
        assert_eq!(
            empty_digest_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
