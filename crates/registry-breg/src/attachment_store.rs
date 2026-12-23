// SPDX-License-Identifier: Apache-2.0

//! Request/version references are distinct from registry-scoped deduplicated bytes.
//! Callers admit the typed request row before invoking this internal store. The
//! request state lock orders draft mutations against submission and erasure; a
//! transaction advisory lock orders every blob reference against physical deletion.

use std::collections::BTreeMap;

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio_postgres::{GenericClient, Transaction};
use uuid::Uuid;

use crate::mutation::MutationError;
use crate::postgres::SqlIdentifier;
use crate::proposal_workflow::AttachmentManifestEntry;

pub(crate) mod additions;

pub(crate) const ATTACHMENT_TABLES: &[(&str, &[&str])] = &[
    ("registry_attachment_storage_binding", &["INSERT", "SELECT"]),
    (
        "registry_attachment_verification",
        &["INSERT", "SELECT", "UPDATE", "DELETE"],
    ),
    (
        "registry_attachment_blobs",
        &["INSERT", "SELECT", "UPDATE", "DELETE"],
    ),
    (
        "registry_proposal_attachments",
        &["INSERT", "SELECT", "UPDATE", "DELETE"],
    ),
    ("registry_proposal_additions", &["INSERT", "SELECT"]),
    // The runtime only adds record references. Erasure runs as the owning
    // migration role, and a write-once slot is never updated or deleted.
    ("registry_record_attachments", &["INSERT", "SELECT"]),
];

/// The verification job table in the shape `registry-platform-dispatch`
/// declares, and the runtime grants on it. It holds only job identities,
/// states, and timestamps, so it carries no row-level security: the shared
/// dispatch core reads it for observation outside an admitted transaction,
/// and every verdict, blob, and reference row it joins keeps its own.
pub(crate) const VERIFICATION_JOB_TABLE: (&str, &[&str]) = (
    "registry_attachment_verification_jobs",
    &["INSERT", "SELECT", "UPDATE", "DELETE"],
);

pub(crate) const INDEXES: &[crate::postgres::prepared_indexes::StaticInternalIndexSpec] = &[
    crate::postgres::prepared_indexes::InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_attachment_live_references",
        "registry_internal.registry_proposal_attachments",
        "CREATE INDEX registry_attachment_live_references
             ON registry_internal.registry_proposal_attachments (sha256) WHERE erased_at IS NULL",
    ),
    crate::postgres::prepared_indexes::InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_addition_live_references",
        "registry_internal.registry_proposal_additions",
        "CREATE INDEX registry_addition_live_references
             ON registry_internal.registry_proposal_additions (sha256) WHERE erased_at IS NULL",
    ),
    crate::postgres::prepared_indexes::InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_record_attachment_live_references",
        "registry_internal.registry_record_attachments",
        "CREATE INDEX registry_record_attachment_live_references
             ON registry_internal.registry_record_attachments (sha256) WHERE erased_at IS NULL",
    ),
];

pub(crate) async fn install(
    client: &impl GenericClient,
    role: &SqlIdentifier,
) -> Result<(), MutationError> {
    client.batch_execute(
        "CREATE TABLE IF NOT EXISTS registry_internal.registry_attachment_storage_binding (
            singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
            backend_id text NOT NULL CHECK (backend_id <> ''),
            verification_policy text NOT NULL DEFAULT 'disabled' CHECK (verification_policy <> ''),
            pinned_at timestamptz NOT NULL DEFAULT transaction_timestamp()
        );
        CREATE TABLE IF NOT EXISTS registry_internal.registry_attachment_blobs (
            sha256 text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
            byte_size bigint NOT NULL CHECK (byte_size BETWEEN 0 AND 16777216),
            backend_id text NOT NULL,
            content bytea,
            state text NOT NULL CHECK (state IN ('staged','live','delete_pending','delete_confirmed')),
            deletion_checked_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
            CHECK ((backend_id = 'database' AND content IS NOT NULL AND octet_length(content) = byte_size)
                OR (backend_id <> 'database' AND content IS NULL))
        );
        CREATE TABLE IF NOT EXISTS registry_internal.registry_attachment_verification (
            sha256 text NOT NULL REFERENCES registry_internal.registry_attachment_blobs ON DELETE CASCADE,
            policy_digest text NOT NULL CHECK (policy_digest <> 'disabled' AND policy_digest <> ''),
            content_type text NOT NULL,
            verdict text NOT NULL DEFAULT 'pending' CHECK (verdict IN ('pending','approved','rejected')),
            verification_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
            PRIMARY KEY (sha256,policy_digest,content_type)
        );
        CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_attachments (
            action_id text NOT NULL,
            proposal_id uuid NOT NULL,
            submission_version bigint NOT NULL CHECK (submission_version BETWEEN 1 AND 4294967295),
            slot_id text NOT NULL,
            sha256 text CHECK (sha256 ~ '^[0-9a-f]{64}$'),
            content_type text,
            byte_size bigint CHECK (byte_size BETWEEN 0 AND 16777216),
            uploaded_at timestamptz,
            uploaded_by text,
            erased_at timestamptz,
            PRIMARY KEY (action_id, proposal_id, submission_version, slot_id),
            FOREIGN KEY (action_id,proposal_id) REFERENCES registry_internal.registry_proposal_state,
            CHECK ((erased_at IS NULL AND sha256 IS NOT NULL AND content_type IS NOT NULL
                    AND byte_size IS NOT NULL AND uploaded_at IS NOT NULL AND uploaded_by IS NOT NULL)
                OR (erased_at IS NOT NULL AND sha256 IS NULL AND content_type IS NULL
                    AND byte_size IS NULL AND uploaded_at IS NULL AND uploaded_by IS NULL))
        );
        ALTER TABLE registry_internal.registry_proposal_attachments
            ADD COLUMN IF NOT EXISTS uploaded_by_stated_actor text
            CHECK (uploaded_by_stated_actor IS NULL OR uploaded_by IS NOT NULL);
        ALTER TABLE registry_internal.registry_proposal_attachments
            ADD COLUMN IF NOT EXISTS document_type text
            CHECK (document_type IS NULL OR (document_type <> '' AND sha256 IS NOT NULL));
        CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_additions (
            action_id text NOT NULL,
            proposal_id uuid NOT NULL,
            submission_version bigint NOT NULL CHECK (submission_version BETWEEN 1 AND 4294967295),
            addition_id uuid NOT NULL,
            slot_id text NOT NULL,
            sha256 text CHECK (sha256 ~ '^[0-9a-f]{64}$'),
            content_type text,
            byte_size bigint CHECK (byte_size BETWEEN 1 AND 16777216),
            added_at timestamptz,
            added_by text,
            erased_at timestamptz,
            PRIMARY KEY (action_id, proposal_id, submission_version, addition_id),
            FOREIGN KEY (action_id,proposal_id) REFERENCES registry_internal.registry_proposal_state,
            CHECK ((erased_at IS NULL AND sha256 IS NOT NULL AND content_type IS NOT NULL
                    AND byte_size IS NOT NULL AND added_at IS NOT NULL AND added_by IS NOT NULL)
                OR (erased_at IS NOT NULL AND sha256 IS NULL AND content_type IS NULL
                    AND byte_size IS NULL AND added_at IS NULL AND added_by IS NULL))
        );
        ALTER TABLE registry_internal.registry_proposal_additions
            ADD COLUMN IF NOT EXISTS added_by_stated_actor text
            CHECK (added_by_stated_actor IS NULL OR added_by IS NOT NULL);
        CREATE TABLE IF NOT EXISTS registry_internal.registry_record_attachments (
            entity_id text NOT NULL CHECK (entity_id <> ''),
            record_id uuid NOT NULL,
            slot_id text NOT NULL CHECK (slot_id <> ''),
            sha256 text CHECK (sha256 ~ '^[0-9a-f]{64}$'),
            content_type text CHECK (content_type <> ''),
            byte_size bigint CHECK (byte_size BETWEEN 1 AND 16777216),
            attached_revision bigint CHECK (attached_revision > 0),
            attached_at timestamptz,
            attached_by text,
            erased_at timestamptz,
            PRIMARY KEY (entity_id, record_id, slot_id),
            CHECK ((erased_at IS NULL AND sha256 IS NOT NULL AND content_type IS NOT NULL
                    AND byte_size IS NOT NULL AND attached_revision IS NOT NULL
                    AND ((attached_at IS NOT NULL AND attached_by IS NOT NULL)
                        OR (attached_at IS NULL AND attached_by IS NULL)))
                OR (erased_at IS NOT NULL AND sha256 IS NULL AND content_type IS NULL
                    AND byte_size IS NULL AND attached_revision IS NULL
                    AND attached_at IS NULL AND attached_by IS NULL))
        );"
    ).await.map_err(unavailable)?;
    crate::postgres::prepared_indexes::ensure_static_internal_indexes(client, INDEXES)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let revoke_grantees = crate::postgres::RuntimeRevoke::detect(client, role)
        .await
        .map_err(unavailable)?
        .with_public();
    let job_table = crate::attachment_verification_worker::job_table();
    client
        .batch_execute(&job_table.table_statement())
        .await
        .map_err(unavailable)?;
    let job_indexes: Vec<crate::postgres::prepared_indexes::InternalIndexSpec> = job_table
        .index_specs()
        .into_iter()
        .map(Into::into)
        .collect();
    crate::postgres::prepared_indexes::ensure_internal_indexes(client, &job_indexes)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let (table, grants) = VERIFICATION_JOB_TABLE;
    client
        .batch_execute(&format!(
            "REVOKE ALL ON registry_internal.{table} FROM {revoke_grantees};
             GRANT {} ON registry_internal.{table} TO {role};",
            grants.join(", "),
            role = role.quoted()
        ))
        .await
        .map_err(unavailable)?;
    for (table, grants) in ATTACHMENT_TABLES {
        // The SQL role is trusted engine code. RLS requires an admitted runtime
        // transaction, while current request-row authority is checked by callers.
        // The owning migration role retains its explicit maintenance boundary.
        client.batch_execute(&format!(
            "REVOKE ALL ON registry_internal.{table} FROM {revoke_grantees};
             GRANT {} ON registry_internal.{table} TO {role};
             ALTER TABLE registry_internal.{table} ENABLE ROW LEVEL SECURITY;
             ALTER TABLE registry_internal.{table} FORCE ROW LEVEL SECURITY;
             DROP POLICY IF EXISTS attachment_runtime ON registry_internal.{table};
             CREATE POLICY attachment_runtime ON registry_internal.{table} TO {role}
             USING (NULLIF(current_setting('registry.active_package_revision',true),'') IS NOT NULL
                    AND NULLIF(current_setting('registry.principal',true),'') IS NOT NULL)
             WITH CHECK (NULLIF(current_setting('registry.active_package_revision',true),'') IS NOT NULL
                    AND NULLIF(current_setting('registry.principal',true),'') IS NOT NULL);
             DROP POLICY IF EXISTS attachment_operator ON registry_internal.{table};
             CREATE POLICY attachment_operator ON registry_internal.{table}
             USING (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'registry_internal.{table}'::regclass))
             WITH CHECK (current_user = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'registry_internal.{table}'::regclass));",
            grants.join(", "), role=role.quoted()
        )).await.map_err(unavailable)?;
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AttachmentMetadata {
    pub slot_id: String,
    pub content_type: String,
    pub byte_size: u64,
    pub sha256: String,
    pub uploaded_at: String,
    pub uploaded_by: String,
    pub verification_status: AttachmentVerificationStatus,
    /// The document the applicant stated this file is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_type: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum AttachmentVerificationStatus {
    NotRequired,
    Pending,
    Approved,
    Rejected,
}
impl AttachmentVerificationStatus {
    pub(crate) fn permits_content(self) -> bool {
        matches!(self, Self::NotRequired | Self::Approved)
    }
    fn from_storage(value: &str) -> Result<Self, MutationError> {
        match value {
            "notRequired" => Ok(Self::NotRequired),
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            _ => Err(MutationError::Unavailable),
        }
    }
}
const METADATA_SELECT:&str = "SELECT a.slot_id,a.content_type,a.byte_size,a.sha256,
    to_char(a.uploaded_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),a.uploaded_by,
    CASE WHEN COALESCE(p.verification_policy,'disabled')='disabled' THEN 'notRequired'
         ELSE COALESCE(v.verdict,'pending') END,a.document_type
    FROM registry_internal.registry_proposal_attachments a
    LEFT JOIN registry_internal.registry_attachment_storage_binding p ON p.singleton
    LEFT JOIN registry_internal.registry_attachment_verification v
      ON v.sha256=a.sha256 AND v.policy_digest=p.verification_policy AND v.content_type=a.content_type";
fn metadata_row(row: tokio_postgres::Row) -> Result<AttachmentMetadata, MutationError> {
    Ok(AttachmentMetadata {
        slot_id: row.get(0),
        content_type: row.get(1),
        byte_size: u64::try_from(row.get::<_, i64>(2)).map_err(|_| MutationError::Unavailable)?,
        sha256: row.get(3),
        uploaded_at: row.get(4),
        uploaded_by: row.get(5),
        verification_status: AttachmentVerificationStatus::from_storage(&row.get::<_, String>(6))?,
        document_type: row.get(7),
    })
}

#[derive(Clone)]
pub(crate) struct StoredAttachment {
    pub metadata: AttachmentMetadata,
    pub backend_id: String,
    pub content: Option<Vec<u8>>,
}

pub(crate) fn content_hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Acquire before any external PUT/GET/DELETE. The lock lasts until transaction
/// completion and must also cover creation/removal of every live reference.
pub(crate) async fn lock_hash(
    client: &impl GenericClient,
    hash: &str,
) -> Result<(), MutationError> {
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(MutationError::InvalidRequest);
    }
    client
        .execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 960))",
            &[&hash],
        )
        .await
        .map_err(unavailable)?;
    Ok(())
}

async fn require_draft(
    client: &impl GenericClient,
    entity: &str,
    id: Uuid,
    version: i64,
) -> Result<(), MutationError> {
    let row = client
        .query_opt(
            "SELECT state,submission_version,detail_erased_at IS NULL FROM
             registry_internal.registry_proposal_state WHERE action_id=$1 AND proposal_id=$2 FOR
             UPDATE",
            &[&entity, &id],
        )
        .await
        .map_err(unavailable)?
        .ok_or(MutationError::PreconditionFailed)?;
    if row.get::<_, String>(0) != "draft"
        || row.get::<_, i64>(1) != version
        || !row.get::<_, bool>(2)
    {
        return Err(MutationError::PreconditionFailed);
    }
    Ok(())
}

/// Call in a separately committed admitted transaction before an external PUT.
/// An interrupted upload leaves a durable staged row for operator cleanup.
pub(crate) async fn stage_external(
    client: &impl GenericClient,
    hash: &str,
    byte_size: u64,
    backend_id: &str,
    verification_policy: &str,
) -> Result<(), MutationError> {
    if backend_id == "database" || byte_size > 16777216 {
        return Err(MutationError::InvalidRequest);
    }
    pin_backend(client, backend_id, verification_policy).await?;
    lock_hash(client, hash).await?;
    let size = i64::try_from(byte_size).map_err(|_| MutationError::InvalidRequest)?;
    client
        .execute(
            "INSERT INTO registry_internal.registry_attachment_blobs
             (sha256,byte_size,backend_id,state) VALUES ($1,$2,$3,'staged') ON CONFLICT DO NOTHING",
            &[&hash, &size, &backend_id],
        )
        .await
        .map_err(unavailable)?;
    require_backend(client, hash, backend_id, byte_size).await?;
    // A durable staging commit precedes every external write, including reuse
    // after a previously confirmed deletion. Keep live shared blobs live.
    client
        .execute(
            "UPDATE registry_internal.registry_attachment_blobs SET state='staged',
             created_at=transaction_timestamp(), deletion_checked_at=NULL
         WHERE sha256=$1 AND state <> 'live'",
            &[&hash],
        )
        .await
        .map_err(unavailable)?;
    Ok(())
}

pub(crate) async fn require_backend(
    client: &impl GenericClient,
    hash: &str,
    backend: &str,
    size: u64,
) -> Result<(), MutationError> {
    let row=client.query_one("SELECT backend_id,byte_size FROM registry_internal.registry_attachment_blobs WHERE sha256=$1", &[&hash]).await.map_err(unavailable)?;
    if row.get::<_, String>(0) != backend || row.get::<_, i64>(1) != size as i64 {
        return Err(MutationError::Conflict);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn put(
    client: &Transaction<'_>,
    entity: &str,
    id: Uuid,
    version: i64,
    slot: &str,
    content_type: &str,
    document_type: Option<&str>,
    bytes: &[u8],
    actor: &str,
    stated_actor: Option<&str>,
    backend: &str,
    verification_policy: &str,
) -> Result<AttachmentMetadata, MutationError> {
    require_draft(client, entity, id, version).await?;
    if bytes.len() > 16777216 {
        return Err(MutationError::InvalidRequest);
    }
    pin_backend(client, backend, verification_policy).await?;
    let hash = content_hash(bytes);
    // Sorted locks avoid deadlocks when two requests swap their prior hashes.
    let old = client
        .query_opt(
            "SELECT sha256 FROM registry_internal.registry_proposal_attachments WHERE
             action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND slot_id=$4 AND
             erased_at IS NULL",
            &[&entity, &id, &version, &slot],
        )
        .await
        .map_err(unavailable)?
        .map(|r| r.get::<_, String>(0));
    let mut hashes = vec![hash.clone()];
    if let Some(old) = &old {
        hashes.push(old.clone());
    }
    hashes.sort();
    hashes.dedup();
    for h in hashes {
        lock_hash(client, &h).await?;
    }
    put_blob(
        client,
        &hash,
        content_type,
        bytes,
        backend,
        verification_policy,
    )
    .await?;
    let size = bytes.len() as i64;
    let row=client.query_one("INSERT INTO registry_internal.registry_proposal_attachments
             (action_id,proposal_id,submission_version,slot_id,sha256,content_type,byte_size,uploaded_at,uploaded_by,uploaded_by_stated_actor,document_type)
             VALUES ($1,$2,$3,$4,$5,$6,$7,transaction_timestamp(),$8,$9,$10) ON CONFLICT
             (action_id,proposal_id,submission_version,slot_id) DO UPDATE SET
             sha256=EXCLUDED.sha256,content_type=EXCLUDED.content_type,byte_size=EXCLUDED.byte_size,uploaded_at=EXCLUDED.uploaded_at,uploaded_by=EXCLUDED.uploaded_by,uploaded_by_stated_actor=EXCLUDED.uploaded_by_stated_actor,document_type=EXCLUDED.document_type
             WHERE registry_proposal_attachments.erased_at IS NULL RETURNING to_char(uploaded_at AT TIME
             ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')", &[&entity,&id,&version,&slot,&hash,&content_type,&size,&actor,&stated_actor,&document_type]).await.map_err(unavailable)?;
    if let Some(old) = old {
        retire_unreferenced(client, &old).await?;
    }
    let verification_status = verification_status(client, &hash, content_type).await?;
    Ok(AttachmentMetadata {
        verification_status,
        slot_id: slot.to_owned(),
        content_type: content_type.to_owned(),
        byte_size: bytes.len() as u64,
        sha256: hash,
        uploaded_at: row.get(0),
        uploaded_by: actor.to_owned(),
        document_type: document_type.map(str::to_owned),
    })
}

/// Insert or verify live blob bytes under the caller's hash lock.
///
/// When a fresh database blob row is inserted, its backend, byte size, exact
/// content, `state = 'live'`, and `deletion_checked_at IS NULL` are already
/// established by the `INSERT`, avoiding a second full-blob transfer and a
/// redundant `UPDATE`. On conflict or external-backend reuse, verify backend
/// and content integrity and only revive rows that are not already live and
/// unchecked.
async fn store_live_blob(
    client: &Transaction<'_>,
    hash: &str,
    bytes: &[u8],
    backend: &str,
) -> Result<(), MutationError> {
    let size = bytes.len() as i64;
    let inserted = if backend == "database" {
        client
            .execute(
                "INSERT INTO registry_internal.registry_attachment_blobs
             (sha256,byte_size,backend_id,content,state) VALUES ($1,$2,'database',$3,'live') ON
             CONFLICT DO NOTHING",
                &[&hash, &size, &bytes],
            )
            .await
            .map_err(unavailable)?
            == 1
    } else {
        false
    };
    if inserted {
        return Ok(());
    }
    require_backend(client, hash, backend, bytes.len() as u64).await?;
    if backend == "database" {
        let intact: bool = client
            .query_one(
                "SELECT content=$2 FROM registry_internal.registry_attachment_blobs WHERE sha256=$1",
                &[&hash, &bytes],
            )
            .await
            .map_err(unavailable)?
            .get(0);
        if !intact {
            return Err(MutationError::Unavailable);
        }
    }
    client
        .execute(
            "UPDATE registry_internal.registry_attachment_blobs
             SET state='live', deletion_checked_at=NULL
             WHERE sha256=$1 AND (state <> 'live' OR deletion_checked_at IS NOT NULL)",
            &[&hash],
        )
        .await
        .map_err(unavailable)?;
    Ok(())
}

/// Store exact bytes and enqueue verification under the caller's hash lock.
async fn put_blob(
    client: &Transaction<'_>,
    hash: &str,
    content_type: &str,
    bytes: &[u8],
    backend: &str,
    verification_policy: &str,
) -> Result<(), MutationError> {
    store_live_blob(client, hash, bytes, backend).await?;
    request_verification(client, hash, content_type, verification_policy).await?;
    Ok(())
}

async fn request_verification(
    client: &Transaction<'_>,
    hash: &str,
    content_type: &str,
    verification_policy: &str,
) -> Result<(), MutationError> {
    if verification_policy == "disabled" {
        return Ok(());
    }
    // A new verdict row and its verification job commit together, so
    // every pending verdict has exactly one job a worker can claim.
    let created = client
        .query_opt(
            "INSERT INTO registry_internal.registry_attachment_verification
             (sha256,policy_digest,content_type) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING
             RETURNING verification_id",
            &[&hash, &verification_policy, &content_type],
        )
        .await
        .map_err(unavailable)?;
    if let Some(row) = created {
        crate::attachment_verification_worker::enqueue(client, row.get(0))
            .await
            .map_err(|_| MutationError::Unavailable)?;
    }
    Ok(())
}

pub(crate) async fn remove(
    client: &Transaction<'_>,
    entity: &str,
    id: Uuid,
    version: i64,
    slot: &str,
) -> Result<(), MutationError> {
    require_draft(client, entity, id, version).await?;
    let row = client
        .query_opt(
            "SELECT sha256 FROM registry_internal.registry_proposal_attachments WHERE
             action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND slot_id=$4 AND
             erased_at IS NULL",
            &[&entity, &id, &version, &slot],
        )
        .await
        .map_err(unavailable)?;
    if let Some(row) = row {
        let hash: String = row.get(0);
        lock_hash(client, &hash).await?;
        client
            .execute(
                "DELETE FROM registry_internal.registry_proposal_attachments WHERE action_id=$1 AND
             proposal_id=$2 AND submission_version=$3 AND slot_id=$4",
                &[&entity, &id, &version, &slot],
            )
            .await
            .map_err(unavailable)?;
        retire_unreferenced(client, &hash).await?;
    }
    Ok(())
}

async fn retire_unreferenced(client: &impl GenericClient, hash: &str) -> Result<(), MutationError> {
    // A retired verdict takes its job with it. A job a worker holds leased
    // stays until that worker finishes it, so its attempt is answered: the
    // finish finds no verdict to record and discards the job.
    client
        .execute(
            "WITH retired AS (
                 DELETE FROM registry_internal.registry_attachment_verification v WHERE sha256=$1
                 AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_proposal_attachments a
                     WHERE a.sha256=v.sha256 AND a.content_type=v.content_type AND a.erased_at IS NULL)
                 AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_proposal_additions a
                     WHERE a.sha256=v.sha256 AND a.content_type=v.content_type AND a.erased_at IS NULL)
                 AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_record_attachments r
                     WHERE r.sha256=v.sha256 AND r.content_type=v.content_type AND r.erased_at IS NULL)
                 RETURNING verification_id)
             DELETE FROM registry_internal.registry_attachment_verification_jobs j
              USING retired WHERE j.verification_id=retired.verification_id AND j.state<>'leased'",
            &[&hash],
        )
        .await
        .map_err(unavailable)?;
    client.execute("UPDATE registry_internal.registry_attachment_blobs b SET state='delete_pending', deletion_checked_at=NULL WHERE
             sha256=$1 AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_proposal_attachments a
             WHERE a.sha256=b.sha256 AND a.erased_at IS NULL)
             AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_proposal_additions a
             WHERE a.sha256=b.sha256 AND a.erased_at IS NULL)
             AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_record_attachments r
             WHERE r.sha256=b.sha256 AND r.erased_at IS NULL)", &[&hash]).await.map_err(unavailable)?;
    client
        .execute(
            "DELETE FROM registry_internal.registry_attachment_blobs WHERE sha256=$1 AND
             backend_id='database' AND state='delete_pending'",
            &[&hash],
        )
        .await
        .map_err(unavailable)?;
    Ok(())
}

pub(crate) async fn metadata(
    client: &impl GenericClient,
    entity: &str,
    id: Uuid,
    version: i64,
) -> Result<BTreeMap<String, AttachmentMetadata>, MutationError> {
    let sql = format!(
        "{METADATA_SELECT} WHERE a.action_id=$1 AND a.proposal_id=$2
        AND a.submission_version=$3 AND a.erased_at IS NULL ORDER BY a.slot_id LIMIT 9"
    );
    let rows = client
        .query(&sql, &[&entity, &id, &version])
        .await
        .map_err(unavailable)?;
    if rows.len() > crate::contract::MAX_ATTACHMENT_SLOTS {
        return Err(MutationError::Unavailable);
    }
    rows.into_iter()
        .map(|row| {
            let metadata = metadata_row(row)?;
            Ok((metadata.slot_id.clone(), metadata))
        })
        .collect()
}

pub(crate) async fn load(
    client: &impl GenericClient,
    entity: &str,
    id: Uuid,
    version: i64,
    slot: &str,
) -> Result<Option<StoredAttachment>, MutationError> {
    let Some(metadata) = live_metadata(client, entity, id, version, slot).await? else {
        return Ok(None);
    };
    let row = client
        .query_opt(
            "SELECT b.backend_id,b.content FROM registry_internal.registry_attachment_blobs b JOIN
         registry_internal.registry_proposal_attachments a ON a.sha256=b.sha256 WHERE
         a.action_id=$1 AND a.proposal_id=$2 AND a.submission_version=$3 AND a.slot_id=$4 AND
         a.erased_at IS NULL AND a.sha256=$5 AND b.state='live'",
            &[&entity, &id, &version, &slot, &metadata.sha256],
        )
        .await
        .map_err(unavailable)?;
    Ok(row.map(|r| StoredAttachment {
        metadata,
        backend_id: r.get(0),
        content: r.get(1),
    }))
}

/// Admit metadata without materializing object bytes. The hash lock and current
/// verification checks are identical to download admission.
pub(crate) async fn live_metadata(
    client: &impl GenericClient,
    entity: &str,
    id: Uuid,
    version: i64,
    slot: &str,
) -> Result<Option<AttachmentMetadata>, MutationError> {
    let sql = format!(
        "{METADATA_SELECT} WHERE a.action_id=$1 AND a.proposal_id=$2
        AND a.submission_version=$3 AND a.slot_id=$4 AND a.erased_at IS NULL"
    );
    let Some(row) = client
        .query_opt(&sql, &[&entity, &id, &version, &slot])
        .await
        .map_err(unavailable)?
    else {
        return Ok(None);
    };
    let metadata = metadata_row(row)?;
    if !metadata.verification_status.permits_content() {
        return Ok(None);
    }
    lock_hash(client, &metadata.sha256).await?;
    if !verification_status(client, &metadata.sha256, &metadata.content_type)
        .await?
        .permits_content()
    {
        return Ok(None);
    }
    // Recheck reference after acquiring the deletion lock.
    let row = client
        .query_opt(
            "SELECT b.backend_id FROM registry_internal.registry_attachment_blobs b JOIN
             registry_internal.registry_proposal_attachments a ON a.sha256=b.sha256 WHERE
             a.action_id=$1 AND a.proposal_id=$2 AND a.submission_version=$3 AND a.slot_id=$4 AND
             a.erased_at IS NULL AND a.sha256=$5 AND b.state='live'",
            &[&entity, &id, &version, &slot, &metadata.sha256],
        )
        .await
        .map_err(unavailable)?;
    Ok(row.map(|_| metadata))
}

pub(crate) async fn require_frozen_reference(
    client: &impl GenericClient,
    entity: &str,
    id: Uuid,
    version: i64,
    slot: &str,
    frozen: &AttachmentManifestEntry,
) -> Result<(), MutationError> {
    let live = live_metadata(client, entity, id, version, slot)
        .await?
        .ok_or(MutationError::PreconditionFailed)?;
    let policy = persisted_verification_policy(client).await?;
    if live.sha256 != frozen.sha256
        || live.content_type != frozen.content_type
        || live.byte_size != frozen.byte_size
        || live.document_type != frozen.document_type
        || (policy != "disabled").then_some(policy) != frozen.verification_policy
    {
        return Err(MutationError::PreconditionFailed);
    }
    Ok(())
}

/// What Submit's file decision reads beside the stored files.
#[derive(Clone, Copy)]
pub(crate) struct SubmissionFacts<'a> {
    pub registry: &'a crate::model::CompiledRegistry,
    pub action: &'a crate::model::CompiledAction,
    pub inputs: &'a serde_json::Map<String, serde_json::Value>,
    /// The request's own clock, which `{today}` conditions read.
    pub now: time::OffsetDateTime,
}

/// Submit and its link use this same stored-file decision, before any plan
/// evaluation. A file must state a document type its slot still declares.
/// Rejected required files count as empty, then other files must finish
/// verification, and only then do the slots' conditions decide. A rejected or
/// retired file therefore never asks the applicant to remove another one.
pub(crate) async fn submission_manifest(
    client: &impl GenericClient,
    id: Uuid,
    version: i64,
    facts: SubmissionFacts<'_>,
) -> Result<BTreeMap<String, AttachmentManifestEntry>, MutationError> {
    let crate::model::CompiledActionExecution::Proposal { proposal } = &facts.action.execution
    else {
        return Err(MutationError::InvalidRequest);
    };
    let slots = &proposal.attachments;
    let policy = persisted_verification_policy(client).await?;
    let files = metadata(client, &facts.action.id, id, version).await?;
    for (slot, file) in &files {
        if slots
            .get(slot)
            .is_some_and(|slot| !slot.accepts_document_type(file.document_type.as_deref()))
        {
            return Err(MutationError::AttachmentDocumentType { slot: slot.clone() });
        }
    }
    for (slot, definition) in slots {
        if definition.required
            && files.get(slot).is_none_or(|file| {
                file.verification_status == AttachmentVerificationStatus::Rejected
            })
        {
            return Err(MutationError::AttachmentRequired { slot: slot.clone() });
        }
    }
    for (slot, file) in &files {
        if !slots.contains_key(slot) {
            return Err(MutationError::PreconditionFailed);
        }
        match file.verification_status {
            AttachmentVerificationStatus::Pending => {
                return Err(MutationError::AttachmentVerificationPending { slot: slot.clone() })
            }
            AttachmentVerificationStatus::Rejected => {
                return Err(MutationError::AttachmentVerificationRejected { slot: slot.clone() })
            }
            AttachmentVerificationStatus::NotRequired | AttachmentVerificationStatus::Approved => {}
        }
    }
    check_slot_rules(slots, &files, facts)?;
    Ok(files
        .into_iter()
        .map(|(slot, file)| {
            (
                slot,
                AttachmentManifestEntry {
                    sha256: file.sha256,
                    content_type: file.content_type,
                    byte_size: file.byte_size,
                    document_type: file.document_type,
                    verification_policy: (policy != "disabled").then(|| policy.clone()),
                },
            )
        })
        .collect())
}

/// Judge each slot's conditions over the draft inputs and the Proposal's
/// files. A slot reads as its stated document type, as present when it
/// declares no types, and as null when it is empty.
fn check_slot_rules(
    slots: &BTreeMap<String, crate::model::CompiledAttachmentSlot>,
    files: &BTreeMap<String, AttachmentMetadata>,
    facts: SubmissionFacts<'_>,
) -> Result<(), MutationError> {
    use registry_platform_predicate::{evaluate_expr, EvalContext};
    use serde_json::Value;

    if slots.values().all(|slot| slot.rules().next().is_none()) {
        return Ok(());
    }
    let context = if slots
        .values()
        .flat_map(crate::model::CompiledAttachmentSlot::rules)
        .any(|(_, expr)| expr.uses_today())
    {
        EvalContext::with_today(
            crate::predicate::registry_local_date(facts.registry, facts.now)
                .ok_or(MutationError::Unavailable)?,
        )
    } else {
        EvalContext::empty()
    };
    let subject_types = crate::predicate::site::submission_subject_types(facts.action, slots);
    let mut subjects = facts.inputs.clone();
    for (slot, file) in files {
        subjects.insert(
            slot.clone(),
            file.document_type
                .as_ref()
                .map_or(Value::Bool(true), |id| Value::String(id.clone())),
        );
    }
    let holds = |expr| evaluate_expr(expr, &subject_types, &subjects, &context);
    for (id, slot) in slots {
        let present = files.contains_key(id);
        if !present && slot.required_when.as_ref().is_some_and(holds) {
            return Err(MutationError::AttachmentRequired { slot: id.clone() });
        }
        if present && !slot.allowed_when.as_ref().is_none_or(holds) {
            return Err(MutationError::AttachmentNotAllowed { slot: id.clone() });
        }
    }
    Ok(())
}

pub(crate) async fn manifest(
    client: &impl GenericClient,
    entity: &str,
    id: Uuid,
    version: i64,
) -> Result<BTreeMap<String, AttachmentManifestEntry>, MutationError> {
    let policy = persisted_verification_policy(client).await?;
    metadata(client, entity, id, version)
        .await?
        .into_iter()
        .map(|(slot, metadata)| {
            if !metadata.verification_status.permits_content() {
                return Err(MutationError::PreconditionFailed);
            }
            Ok((
                slot,
                AttachmentManifestEntry {
                    sha256: metadata.sha256,
                    content_type: metadata.content_type,
                    byte_size: metadata.byte_size,
                    document_type: metadata.document_type,
                    verification_policy: (policy != "disabled").then(|| policy.clone()),
                },
            ))
        })
        .collect()
}

pub(crate) async fn carry_forward(
    client: &impl GenericClient,
    entity: &str,
    id: Uuid,
    from: i64,
    to: i64,
) -> Result<(), MutationError> {
    // The request state is held FOR UPDATE throughout lifecycle transition.
    let hashes = client
        .query(
            "SELECT DISTINCT sha256 FROM registry_internal.registry_proposal_attachments WHERE
             action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND erased_at IS NULL ORDER
             BY sha256",
            &[&entity, &id, &from],
        )
        .await
        .map_err(unavailable)?;
    for row in hashes {
        lock_hash(client, &row.get::<_, String>(0)).await?;
    }
    client.execute("INSERT INTO registry_internal.registry_proposal_attachments
             (action_id,proposal_id,submission_version,slot_id,sha256,content_type,byte_size,uploaded_at,uploaded_by,uploaded_by_stated_actor,document_type)
             SELECT
             action_id,proposal_id,$4,slot_id,sha256,content_type,byte_size,uploaded_at,uploaded_by,uploaded_by_stated_actor,document_type
             FROM registry_internal.registry_proposal_attachments WHERE action_id=$1 AND
             proposal_id=$2 AND submission_version=$3 AND erased_at IS NULL", &[&entity,&id,&from,&to]).await.map_err(unavailable)?;
    Ok(())
}

/// Who attached a live file: the actor reference and, when the request
/// stated one, the stated-actor reference. `None` for an erased or absent file.
pub(crate) async fn uploader(
    client: &impl GenericClient,
    entity: &str,
    id: Uuid,
    version: i64,
    slot: &str,
    addition: Option<Uuid>,
) -> Result<Option<(String, Option<String>)>, MutationError> {
    let row = match addition {
        Some(addition) => client
            .query_opt(
                "SELECT added_by,added_by_stated_actor FROM registry_internal.registry_proposal_additions
                 WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND addition_id=$4
                   AND slot_id=$5 AND erased_at IS NULL",
                &[&entity, &id, &version, &addition, &slot],
            )
            .await,
        None => client
            .query_opt(
                "SELECT uploaded_by,uploaded_by_stated_actor FROM registry_internal.registry_proposal_attachments
                 WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND slot_id=$4
                   AND erased_at IS NULL",
                &[&entity, &id, &version, &slot],
            )
            .await,
    }
    .map_err(unavailable)?;
    Ok(row.and_then(|row| {
        row.get::<_, Option<String>>(0)
            .map(|actor| (actor, row.get::<_, Option<String>>(1)))
    }))
}

pub(crate) async fn erase(
    client: &impl GenericClient,
    entity: &str,
    id: Uuid,
    version: i64,
) -> Result<u64, MutationError> {
    let hashes = client
        .query(
            "SELECT sha256 FROM (
                SELECT sha256 FROM registry_internal.registry_proposal_attachments
                 WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND erased_at IS NULL
                UNION SELECT sha256 FROM registry_internal.registry_proposal_additions
                 WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND erased_at IS NULL
             ) AS files ORDER BY sha256",
            &[&entity, &id, &version],
        )
        .await
        .map_err(unavailable)?;
    for row in &hashes {
        lock_hash(client, &row.get::<_, String>(0)).await?;
    }
    let count = client
        .execute(
            "UPDATE registry_internal.registry_proposal_attachments SET
             sha256=NULL,content_type=NULL,byte_size=NULL,document_type=NULL,
             uploaded_by=NULL,uploaded_by_stated_actor=NULL,uploaded_at=NULL,erased_at=transaction_timestamp() WHERE
             action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND erased_at IS NULL",
            &[&entity, &id, &version],
        )
        .await
        .map_err(unavailable)?;
    let additions = client.execute("UPDATE registry_internal.registry_proposal_additions SET
        sha256=NULL,content_type=NULL,byte_size=NULL,added_by=NULL,added_by_stated_actor=NULL,added_at=NULL,erased_at=transaction_timestamp()
        WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND erased_at IS NULL",
        &[&entity,&id,&version]).await.map_err(unavailable)?;
    let count = count
        .checked_add(additions)
        .ok_or(MutationError::Unavailable)?;
    for row in hashes {
        retire_unreferenced(client, &row.get::<_, String>(0)).await?;
    }
    Ok(count)
}

/// One record slot's reference to deduplicated bytes. A record slot is
/// write-once: its first reference fills it for good, and an erased
/// reference stays as a tombstone that keeps the slot filled. The tombstone
/// keeps the digest, media type, size and filling revision, and drops who
/// filled the slot and when.
pub(crate) struct RecordAttachmentReference<'a> {
    pub entity_id: &'a str,
    pub record_id: Uuid,
    pub slot_id: &'a str,
    pub sha256: &'a str,
    pub content_type: &'a str,
    pub byte_size: u64,
    /// The record revision that filled the slot. History erasure through
    /// this revision erases the reference.
    pub attached_revision: i64,
    /// A keyed actor reference, never a raw principal.
    pub attached_by: &'a str,
}

/// Fill a record slot with a reference to bytes already live in the store,
/// without copying them. The caller's transaction also writes the record
/// revision the reference names, so both commit or neither does.
///
/// # Errors
///
/// [`MutationError::AttachmentSlotWriteOnce`] when the slot already holds a
/// reference, live or erased. [`MutationError::PreconditionFailed`] when the
/// bytes are not live under this size or verification already rejected them.
/// [`MutationError::Conflict`] when the pinned storage binding differs.
pub(crate) async fn attach_record_reference(
    client: &Transaction<'_>,
    reference: &RecordAttachmentReference<'_>,
    backend: &str,
    verification_policy: &str,
) -> Result<(), MutationError> {
    verify_backend_binding(client, backend, verification_policy).await?;
    lock_hash(client, reference.sha256).await?;
    let size = i64::try_from(reference.byte_size).map_err(|_| MutationError::InvalidRequest)?;
    let live = client
        .query_opt(
            "SELECT 1 FROM registry_internal.registry_attachment_blobs
             WHERE sha256=$1 AND byte_size=$2 AND backend_id=$3 AND state='live'",
            &[&reference.sha256, &size, &backend],
        )
        .await
        .map_err(unavailable)?;
    if live.is_none() {
        return Err(MutationError::PreconditionFailed);
    }
    if verification_status(client, reference.sha256, reference.content_type).await?
        == AttachmentVerificationStatus::Rejected
    {
        return Err(MutationError::PreconditionFailed);
    }
    let inserted = client
        .query_opt(
            "INSERT INTO registry_internal.registry_record_attachments
             (entity_id,record_id,slot_id,sha256,content_type,byte_size,attached_revision,
              attached_at,attached_by)
             VALUES ($1,$2,$3,$4,$5,$6,$7,transaction_timestamp(),$8)
             ON CONFLICT (entity_id,record_id,slot_id) DO NOTHING RETURNING 1",
            &[
                &reference.entity_id,
                &reference.record_id,
                &reference.slot_id,
                &reference.sha256,
                &reference.content_type,
                &size,
                &reference.attached_revision,
                &reference.attached_by,
            ],
        )
        .await
        .map_err(unavailable)?;
    if inserted.is_none() {
        return Err(MutationError::AttachmentSlotWriteOnce);
    }
    request_verification(
        client,
        reference.sha256,
        reference.content_type,
        verification_policy,
    )
    .await
}

/// Store one file's bytes and fill a record slot with them in the caller's
/// transaction. External bytes were staged in a separately committed
/// transaction and written under this transaction's hash lock first.
pub(crate) async fn put_record_attachment(
    client: &Transaction<'_>,
    reference: &RecordAttachmentReference<'_>,
    bytes: &[u8],
    backend: &str,
    verification_policy: &str,
) -> Result<(), MutationError> {
    if bytes.is_empty()
        || bytes.len() > 16777216
        || bytes.len() as u64 != reference.byte_size
        || content_hash(bytes) != reference.sha256
    {
        return Err(MutationError::InvalidRequest);
    }
    pin_backend(client, backend, verification_policy).await?;
    lock_hash(client, reference.sha256).await?;
    store_live_blob(client, reference.sha256, bytes, backend).await?;
    attach_record_reference(client, reference, backend, verification_policy).await
}

/// One record slot's admitted bytes: database content, or `None` for bytes
/// the caller reads from the pinned external backend under the hash lock.
pub(crate) struct StoredRecordAttachment {
    pub sha256: String,
    pub content_type: String,
    pub byte_size: u64,
    pub backend_id: String,
    pub content: Option<Vec<u8>>,
}

/// Admit one record slot's bytes for a read the caller already authorized
/// for the record in this transaction. The hash lock lasts until the
/// transaction ends, so external bytes are read before deletion can run.
/// An empty, erased, or unverified slot answers `None`.
///
/// # Errors
///
/// [`MutationError::Unavailable`] when a live reference has no live bytes of
/// its recorded size, which only a storage fault produces.
pub(crate) async fn load_record_attachment(
    client: &impl GenericClient,
    entity_id: &str,
    record_id: Uuid,
    slot_id: &str,
) -> Result<Option<StoredRecordAttachment>, MutationError> {
    let Some(row) = client
        .query_opt(
            "SELECT sha256,content_type FROM registry_internal.registry_record_attachments
             WHERE entity_id=$1 AND record_id=$2 AND slot_id=$3 AND erased_at IS NULL",
            &[&entity_id, &record_id, &slot_id],
        )
        .await
        .map_err(unavailable)?
    else {
        return Ok(None);
    };
    let sha256: String = row.get(0);
    let content_type: String = row.get(1);
    lock_hash(client, &sha256).await?;
    if !verification_status(client, &sha256, &content_type)
        .await?
        .permits_content()
    {
        return Ok(None);
    }
    // Recheck the reference after acquiring the deletion lock.
    let Some(row) = client
        .query_opt(
            "SELECT a.byte_size, b.state='live' AND b.byte_size=a.byte_size, b.backend_id, b.content
               FROM registry_internal.registry_record_attachments a
               LEFT JOIN registry_internal.registry_attachment_blobs b ON b.sha256=a.sha256
              WHERE a.entity_id=$1 AND a.record_id=$2 AND a.slot_id=$3 AND a.erased_at IS NULL
                AND a.sha256=$4",
            &[&entity_id, &record_id, &slot_id, &sha256],
        )
        .await
        .map_err(unavailable)?
    else {
        return Ok(None);
    };
    if row.get::<_, Option<bool>>(1) != Some(true) {
        return Err(MutationError::Unavailable);
    }
    Ok(Some(StoredRecordAttachment {
        sha256,
        content_type,
        byte_size: u64::try_from(row.get::<_, i64>(0)).map_err(|_| MutationError::Unavailable)?,
        backend_id: row.get(2),
        content: row.get(3),
    }))
}

pub(crate) struct RecordAttachmentErasure {
    pub erased: u64,
    pub kept: u64,
}

/// Erase only explicitly selected current file slots. Clear attribution
/// introduced by erased history when a revision boundary is supplied. Each
/// erased slot keeps only its identity and erasure time, so it stays written.
pub(crate) async fn erase_record_attachments(
    client: &impl GenericClient,
    entity_id: &str,
    record_id: Uuid,
    through_revision: Option<i64>,
    erase_files: &[String],
) -> Result<RecordAttachmentErasure, MutationError> {
    let hashes = client
        .query(
            "SELECT DISTINCT sha256 FROM registry_internal.registry_record_attachments
             WHERE entity_id=$1 AND record_id=$2 AND slot_id=ANY($3) AND erased_at IS NULL
             ORDER BY sha256",
            &[&entity_id, &record_id, &erase_files],
        )
        .await
        .map_err(unavailable)?;
    for row in &hashes {
        lock_hash(client, &row.get::<_, String>(0)).await?;
    }
    let count = client
        .execute(
            "UPDATE registry_internal.registry_record_attachments SET
             sha256=NULL,content_type=NULL,byte_size=NULL,attached_revision=NULL,
             attached_by=NULL,attached_at=NULL,erased_at=transaction_timestamp()
             WHERE entity_id=$1 AND record_id=$2 AND slot_id=ANY($3) AND erased_at IS NULL",
            &[&entity_id, &record_id, &erase_files],
        )
        .await
        .map_err(unavailable)?;
    for row in hashes {
        retire_unreferenced(client, &row.get::<_, String>(0)).await?;
    }
    if let Some(through_revision) = through_revision {
        client.execute(
            "UPDATE registry_internal.registry_record_attachments SET attached_by=NULL,attached_at=NULL
             WHERE entity_id=$1 AND record_id=$2 AND attached_revision<=$3 AND erased_at IS NULL",
            &[&entity_id, &record_id, &through_revision],
        ).await.map_err(unavailable)?;
    }
    let kept: i64 = client
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_record_attachments
         WHERE entity_id=$1 AND record_id=$2 AND erased_at IS NULL",
            &[&entity_id, &record_id],
        )
        .await
        .map_err(unavailable)?
        .get(0);
    Ok(RecordAttachmentErasure {
        erased: count,
        kept: u64::try_from(kept).map_err(|_| MutationError::Unavailable)?,
    })
}

fn unavailable(_: tokio_postgres::Error) -> MutationError {
    MutationError::Unavailable
}

/// Only selected fields are queried, including after operator erasure. Erased
/// values carry no file metadata and never confer byte access.
#[cfg(feature = "postgres-test")]
pub(crate) async fn metadata_for_read(
    client: &impl GenericClient,
    entity: &str,
    id: Uuid,
    version: i64,
    selected_slots: &std::collections::BTreeSet<String>,
) -> Result<BTreeMap<String, serde_json::Value>, MutationError> {
    let slots: Vec<&str> = selected_slots.iter().map(String::as_str).collect();
    let rows=client.query(
        "SELECT a.slot_id,a.sha256,a.byte_size,a.erased_at IS NOT NULL,a.content_type,
         to_char(a.uploaded_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),a.uploaded_by,
         CASE WHEN COALESCE(p.verification_policy,'disabled')='disabled' THEN 'notRequired'
              ELSE COALESCE(v.verdict,'pending') END
         FROM registry_internal.registry_proposal_attachments a
         LEFT JOIN registry_internal.registry_attachment_storage_binding p ON p.singleton
         LEFT JOIN registry_internal.registry_attachment_verification v
           ON v.sha256=a.sha256 AND v.policy_digest=p.verification_policy AND v.content_type=a.content_type
         WHERE a.action_id=$1 AND a.proposal_id=$2 AND a.submission_version=$3
           AND a.slot_id=ANY($4) ORDER BY a.slot_id LIMIT 9", &[&entity,&id,&version,&slots]
    ).await.map_err(unavailable)?;
    if rows.len() > crate::contract::MAX_ATTACHMENT_SLOTS {
        return Err(MutationError::Unavailable);
    }
    Ok(rows.into_iter().map(|row| {
        let slot:String=row.get(0);let erased:bool=row.get(3);
        let mut value=serde_json::json!({"slotId":slot,"proposalVersion":version,"filled":true,"erased":erased});
        if !erased {
            value["sha256"]=serde_json::json!(row.get::<_,String>(1));
            value["byteSize"]=serde_json::json!(row.get::<_,i64>(2));
            value["contentType"]=serde_json::json!(row.get::<_,String>(4));
            value["uploadedAt"]=serde_json::json!(row.get::<_,Option<String>>(5));
            value["uploadedBy"]=serde_json::json!(row.get::<_,Option<String>>(6));
            value["verificationStatus"]=serde_json::json!(row.get::<_,String>(7));
        }
        (slot,value)
    }).collect())
}

/// Locks replacement hashes in canonical order before an external storage call.
pub(crate) async fn lock_for_put(
    client: &impl GenericClient,
    entity: &str,
    id: Uuid,
    version: i64,
    slot: &str,
    hash: &str,
) -> Result<(), MutationError> {
    let old = client
        .query_opt(
            "SELECT sha256 FROM registry_internal.registry_proposal_attachments WHERE
             action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND slot_id=$4 AND
             erased_at IS NULL",
            &[&entity, &id, &version, &slot],
        )
        .await
        .map_err(unavailable)?
        .map(|r| r.get::<_, String>(0));
    let mut hashes = vec![hash.to_owned()];
    if let Some(old) = old {
        hashes.push(old);
    }
    hashes.sort();
    hashes.dedup();
    for hash in hashes {
        lock_hash(client, &hash).await?;
    }
    Ok(())
}

/// Remember confirmed absence indefinitely. A canceled remote PUT can finish
/// after its client transaction disappears, so DELETE/GET404 does not justify
/// forgetting this key. Operator cleanup rechecks tombstones until safe reuse.
pub(crate) async fn finish_external_delete(
    client: &impl GenericClient,
    hash: &str,
    backend: &str,
) -> Result<(), MutationError> {
    client
        .execute(
            "UPDATE registry_internal.registry_attachment_blobs b
         SET state='delete_confirmed', deletion_checked_at=transaction_timestamp()
         WHERE sha256=$1 AND backend_id=$2
           AND state IN ('staged','delete_pending','delete_confirmed')
           AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_proposal_attachments a
               WHERE a.sha256=b.sha256 AND a.erased_at IS NULL)
           AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_proposal_additions a
               WHERE a.sha256=b.sha256 AND a.erased_at IS NULL)
           AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_record_attachments r
               WHERE r.sha256=b.sha256 AND r.erased_at IS NULL)",
            &[&hash, &backend],
        )
        .await
        .map_err(unavailable)?;
    Ok(())
}

/// Failed rechecks revoke the previous absence observation and remain retryable.
pub(crate) async fn fail_external_delete(
    client: &impl GenericClient,
    hash: &str,
    backend: &str,
) -> Result<(), MutationError> {
    client
        .execute(
            "UPDATE registry_internal.registry_attachment_blobs b
         SET state='delete_pending', deletion_checked_at=transaction_timestamp()
         WHERE sha256=$1 AND backend_id=$2
           AND state IN ('staged','delete_pending','delete_confirmed')
           AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_proposal_attachments a
               WHERE a.sha256=b.sha256 AND a.erased_at IS NULL)
           AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_proposal_additions a
               WHERE a.sha256=b.sha256 AND a.erased_at IS NULL)
           AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_record_attachments r
               WHERE r.sha256=b.sha256 AND r.erased_at IS NULL)",
            &[&hash, &backend],
        )
        .await
        .map_err(unavailable)?;
    Ok(())
}

/// An insert on the singleton serializes first writes from runtimes that both
/// started against an empty database with different operator configurations.
/// Acquire this before hash locks. The pin is deliberately never erased with
/// request content: future writes must retain the same registry storage scope.
async fn pin_backend(
    client: &impl GenericClient,
    backend: &str,
    verification_policy: &str,
) -> Result<(), MutationError> {
    if backend.is_empty()
        || backend.len() > 1024
        || verification_policy.is_empty()
        || verification_policy.len() > 1024
    {
        return Err(MutationError::InvalidRequest);
    }
    client.execute(
        "INSERT INTO registry_internal.registry_attachment_storage_binding (singleton,backend_id,verification_policy)
         VALUES (true,$1,$2) ON CONFLICT (singleton) DO NOTHING", &[&backend,&verification_policy]
    ).await.map_err(unavailable)?;
    verify_backend_binding(client, backend, verification_policy).await
}

/// Changing a pinned backend, or one with bytes or cleanup knowledge, would
/// strand retained content or permit active runtimes to mix storage scopes.
/// This metadata-only check follows verified startup admission
/// or the existing migration-role operator boundary.
pub(crate) async fn verify_backend_binding(
    client: &impl GenericClient,
    backend: &str,
    verification_policy: &str,
) -> Result<(), MutationError> {
    let mismatch = client
        .query_opt(
            "SELECT 1 FROM registry_internal.registry_attachment_storage_binding WHERE backend_id <> $1 OR verification_policy <> $2
         UNION ALL SELECT 1 FROM registry_internal.registry_attachment_blobs
         WHERE backend_id <> $1 LIMIT 1",
            &[&backend,&verification_policy],
        )
        .await
        .map_err(unavailable)?
        .is_some();
    if mismatch {
        return Err(MutationError::Conflict);
    }
    Ok(())
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub mod test_support {
    use crate::mutation::MutationError;
    use tokio_postgres::GenericClient;
    pub async fn stage(
        client: &impl GenericClient,
        hash: &str,
        size: u64,
        backend: &str,
    ) -> Result<(), MutationError> {
        super::stage_external(client, hash, size, backend, "disabled").await
    }
    pub async fn confirm_delete(
        client: &impl GenericClient,
        hash: &str,
        backend: &str,
    ) -> Result<(), MutationError> {
        super::finish_external_delete(client, hash, backend).await
    }
    pub async fn fail_delete(
        client: &impl GenericClient,
        hash: &str,
        backend: &str,
    ) -> Result<(), MutationError> {
        super::fail_external_delete(client, hash, backend).await
    }
    pub async fn verify_binding(
        client: &impl GenericClient,
        backend: &str,
    ) -> Result<(), MutationError> {
        super::verify_backend_binding(client, backend, "disabled").await
    }
    pub async fn put_external(
        client: &tokio_postgres::Transaction<'_>,
        entity: &str,
        id: uuid::Uuid,
        backend: &str,
    ) -> Result<(), MutationError> {
        super::put(
            client,
            entity,
            id,
            1,
            "evidence",
            "application/pdf",
            None,
            b"abc",
            "uploader",
            None,
            backend,
            "disabled",
        )
        .await
        .map(|_| ())
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn put_verified(
        client: &tokio_postgres::Transaction<'_>,
        entity: &str,
        id: uuid::Uuid,
        slot: &str,
        mime: &str,
        bytes: &[u8],
        policy: &str,
    ) -> Result<(), MutationError> {
        super::put(
            client, entity, id, 1, slot, mime, None, bytes, "uploader", None, "database", policy,
        )
        .await
        .map(|_| ())
    }
    pub async fn content_available(
        client: &tokio_postgres::Transaction<'_>,
        entity: &str,
        id: uuid::Uuid,
        slot: &str,
    ) -> Result<bool, MutationError> {
        super::load(client, entity, id, 1, slot)
            .await
            .map(|content| content.is_some())
    }
    pub async fn manifest(
        client: &tokio_postgres::Transaction<'_>,
        entity: &str,
        id: uuid::Uuid,
    ) -> Result<serde_json::Value, MutationError> {
        serde_json::to_value(super::manifest(client, entity, id, 1).await?)
            .map_err(|_| MutationError::Unavailable)
    }
    pub async fn metadata(
        client: &impl GenericClient,
        entity: &str,
        id: uuid::Uuid,
    ) -> Result<std::collections::BTreeMap<String, serde_json::Value>, MutationError> {
        super::metadata_for_read(
            client,
            entity,
            id,
            1,
            &std::collections::BTreeSet::from(["evidence".to_owned(), "alternate".to_owned()]),
        )
        .await
    }
    pub async fn verify_policy_binding(
        client: &impl GenericClient,
        backend: &str,
        policy: &str,
    ) -> Result<(), MutationError> {
        super::verify_backend_binding(client, backend, policy).await
    }
    /// Fill a record slot with database-stored bytes in one transaction,
    /// as a second writer would, and commit only when the store accepts it.
    pub async fn attach_record(
        client: &mut tokio_postgres::Client,
        entity: &str,
        record: uuid::Uuid,
        slot: &str,
        content_type: &str,
        bytes: &[u8],
        revision: i64,
    ) -> Result<(), MutationError> {
        let transaction = client
            .transaction()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let sha256 = super::content_hash(bytes);
        super::put_record_attachment(
            &transaction,
            &super::RecordAttachmentReference {
                entity_id: entity,
                record_id: record,
                slot_id: slot,
                sha256: &sha256,
                content_type,
                byte_size: bytes.len() as u64,
                attached_revision: revision,
                attached_by: "attacher",
            },
            bytes,
            "database",
            "disabled",
        )
        .await?;
        transaction
            .commit()
            .await
            .map_err(|_| MutationError::Unavailable)
    }
    /// Load the bytes of one verdict row under `lease_token`, as a leased
    /// verification job does: `true` when the row still waits for a
    /// verdict, `false` when it is settled.
    pub async fn load_leased_content(
        client: &tokio_postgres::Transaction<'_>,
        verification_id: uuid::Uuid,
        lease_token: uuid::Uuid,
    ) -> Result<bool, MutationError> {
        let row = client
            .query_one(
                "SELECT v.sha256, v.content_type, b.byte_size, b.backend_id
                   FROM registry_internal.registry_attachment_verification v
                   JOIN registry_internal.registry_attachment_blobs b ON b.sha256=v.sha256
                  WHERE v.verification_id=$1",
                &[&verification_id],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let byte_size: i64 = row.get(2);
        let target = super::VerificationTarget {
            verification_id,
            sha256: row.get(0),
            content_type: row.get(1),
            byte_size: u64::try_from(byte_size).map_err(|_| MutationError::Unavailable)?,
            backend_id: row.get(3),
        };
        super::load_verification_content(client, &target, lease_token)
            .await
            .map(|content| matches!(content, super::VerificationContent::Pending(_)))
    }
    /// Record one verdict under `lease_token`, as a finishing verification
    /// job does.
    pub async fn record_leased_verdict(
        client: &tokio_postgres::Transaction<'_>,
        verification_id: uuid::Uuid,
        lease_token: uuid::Uuid,
        approved: bool,
    ) -> Result<bool, MutationError> {
        super::record_verification_verdict(client, verification_id, lease_token, approved).await
    }
}

pub(crate) async fn persisted_verification_policy(
    client: &impl GenericClient,
) -> Result<String, MutationError> {
    Ok(client.query_opt("SELECT verification_policy FROM registry_internal.registry_attachment_storage_binding WHERE singleton", &[])
        .await.map_err(unavailable)?.map_or_else(||"disabled".to_owned(),|row|row.get(0)))
}

async fn verification_status(
    client: &impl GenericClient,
    hash: &str,
    content_type: &str,
) -> Result<AttachmentVerificationStatus, MutationError> {
    let policy = persisted_verification_policy(client).await?;
    if policy == "disabled" {
        return Ok(AttachmentVerificationStatus::NotRequired);
    }
    let verdict = client
        .query_opt(
            "SELECT verdict FROM registry_internal.registry_attachment_verification
         WHERE sha256=$1 AND policy_digest=$2 AND content_type=$3",
            &[&hash, &policy, &content_type],
        )
        .await
        .map_err(unavailable)?
        .map_or_else(|| "pending".to_owned(), |row| row.get::<_, String>(0));
    AttachmentVerificationStatus::from_storage(&verdict)
}

/// The verdict row one verification job names, read in its claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct VerificationTarget {
    pub verification_id: Uuid,
    pub sha256: String,
    pub content_type: String,
    pub byte_size: u64,
    pub backend_id: String,
}

/// What a leased verification job finds when it loads its bytes.
pub(crate) enum VerificationContent {
    /// The verdict row is gone or already decided: no verifier request may
    /// follow, and the job ends without a verdict.
    Settled,
    /// The job may be verified. External storage returns `None` only for a
    /// still-live lease whose bytes reside in the pinned backend.
    Pending(Option<Vec<u8>>),
}

/// A missing or retired lease refuses byte loading.
pub(crate) async fn load_verification_content(
    transaction: &Transaction<'_>,
    target: &VerificationTarget,
    lease_token: Uuid,
) -> Result<VerificationContent, MutationError> {
    lock_hash(transaction, &target.sha256).await?;
    let pending = transaction
        .query_opt(
            "SELECT verdict='pending' FROM registry_internal.registry_attachment_verification
             WHERE verification_id=$1",
            &[&target.verification_id],
        )
        .await
        .map_err(unavailable)?
        .is_some_and(|row| row.get::<_, bool>(0));
    if !pending {
        return Ok(VerificationContent::Settled);
    }
    let row = transaction
        .query_opt(
            "SELECT b.content FROM registry_internal.registry_attachment_verification v
         JOIN registry_internal.registry_attachment_blobs b ON b.sha256=v.sha256
         JOIN registry_internal.registry_attachment_verification_jobs j
           ON j.verification_id=v.verification_id
         WHERE v.verification_id=$1 AND v.sha256=$2 AND v.content_type=$3 AND v.verdict='pending'
           AND j.state='leased' AND j.lease_token=$4 AND j.lease_expires_at>transaction_timestamp()
           AND b.state='live' AND b.backend_id=$5 AND b.byte_size=$6
           AND (EXISTS (SELECT 1 FROM registry_internal.registry_proposal_attachments a
                   WHERE a.sha256=v.sha256 AND a.content_type=v.content_type AND a.erased_at IS NULL)
             OR EXISTS (SELECT 1 FROM registry_internal.registry_proposal_additions a
                   WHERE a.sha256=v.sha256 AND a.content_type=v.content_type AND a.erased_at IS NULL)
             OR EXISTS (SELECT 1 FROM registry_internal.registry_record_attachments r
                   WHERE r.sha256=v.sha256 AND r.content_type=v.content_type AND r.erased_at IS NULL))",
            &[
                &target.verification_id,
                &target.sha256,
                &target.content_type,
                &lease_token,
                &target.backend_id,
                &i64::try_from(target.byte_size).map_err(|_| MutationError::Unavailable)?,
            ],
        )
        .await
        .map_err(unavailable)?
        .ok_or(MutationError::PreconditionFailed)?;
    Ok(VerificationContent::Pending(row.get(0)))
}

/// Record one verdict while its job's lease is still live. Returns whether
/// the verdict row was still pending: erasure or replacement can win while
/// the external verifier runs, and a stale verdict is then never recorded.
///
/// # Errors
///
/// [`MutationError::PreconditionFailed`] when the lease is no longer live,
/// so a timed-out worker never records a verdict after its lease expires.
pub(crate) async fn record_verification_verdict(
    transaction: &Transaction<'_>,
    verification_id: Uuid,
    lease_token: Uuid,
    approved: bool,
) -> Result<bool, MutationError> {
    let live: bool = transaction
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM registry_internal.registry_attachment_verification_jobs
             WHERE verification_id=$1 AND state='leased' AND lease_token=$2
               AND lease_expires_at>transaction_timestamp())",
            &[&verification_id, &lease_token],
        )
        .await
        .map_err(unavailable)?
        .get(0);
    if !live {
        return Err(MutationError::PreconditionFailed);
    }
    let verdict = if approved { "approved" } else { "rejected" };
    let count = transaction
        .execute(
            "UPDATE registry_internal.registry_attachment_verification SET verdict=$2
             WHERE verification_id=$1 AND verdict='pending'",
            &[&verification_id, &verdict],
        )
        .await
        .map_err(unavailable)?;
    Ok(count == 1)
}

/// Remove a finished job whose verdict row no longer exists.
pub(crate) async fn forget_retired_verification(
    transaction: &Transaction<'_>,
    verification_id: Uuid,
) -> Result<(), MutationError> {
    transaction
        .execute(
            "DELETE FROM registry_internal.registry_attachment_verification_jobs j
             WHERE j.verification_id=$1 AND j.state<>'leased'
               AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_attachment_verification v
                   WHERE v.verification_id=j.verification_id)",
            &[&verification_id],
        )
        .await
        .map_err(unavailable)?;
    Ok(())
}
