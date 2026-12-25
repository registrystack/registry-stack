// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL-backed mutation idempotency binding and exact held responses.

use std::collections::{BTreeMap, BTreeSet};

use registry_platform_audit::AuditProfile;
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use registry_platform_oidc::mandate::MandateBasis;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::audit::{DirectPartyBasis, RequestAuditContext};
use crate::history_reference::SnapshotReference;
use crate::model::HttpMethod;
use crate::postgres::{ActionClaimContext, ClaimContext, RowBoundaryContext};
use crate::proposal_messages::Side;
use crate::stored_bytes;

// Every compiled effect mutates at least one field, so this also bounds the
// number of separately named references in an immediate-action receipt.
pub(crate) const MAX_IMMEDIATE_ACTION_RESULTS: u16 = crate::plan::MAX_PLAN_FIELD_MUTATIONS;

pub(crate) const MAX_IDEMPOTENCY_KEY_BYTES: usize = 256;
const MAX_HEADER_VALUE_BYTES: usize = 8 * 1024;
// Held mutation bodies keep encrypted members as tagged, base64-encoded
// AES-GCM envelopes until the authorized serve edge opens them. Reserve half
// again as much space as the prior 2 MiB held-body budget for that
// internal expansion while retaining a hard cache and replay-read bound.
pub(crate) const MAX_HELD_BODY_BYTES: usize = 3 * 1024 * 1024;
// Overwrites the held bytes of a key whose record history was erased. The table
// requires a nonempty body and a 2xx status on every row, so an erased key keeps
// a minimal placeholder instead of the response it cached. Replay refuses on the
// `erased` result kind, so this placeholder never reaches a caller.
const ERASED_TOMBSTONE_BODY: &[u8] = br#"{"kind":"erased"}"#;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PermittedResponseHeader {
    ContentType,
    Etag,
    Link,
    Location,
    ReprDigest,
}

impl PermittedResponseHeader {
    fn as_str(self) -> &'static str {
        match self {
            Self::ContentType => "content-type",
            Self::Etag => "etag",
            Self::Link => "link",
            Self::Location => "location",
            Self::ReprDigest => "repr-digest",
        }
    }

    fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::ContentType),
            2 => Some(Self::Etag),
            3 => Some(Self::Location),
            4 => Some(Self::Link),
            5 => Some(Self::ReprDigest),
            _ => None,
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Self::ContentType => 1,
            Self::Etag => 2,
            Self::Location => 3,
            Self::Link => 4,
            Self::ReprDigest => 5,
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct HeldResponse {
    status: u16,
    body: Vec<u8>,
    headers: BTreeMap<PermittedResponseHeader, Vec<u8>>,
}

impl HeldResponse {
    pub(crate) fn from_json(
        status: u16,
        body: &serde_json::Value,
        headers: BTreeMap<PermittedResponseHeader, Vec<u8>>,
    ) -> Result<Self, IdempotencyError> {
        Self::from_json_if_fits(status, body, headers)?.ok_or(IdempotencyError::InvalidInput)
    }

    pub(crate) fn from_json_if_fits(
        status: u16,
        body: &serde_json::Value,
        headers: BTreeMap<PermittedResponseHeader, Vec<u8>>,
    ) -> Result<Option<Self>, IdempotencyError> {
        if !(200..=299).contains(&status)
            || headers.values().any(|value| !valid_header_value(value))
        {
            return Err(IdempotencyError::InvalidInput);
        }
        let body = canonicalize_json(body).map_err(|_| IdempotencyError::InvalidInput)?;
        if body.is_empty() {
            return Err(IdempotencyError::InvalidInput);
        }
        if body.len() > MAX_HELD_BODY_BYTES {
            return Ok(None);
        }
        Ok(Some(Self {
            status,
            body,
            headers,
        }))
    }

    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    #[must_use]
    pub fn headers(&self) -> &BTreeMap<PermittedResponseHeader, Vec<u8>> {
        &self.headers
    }
}

/// The namespace of every issuer the engine scopes keys under itself.
/// [`IdempotencyPolicy::new`] refuses any issuer in it, so a configured
/// issuer never shares a scope with the engine's own keys.
const RESERVED_ISSUER_PREFIX: &str = "urn:registry-breg:";
/// Whether `issuer` lies in the namespace the engine reserves for its own keys.
/// No caller is recorded under such an issuer.
pub(crate) fn is_reserved_issuer(issuer: &str) -> bool {
    issuer.starts_with(RESERVED_ISSUER_PREFIX)
}

/// The issuer a coordinator scopes caller keys under when no verified token
/// issuer is configured, as in an embedded coordinator that serves no HTTP
/// surface. A runtime started from its configuration always scopes keys under
/// its configured OIDC issuer instead.
pub const EMBEDDED_CALLER_ISSUER: &str = "urn:registry-breg:embedded-issuer";
/// The issuer hook proposal keys are scoped under. No token verifier accepts
/// it, so no caller can reach a hook delivery's key.
const HOOK_DELIVERY_ISSUER: &str = "urn:registry-breg:hook-delivery";
/// How many days a held response is kept when the runtime configuration does
/// not choose.
pub const DEFAULT_RECEIPT_RETENTION_DAYS: u16 = 7;
/// The longest receipt horizon a runtime configuration may choose.
pub const MAX_RECEIPT_RETENTION_DAYS: u16 = 365;

/// Who a spent key belongs to and how long its held response is kept.
///
/// A key is spent per caller: the issuer that verified the caller's token and
/// its subject, the key scope, and the key itself find the spent row. A write
/// no token verified, such as one the engine starts itself, is spent under
/// the policy's issuer. Every ordinary write shares
/// one scope, so a key is not spent per operation. Nothing that finds
/// or binds a row is derived from the audit hash key, so rotating
/// `audit.hashKeyRef` changes pseudonyms only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdempotencyPolicy {
    caller_issuer: String,
    receipt_retention_days: u16,
}

impl IdempotencyPolicy {
    /// Spend the keys of a write no token verified under `caller_issuer`,
    /// and keep each held response for `receipt_retention_days` days after
    /// its commit. Every issuer the
    /// engine reserves for its own keys is refused; the embedded policy is
    /// [`IdempotencyPolicy::default`].
    pub fn new(
        caller_issuer: impl Into<String>,
        receipt_retention_days: u16,
    ) -> Result<Self, IdempotencyError> {
        let caller_issuer = caller_issuer.into();
        if caller_issuer.is_empty()
            || is_reserved_issuer(&caller_issuer)
            || !(1..=MAX_RECEIPT_RETENTION_DAYS).contains(&receipt_retention_days)
        {
            return Err(IdempotencyError::InvalidInput);
        }
        Ok(Self {
            caller_issuer,
            receipt_retention_days,
        })
    }

    #[must_use]
    pub fn caller_issuer(&self) -> &str {
        &self.caller_issuer
    }

    #[must_use]
    pub fn receipt_retention_days(&self) -> u16 {
        self.receipt_retention_days
    }
}

impl Default for IdempotencyPolicy {
    fn default() -> Self {
        Self {
            caller_issuer: EMBEDDED_CALLER_ISSUER.to_owned(),
            receipt_retention_days: DEFAULT_RECEIPT_RETENTION_DAYS,
        }
    }
}

pub(crate) struct IdempotencyBinding<'a> {
    pub key: &'a str,
    pub context: &'a ClaimContext,
    pub method: HttpMethod,
    pub route: &'a str,
    pub target_record: Option<&'a str>,
    /// The activation the audit pseudonyms are keyed under. It never decides
    /// whether a retry is exact.
    pub package_revision: &'a str,
    /// What the write means and what its answer may show, from
    /// [`crate::record_contract`]. An activation that leaves it unchanged
    /// leaves an exact retry exact.
    pub contract_reference: &'a str,
    pub response_fields: &'a BTreeSet<String>,
    pub canonical_request_digest: [u8; 32],
    /// The key scope the key is spent in. Every ordinary write route shares
    /// one scope. Server-derived ingestion keys carry their own, so no
    /// caller-supplied key, however derived, can reserve, preseed, or replay
    /// a run chunk's cached result through the ordinary mutation routes.
    pub key_domain: IdempotencyKeyDomain,
}

/// The key scope one idempotency key is spent in. It separates caller keys
/// from server-derived ones, not one write route from another.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum IdempotencyKeyDomain {
    /// Keys callers supply on ordinary mutation routes.
    Caller,
    /// Keys the run API derives for one ingestion chunk attempt.
    IngestionChunk,
}

impl IdempotencyKeyDomain {
    fn scope(self) -> &'static str {
        match self {
            Self::Caller => KEY_SCOPE_MUTATION,
            Self::IngestionChunk => KEY_SCOPE_INGESTION_CHUNK,
        }
    }
}

const KEY_SCOPE_MUTATION: &str = "mutation";
const KEY_SCOPE_INGESTION_CHUNK: &str = "ingestion_chunk";
const KEY_SCOPE_HOOK_PROPOSAL: &str = "hook_proposal";

pub(crate) struct ActionIdempotencyBinding<'a> {
    pub key: &'a str,
    pub context: &'a ActionClaimContext,
    pub method: HttpMethod,
    pub route: &'a str,
    /// The activation or Action revision the audit pseudonyms are keyed
    /// under. It never decides whether a retry is exact.
    pub package_revision: &'a str,
    pub action_contract_fingerprint: &'a str,
    pub target_authority: &'a BTreeMap<String, Vec<RowBoundaryContext>>,
    pub result_effects: &'a BTreeSet<String>,
    pub canonical_request_digest: [u8; 32],
    /// The digest of exactly the handler answer an application settles, set
    /// only by the hook proposal path. It belongs to the binding reference,
    /// never the key: one delivery is one application whatever answer a later
    /// attempt carries, and a changed answer surfaces as an idempotency
    /// conflict rather than a second application.
    pub answer_digest: Option<&'a [u8; 32]>,
}

pub(crate) struct ResolvedIdempotencyBinding {
    /// A SHA-256 digest of the caller, the key scope, and the key. It
    /// keys the spent row, its dependents, and the advisory lock.
    pub key_reference: String,
    /// A SHA-256 digest of the exact verified authority and request the key
    /// was spent on. A retry replays only when it matches.
    pub binding_reference: String,
    /// The audit-keyed pseudonym of the same binding, published in revisions
    /// and the audit journal. It changes when `audit.hashKeyRef` rotates and
    /// is never used to find or bind a spent key.
    pub request_reference: String,
    pub principal_reference: String,
    pub record_reference: String,
    pub handler_answer_digest: Option<[u8; 32]>,
    pub caller: SpentKeyCaller,
    /// What an Action call bound beside the contract of its Action. `None` for
    /// a write on a Record and for the application of a hook's proposal, which
    /// match only the reference above.
    action_call: Option<Value>,
}

impl ResolvedIdempotencyBinding {
    /// The binding reference of the same Action call under another contract of
    /// its Action.
    pub(crate) fn reference_under(
        &self,
        action_contract: &str,
    ) -> Result<Option<String>, IdempotencyError> {
        self.action_call
            .clone()
            .map(|call| action_binding_reference(call, action_contract))
            .transpose()
    }
}

/// The identity a spent row is stored under, and its receipt horizon.
pub(crate) struct SpentKeyCaller {
    pub issuer: String,
    pub subject: String,
    pub scope: &'static str,
    pub key: String,
    pub receipt_retention_days: u16,
}

pub(crate) struct StoredMutationResult {
    pub response: HeldResponse,
    pub metadata: StoredResultMetadata,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum StoredResultMetadata {
    Record {
        record_reference: String,
        record_revision: i64,
    },
    Batch {
        result_count: u16,
    },
    Proposal {
        record_reference: String,
        record_revision: i64,
        submission_version: i64,
        result_count: u16,
        thread_side: Option<Side>,
    },
    ImmediateAction {
        result_count: u16,
    },
    Release {
        release_reference: String,
        release_version: i64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum IdempotencyError {
    #[error("mutation request is invalid")]
    InvalidInput,
    #[error("idempotency key is already bound to another request")]
    Conflict,
    /// The key was spent on this request and its held response is past the
    /// receipt horizon. The key stays spent, so the request never executes
    /// again.
    #[error("idempotency key is spent and its held response has expired")]
    Expired,
    #[error("a cached mutation response holds bytes no JSON reader accepts")]
    CachedResponseUnreadable,
    #[error("mutation state operation timed out")]
    Timeout,
    #[error("mutation state is unavailable")]
    Unavailable,
}

fn map_database_error(error: tokio_postgres::Error) -> IdempotencyError {
    if error
        .code()
        .is_some_and(|code| code == &tokio_postgres::error::SqlState::QUERY_CANCELED)
    {
        IdempotencyError::Timeout
    } else {
        IdempotencyError::Unavailable
    }
}

pub(crate) fn resolve_binding(
    profile: &AuditProfile,
    policy: &IdempotencyPolicy,
    binding: &IdempotencyBinding<'_>,
) -> Result<ResolvedIdempotencyBinding, IdempotencyError> {
    if binding.route.is_empty()
        || binding.package_revision.is_empty()
        || binding.contract_reference.is_empty()
        || binding.response_fields.iter().any(|field| field.is_empty())
        || binding.target_record.is_some_and(str::is_empty)
    {
        return Err(IdempotencyError::InvalidInput);
    }
    let subject = binding
        .context
        .principal()
        .ok_or(IdempotencyError::InvalidInput)?;
    let caller = SpentKeyCaller::new(
        policy,
        binding
            .context
            .caller_issuer()
            .unwrap_or(policy.caller_issuer()),
        subject,
        binding.key_domain.scope(),
        binding.key,
    )?;

    let key_hasher = profile.key_hasher();
    let principal_reference = crate::audit::principal_pseudonym(
        &key_hasher,
        binding.package_revision,
        subject,
        binding.context.caller_issuer(),
    )
    .map_err(|_| IdempotencyError::InvalidInput)?;
    let record_reference = binding
        .target_record
        .map(|target_record| {
            key_hasher
                .audit_reference_hash("breg-record-v1", binding.package_revision, target_record)
                .map_err(|_| IdempotencyError::InvalidInput)
        })
        .transpose()?;

    let mut pseudonymous_binding = json!({
        "context": canonical_claim_context(profile, binding.context, binding.package_revision)?,
        "method": method_name(binding.method),
        "route": binding.route,
        "targetRecordReference": record_reference,
        "packageRevision": binding.package_revision,
        "responseFields": binding.response_fields,
        "canonicalRequestDigest": hex(&binding.canonical_request_digest),
    });
    let mut exact_binding = json!({
        "context": binding_claim_context(binding.context)?,
        "method": method_name(binding.method),
        "route": binding.route,
        "targetRecord": binding.target_record,
        "contractReference": binding.contract_reference,
        "responseFields": binding.response_fields,
        "canonicalRequestDigest": hex(&binding.canonical_request_digest),
    });
    if let Some(grant) = binding.context.task_grant() {
        let grant = serde_json::to_value(grant).map_err(|_| IdempotencyError::InvalidInput)?;
        pseudonymous_binding["taskGrant"] = grant.clone();
        exact_binding["taskGrant"] = grant;
    }

    Ok(ResolvedIdempotencyBinding {
        key_reference: caller.key_reference(),
        binding_reference: sha256_reference(
            "breg-idempotency-binding-v3",
            &[&canonical_text(&exact_binding)?],
        ),
        request_reference: audit_reference(
            profile,
            "breg-idempotency-binding-v1",
            binding.package_revision,
            &pseudonymous_binding,
        )?,
        principal_reference,
        record_reference: record_reference.unwrap_or_default(),
        handler_answer_digest: None,
        caller,
        action_call: None,
    })
}

pub(crate) fn resolve_action_binding(
    profile: &AuditProfile,
    policy: &IdempotencyPolicy,
    binding: &ActionIdempotencyBinding<'_>,
) -> Result<ResolvedIdempotencyBinding, IdempotencyError> {
    let caller = SpentKeyCaller::new(
        policy,
        binding
            .context
            .caller_issuer()
            .unwrap_or(policy.caller_issuer()),
        binding.context.principal(),
        KEY_SCOPE_MUTATION,
        binding.key,
    )?;
    resolve_action_binding_for_caller(profile, binding, caller)
}

/// Resolve the binding of one hook proposal application. The key is spent by
/// the hook delivery itself, under an issuer no token verifier accepts and the
/// compiled delivery as the subject, so no caller can reserve, replay, or
/// collide with a delivery's application.
pub(crate) fn resolve_hook_action_binding(
    profile: &AuditProfile,
    policy: &IdempotencyPolicy,
    compiled_delivery_id: &str,
    binding: &ActionIdempotencyBinding<'_>,
) -> Result<ResolvedIdempotencyBinding, IdempotencyError> {
    let caller = SpentKeyCaller::new(
        policy,
        HOOK_DELIVERY_ISSUER,
        compiled_delivery_id,
        KEY_SCOPE_HOOK_PROPOSAL,
        binding.key,
    )?;
    Ok(ResolvedIdempotencyBinding {
        action_call: None,
        ..resolve_action_binding_for_caller(profile, binding, caller)?
    })
}

fn resolve_action_binding_for_caller(
    profile: &AuditProfile,
    binding: &ActionIdempotencyBinding<'_>,
    caller: SpentKeyCaller,
) -> Result<ResolvedIdempotencyBinding, IdempotencyError> {
    if binding.route.is_empty()
        || binding.package_revision.is_empty()
        || binding.action_contract_fingerprint.is_empty()
        || binding
            .result_effects
            .iter()
            .any(|effect| effect.is_empty())
        || binding
            .target_authority
            .keys()
            .any(|entity_id| entity_id.is_empty())
    {
        return Err(IdempotencyError::InvalidInput);
    }
    let principal_reference = crate::audit::principal_pseudonym(
        &profile.key_hasher(),
        binding.package_revision,
        binding.context.principal(),
        binding.context.caller_issuer(),
    )
    .map_err(|_| IdempotencyError::InvalidInput)?;
    let pseudonymous_authority = binding
        .target_authority
        .iter()
        .map(|(entity_id, boundaries)| {
            Ok(json!({
                "entityId": entity_id,
                "rowBoundaries": canonical_boundary_references(
                    profile,
                    binding.package_revision,
                    boundaries,
                )?,
            }))
        })
        .collect::<Result<Vec<_>, IdempotencyError>>()?;
    let exact_authority = binding
        .target_authority
        .iter()
        .map(|(entity_id, boundaries)| {
            json!({
                "entityId": entity_id,
                "rowBoundaries": binding_boundaries(boundaries),
            })
        })
        .collect::<Vec<_>>();
    let mut pseudonymous_binding = json!({
        "context": canonical_action_context(profile, binding.context, binding.package_revision)?,
        "method": method_name(binding.method),
        "route": binding.route,
        "packageRevision": binding.package_revision,
        "actionContractFingerprint": binding.action_contract_fingerprint,
        "targetAuthority": pseudonymous_authority,
        "resultEffects": binding.result_effects,
        "canonicalRequestDigest": hex(&binding.canonical_request_digest),
    });
    let mut exact_binding = json!({
        "context": binding_action_context(binding.context),
        "method": method_name(binding.method),
        "route": binding.route,
        "targetAuthority": exact_authority,
        "resultEffects": binding.result_effects,
        "canonicalRequestDigest": hex(&binding.canonical_request_digest),
    });
    if let Some(answer_digest) = binding.answer_digest {
        let answer_digest = Value::String(hex(answer_digest.as_slice()));
        pseudonymous_binding["handlerAnswerDigest"] = answer_digest.clone();
        exact_binding["handlerAnswerDigest"] = answer_digest;
    }
    Ok(ResolvedIdempotencyBinding {
        key_reference: caller.key_reference(),
        binding_reference: action_binding_reference(
            exact_binding.clone(),
            binding.action_contract_fingerprint,
        )?,
        request_reference: audit_reference(
            profile,
            "breg-action-idempotency-binding-v1",
            binding.package_revision,
            &pseudonymous_binding,
        )?,
        principal_reference,
        record_reference: String::new(),
        handler_answer_digest: binding.answer_digest.copied(),
        caller,
        action_call: Some(exact_binding),
    })
}

/// The digest of an Action call and the contract of its Action.
fn action_binding_reference(
    mut call: Value,
    action_contract: &str,
) -> Result<String, IdempotencyError> {
    call["actionContractFingerprint"] = json!(action_contract);
    Ok(sha256_reference(
        "breg-action-idempotency-binding-v3",
        &[&canonical_text(&call)?],
    ))
}

/// The key reference of one hook delivery's proposal application, the same
/// reference `resolve_hook_action_binding` spends.
pub(crate) fn resolve_hook_key_reference(
    compiled_delivery_id: &str,
    key: &str,
) -> Result<String, IdempotencyError> {
    SpentKeyCaller::new(
        &IdempotencyPolicy::default(),
        HOOK_DELIVERY_ISSUER,
        compiled_delivery_id,
        KEY_SCOPE_HOOK_PROPOSAL,
        key,
    )
    .map(|caller| caller.key_reference())
}

impl SpentKeyCaller {
    fn new(
        policy: &IdempotencyPolicy,
        issuer: &str,
        subject: &str,
        scope: &'static str,
        key: &str,
    ) -> Result<Self, IdempotencyError> {
        if issuer.is_empty()
            || subject.is_empty()
            || key.is_empty()
            || key.len() > MAX_IDEMPOTENCY_KEY_BYTES
        {
            return Err(IdempotencyError::InvalidInput);
        }
        Ok(Self {
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
            scope,
            key: key.to_owned(),
            receipt_retention_days: policy.receipt_retention_days(),
        })
    }

    /// One fixed-length handle for the spent row: its primary key, the target
    /// of its dependents, and the advisory lock that serializes the key.
    fn key_reference(&self) -> String {
        sha256_reference(
            "breg-idempotency-key-v2",
            &[self.scope, &self.issuer, &self.subject, &self.key],
        )
    }
}

/// A SHA-256 digest over a domain and length-prefixed parts, so no two
/// distinct part sequences share a preimage.
pub(crate) fn sha256_reference(domain: &str, parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in std::iter::once(domain).chain(parts.iter().copied()) {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    format!("sha256:{}", hex(&hasher.finalize()))
}

pub(crate) fn canonical_text(value: &Value) -> Result<String, IdempotencyError> {
    let canonical = canonicalize_json(value).map_err(|_| IdempotencyError::InvalidInput)?;
    String::from_utf8(canonical).map_err(|_| IdempotencyError::InvalidInput)
}

fn audit_reference(
    profile: &AuditProfile,
    domain: &str,
    package_revision: &str,
    value: &Value,
) -> Result<String, IdempotencyError> {
    profile
        .key_hasher()
        .audit_reference_hash(domain, package_revision, &canonical_text(value)?)
        .map_err(|_| IdempotencyError::InvalidInput)
}

/// A statement binds the actor to this party only. Run correlation belongs
/// to audit and must not distinguish retries.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct PartyBinding {
    pub(crate) party: Uuid,
    stated_actor: Option<String>,
}

impl PartyBinding {
    #[cfg(all(test, feature = "postgres-test"))]
    pub(crate) fn stated_for_test(party: Uuid, actor: &str) -> Self {
        assert!(
            (1..=512).contains(&actor.len()) && actor.as_bytes().iter().all(u8::is_ascii_graphic)
        );
        Self::stated(party, actor)
    }

    pub(crate) fn stated(party: Uuid, actor: &str) -> Self {
        Self {
            party,
            stated_actor: Some(actor.to_owned()),
        }
    }

    pub(crate) fn direct(party: Uuid) -> Self {
        Self {
            party,
            stated_actor: None,
        }
    }

    pub(crate) fn stated_actor(&self) -> Option<&str> {
        self.stated_actor.as_deref()
    }

    fn basis(&self, audit: Option<&RequestAuditContext>) -> Value {
        if self.stated_actor.is_some() {
            json!(MandateBasis::ServiceStated)
        } else {
            json!(DirectPartyBasis::from_context(audit))
        }
    }

    fn insert_exact(&self, value: &mut Value, audit: Option<&RequestAuditContext>) {
        value["actingFor"] = json!(self.party.to_string());
        value["basis"] = self.basis(audit);
        if let Some(actor) = &self.stated_actor {
            value["actor"] = json!(actor);
        }
    }

    fn insert_references(
        &self,
        value: &mut Value,
        audit: Option<&RequestAuditContext>,
        profile: &AuditProfile,
        revision: &str,
    ) -> Result<(), IdempotencyError> {
        let hasher = profile.key_hasher();
        let party = crate::audit::acting_for_reference(&hasher, revision, self.party)
            .map_err(|_| IdempotencyError::InvalidInput)?;
        value["actingForReference"] = Value::String(party);
        value["basis"] = self.basis(audit);
        if let Some(actor) = &self.stated_actor {
            if !crate::audit::profile_is_keyed(profile) {
                return Err(IdempotencyError::InvalidInput);
            }
            let reference = hasher
                .audit_reference_hash("breg-actor-v1", revision, actor)
                .map_err(|_| IdempotencyError::InvalidInput)?;
            value["actorReference"] = Value::String(reference);
        }
        Ok(())
    }
}

/// The exact verified authority one protected operation ran under, as the
/// spent-key binding records it. It holds raw verified values, which the
/// binding reference digests together with the canonical request digest.
pub(crate) fn binding_claim_context(context: &ClaimContext) -> Result<Value, IdempotencyError> {
    let principal = context.principal().ok_or(IdempotencyError::InvalidInput)?;
    let mut value = json!({
        "entityId": context.entity_id(),
        "principal": principal,
        "selectedAccessProfile": context.access_profile(),
        "verifiedPurpose": context.purpose(),
        "rowBoundaries": binding_boundaries(context.row_boundaries()),
    });
    if let Some(party) = context.party_binding() {
        party.insert_exact(&mut value, context.audit_context());
    }
    Ok(value)
}

fn binding_action_context(context: &ActionClaimContext) -> Value {
    let mut value = json!({
        "actionId": context.action_id(),
        "principal": context.principal(),
        "selectedAccessProfile": context.access_profile(),
        "verifiedPurpose": context.purpose(),
        "taskGrant": context.task_grant(),
    });
    if let Some(party) = context.party_binding() {
        party.insert_exact(&mut value, context.audit_context());
    }
    value
}

fn binding_boundaries(boundaries: &[RowBoundaryContext]) -> Vec<Value> {
    boundaries
        .iter()
        .map(|boundary| {
            json!({
                "field": boundary.field(),
                "operator": boundary.operator().as_str(),
                "values": boundary.values(),
            })
        })
        .collect()
}

/// Canonical, value-safe identity of every verified authorization input that
/// PostgreSQL receives for one protected operation.
pub(crate) fn canonical_claim_context(
    profile: &AuditProfile,
    context: &ClaimContext,
    package_revision: &str,
) -> Result<Value, IdempotencyError> {
    let principal = context.principal().ok_or(IdempotencyError::InvalidInput)?;
    let key_hasher = profile.key_hasher();
    let principal_reference = crate::audit::principal_pseudonym(
        &key_hasher,
        package_revision,
        principal,
        context.caller_issuer(),
    )
    .map_err(|_| IdempotencyError::InvalidInput)?;
    let row_boundaries = context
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
                .map_err(|_| IdempotencyError::InvalidInput)?;
            Ok(json!({
                "field": boundary.field(),
                "operator": boundary.operator().as_str(),
                "valueReferences": value_references,
            }))
        })
        .collect::<Result<Vec<_>, IdempotencyError>>()?;
    let mut value = json!({
        "entityId": context.entity_id(),
        "principalReference": principal_reference,
        "selectedAccessProfile": context.access_profile(),
        "verifiedPurpose": context.purpose(),
        "rowBoundaries": row_boundaries,
    });
    if let Some(party) = context.party_binding() {
        party.insert_references(
            &mut value,
            context.audit_context(),
            profile,
            package_revision,
        )?;
    }
    Ok(value)
}

pub(crate) fn canonical_action_context(
    profile: &AuditProfile,
    context: &ActionClaimContext,
    package_revision: &str,
) -> Result<Value, IdempotencyError> {
    let key_hasher = profile.key_hasher();
    let principal_reference = crate::audit::principal_pseudonym(
        &key_hasher,
        package_revision,
        context.principal(),
        context.caller_issuer(),
    )
    .map_err(|_| IdempotencyError::InvalidInput)?;
    let mut value = json!({
        "actionId": context.action_id(),
        "principalReference": principal_reference,
        "selectedAccessProfile": context.access_profile(),
        "verifiedPurpose": context.purpose(),
    });
    if let Some(party) = context.party_binding() {
        party.insert_references(
            &mut value,
            context.audit_context(),
            profile,
            package_revision,
        )?;
    }
    Ok(value)
}

fn canonical_boundary_references(
    profile: &AuditProfile,
    package_revision: &str,
    boundaries: &[RowBoundaryContext],
) -> Result<Vec<Value>, IdempotencyError> {
    let key_hasher = profile.key_hasher();
    boundaries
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
                .map_err(|_| IdempotencyError::InvalidInput)?;
            Ok(json!({
                "field": boundary.field(),
                "operator": boundary.operator().as_str(),
                "valueReferences": value_references,
            }))
        })
        .collect()
}

pub(crate) async fn lock_and_load(
    transaction: &Transaction<'_>,
    binding: &ResolvedIdempotencyBinding,
) -> Result<Option<StoredMutationResult>, IdempotencyError> {
    lock_and_load_continued(transaction, binding, &[]).await
}

/// [`lock_and_load`], which also answers a key spent on one of the `earlier`
/// binding references. Every other rule on a spent key stays.
pub(crate) async fn lock_and_load_continued(
    transaction: &Transaction<'_>,
    binding: &ResolvedIdempotencyBinding,
    earlier: &[String],
) -> Result<Option<StoredMutationResult>, IdempotencyError> {
    transaction
        .execute(
            "SELECT pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))",
            &[&binding.key_reference],
        )
        .await
        .map_err(map_database_error)?;
    let Some(row) = transaction
        .query_opt(
            "SELECT binding_reference, result_kind, record_revision, response_status,
                    response_body, response_headers, record_reference, result_count,
                    submission_version, erased_at,
                    receipt_dropped_at IS NOT NULL
                        OR receipt_expires_at <= transaction_timestamp()
             FROM registry_internal.registry_idempotency
             WHERE key_reference = $1",
            &[&binding.key_reference],
        )
        .await
        .map_err(map_database_error)?
    else {
        return Ok(None);
    };
    let result_kind = row.get::<_, String>(1);
    let stored_binding = row.get::<_, String>(0);
    let thread_side = std::iter::once(&binding.binding_reference)
        .chain(earlier)
        .find_map(|reference| {
            if result_kind == "proposal" {
                matched_proposal_thread_side(reference, &stored_binding).ok()
            } else {
                (*reference == stored_binding).then_some(None)
            }
        })
        .ok_or(IdempotencyError::Conflict)?;
    if row.get::<_, Option<std::time::SystemTime>>(9).is_some() {
        // Erasure is permanent. Keep the consumed key reserved and refuse
        // replay without presenting a transient outage to retrying clients.
        return Err(IdempotencyError::Conflict);
    }
    if result_kind == "erased" {
        // Erasure is irreversible, so the consumed key answers with the same
        // terminal conflict the erased-at path answers with. A transient outage
        // would invite a client to retry a key that can never succeed.
        return Err(IdempotencyError::Conflict);
    }
    if row.get::<_, bool>(10) {
        // Past the receipt horizon the held response is gone or about to be
        // dropped, but the key stays spent: the exact retry is refused rather
        // than executed again.
        return Err(IdempotencyError::Expired);
    }
    let metadata = match result_kind.as_str() {
        "record" => {
            let record_revision = row
                .get::<_, Option<i64>>(2)
                .filter(|revision| *revision > 0)
                .ok_or(IdempotencyError::Unavailable)?;
            let record_reference = row
                .get::<_, Option<String>>(6)
                .filter(|reference| !reference.is_empty())
                .ok_or(IdempotencyError::Unavailable)?;
            if row.get::<_, Option<i16>>(7).is_some() || row.get::<_, Option<i64>>(8).is_some() {
                return Err(IdempotencyError::Unavailable);
            }
            StoredResultMetadata::Record {
                record_reference,
                record_revision,
            }
        }
        "batch" => {
            if row.get::<_, Option<i64>>(2).is_some()
                || row.get::<_, Option<String>>(6).is_some()
                || row.get::<_, Option<i64>>(8).is_some()
            {
                return Err(IdempotencyError::Unavailable);
            }
            let result_count = row
                .get::<_, Option<i16>>(7)
                .and_then(|count| u16::try_from(count).ok())
                .filter(|count| *count > 0)
                .ok_or(IdempotencyError::Unavailable)?;
            StoredResultMetadata::Batch { result_count }
        }
        "proposal" => {
            let record_revision = row
                .get::<_, Option<i64>>(2)
                .filter(|revision| *revision > 0)
                .ok_or(IdempotencyError::Unavailable)?;
            let record_reference = row
                .get::<_, Option<String>>(6)
                .filter(|reference| !reference.is_empty())
                .ok_or(IdempotencyError::Unavailable)?;
            let result_count = row
                .get::<_, Option<i16>>(7)
                .and_then(|count| u16::try_from(count).ok())
                .filter(|count| (0..=16).contains(count))
                .ok_or(IdempotencyError::Unavailable)?;
            let submission_version = row
                .get::<_, Option<i64>>(8)
                .filter(|version| *version > 0)
                .ok_or(IdempotencyError::Unavailable)?;
            StoredResultMetadata::Proposal {
                record_reference,
                record_revision,
                submission_version,
                result_count,
                thread_side,
            }
        }
        "immediate_action" => {
            if row.get::<_, Option<i64>>(2).is_some()
                || row.get::<_, Option<String>>(6).is_some()
                || row.get::<_, Option<i64>>(8).is_some()
            {
                return Err(IdempotencyError::Unavailable);
            }
            let result_count = row
                .get::<_, Option<i16>>(7)
                .and_then(|count| u16::try_from(count).ok())
                .filter(|count| *count <= MAX_IMMEDIATE_ACTION_RESULTS)
                .ok_or(IdempotencyError::Unavailable)?;
            StoredResultMetadata::ImmediateAction { result_count }
        }
        "release" => {
            let release_version = row
                .get::<_, Option<i64>>(2)
                .filter(|version| *version > 0)
                .ok_or(IdempotencyError::Unavailable)?;
            let release_reference = row
                .get::<_, Option<String>>(6)
                .filter(|reference| !reference.is_empty())
                .ok_or(IdempotencyError::Unavailable)?;
            if row.get::<_, Option<i16>>(7).is_some() || row.get::<_, Option<i64>>(8).is_some() {
                return Err(IdempotencyError::Unavailable);
            }
            StoredResultMetadata::Release {
                release_reference,
                release_version,
            }
        }
        _ => return Err(IdempotencyError::Unavailable),
    };
    let status = u16::try_from(row.get::<_, i16>(3)).map_err(|_| IdempotencyError::Unavailable)?;
    let body = row
        .get::<_, Option<Vec<u8>>>(4)
        .ok_or(IdempotencyError::Unavailable)?;
    if body.is_empty() || body.len() > MAX_HELD_BODY_BYTES {
        return Err(IdempotencyError::Unavailable);
    }
    let parsed = parse_json_strict(&body).map_err(|_| IdempotencyError::Unavailable)?;
    if canonicalize_json(&parsed).map_err(|_| IdempotencyError::Unavailable)? != body {
        return Err(IdempotencyError::Unavailable);
    }
    let headers = decode_headers(&row.get::<_, Vec<u8>>(5))?;
    Ok(Some(StoredMutationResult {
        response: HeldResponse {
            status,
            body,
            headers,
        },
        metadata,
    }))
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn lock_and_load_record_for_test(
    transaction: &Transaction<'_>,
    key_reference: &str,
    binding_reference: &str,
    record_reference: String,
) -> Result<(), IdempotencyError> {
    let binding = ResolvedIdempotencyBinding {
        key_reference: key_reference.to_owned(),
        binding_reference: binding_reference.to_owned(),
        request_reference: "record-request".to_owned(),
        principal_reference: "principal".to_owned(),
        record_reference,
        handler_answer_digest: None,
        caller: SpentKeyCaller {
            issuer: "urn:test:issuer".to_owned(),
            subject: "test-subject".to_owned(),
            scope: "mutation",
            key: key_reference.to_owned(),
            receipt_retention_days: 7,
        },
        action_call: None,
    };
    lock_and_load(transaction, &binding).await.map(|_| ())
}

pub(crate) async fn insert_result(
    transaction: &Transaction<'_>,
    binding: &ResolvedIdempotencyBinding,
    metadata: &StoredResultMetadata,
    response: &HeldResponse,
) -> Result<(), IdempotencyError> {
    let status = i16::try_from(response.status).map_err(|_| IdempotencyError::InvalidInput)?;
    let headers = encode_headers(&response.headers)?;
    let (result_kind, record_revision, record_reference, result_count, submission_version) =
        match metadata {
            StoredResultMetadata::Record {
                record_reference,
                record_revision,
            } if !record_reference.is_empty() && *record_revision > 0 => (
                "record",
                Some(*record_revision),
                Some(record_reference.as_str()),
                None,
                None,
            ),
            StoredResultMetadata::Batch { result_count } if *result_count > 0 => (
                "batch",
                None,
                None,
                Some(i16::try_from(*result_count).map_err(|_| IdempotencyError::InvalidInput)?),
                None,
            ),
            StoredResultMetadata::Proposal {
                record_reference,
                record_revision,
                submission_version,
                result_count,
                ..
            } if !record_reference.is_empty()
                && *record_revision > 0
                && *submission_version > 0
                && (0..=16).contains(result_count) =>
            {
                (
                    "proposal",
                    Some(*record_revision),
                    Some(record_reference.as_str()),
                    Some(i16::try_from(*result_count).map_err(|_| IdempotencyError::InvalidInput)?),
                    Some(*submission_version),
                )
            }
            StoredResultMetadata::ImmediateAction { result_count }
                if *result_count <= MAX_IMMEDIATE_ACTION_RESULTS =>
            {
                (
                    "immediate_action",
                    None,
                    None,
                    Some(i16::try_from(*result_count).map_err(|_| IdempotencyError::InvalidInput)?),
                    None,
                )
            }
            StoredResultMetadata::Release {
                release_reference,
                release_version,
            } if !release_reference.is_empty() && *release_version > 0 => (
                "release",
                Some(*release_version),
                Some(release_reference.as_str()),
                None,
                None,
            ),
            _ => return Err(IdempotencyError::InvalidInput),
        };
    let caller = &binding.caller;
    let receipt_retention_days = i32::from(caller.receipt_retention_days);
    let binding_reference = match metadata {
        StoredResultMetadata::Proposal {
            thread_side: Some(side),
            ..
        } => proposal_thread_binding_reference(&binding.binding_reference, *side),
        _ => binding.binding_reference.clone(),
    };
    let changed = transaction
        .execute(
            "INSERT INTO registry_internal.registry_idempotency
                 (key_reference, binding_reference, result_kind, record_revision,
                  response_status, response_body, response_headers, record_reference, result_count,
                  submission_version, caller_issuer, caller_subject, key_scope, idempotency_key,
                  receipt_expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
                     transaction_timestamp() + pg_catalog.make_interval(days => $15))",
            &[
                &binding.key_reference,
                &binding_reference,
                &result_kind,
                &record_revision,
                &status,
                &response.body,
                &headers,
                &record_reference,
                &result_count,
                &submission_version,
                &caller.issuer,
                &caller.subject,
                &caller.scope,
                &caller.key,
                &receipt_retention_days,
            ],
        )
        .await
        .map_err(map_database_error)?;
    if changed != 1 {
        return Err(IdempotencyError::Unavailable);
    }
    Ok(())
}

fn proposal_thread_binding_reference(binding: &str, side: Side) -> String {
    sha256_reference(
        "breg-idempotency-proposal-thread-v1",
        &[binding, side.as_str()],
    )
}

fn matched_proposal_thread_side(
    binding: &str,
    stored: &str,
) -> Result<Option<Side>, IdempotencyError> {
    // The spent-key identity is independent of the side. Older receipts
    // can still match the request, but cannot prove which side they served.
    if binding == stored {
        return Ok(None);
    }
    [Side::Party, Side::Official]
        .into_iter()
        .find(|side| proposal_thread_binding_reference(binding, *side) == stored)
        .map(Some)
        .ok_or(IdempotencyError::Conflict)
}

/// Replace exact cached mutation responses that could replay erased historical
/// bytes with a minimal tombstone row. The idempotency key and binding remain
/// durable so an old retry cannot re-execute the mutation.
pub(crate) async fn tombstone_erased_cached_responses(
    transaction: &Transaction<'_>,
    entity_id: &str,
    record_id: Uuid,
    erase_through_revision: i64,
    affected_positions: &[i64],
) -> Result<u64, IdempotencyError> {
    if entity_id.is_empty() || erase_through_revision <= 0 {
        return Err(IdempotencyError::InvalidInput);
    }
    let snapshot_references = affected_snapshot_references(transaction, affected_positions).await?;
    let record_id_text = record_id.hyphenated().to_string();
    let headers = encode_headers(&BTreeMap::new())?;
    transaction
        .execute(
            "WITH target_revision_refs AS (
                 SELECT record_reference, record_revision
                   FROM registry_internal.registry_revisions
                  WHERE entity_id = $1
                    AND record_id = $2
                    AND record_revision <= $3
             ),
             batch_candidates AS (
                 SELECT idempotency.key_reference
                   FROM registry_internal.registry_idempotency AS idempotency
                   CROSS JOIN LATERAL (
                       SELECT pg_catalog.convert_from(idempotency.response_body, 'UTF8')::jsonb
                           AS body
                   ) AS decoded
                  WHERE idempotency.result_kind = 'batch'
                    AND (
                        decoded.body->>'snapshot' = ANY($4::text[])
                        OR EXISTS (
                            SELECT 1
                              FROM jsonb_array_elements(
                                       CASE
                                           WHEN jsonb_typeof(decoded.body->'results') = 'array'
                                           THEN decoded.body->'results'
                                           ELSE '[]'::jsonb
                                       END
                                   ) AS item
                             WHERE item->>'id' = $5
                               AND item->>'revision' ~ '^[1-9][0-9]*$'
                               AND (item->>'revision')::bigint <= $3
                        )
                    )
             ),
             immediate_action_candidates AS (
                 SELECT action_result.key_reference
                   FROM registry_internal.registry_immediate_action_results AS action_result
                   JOIN registry_internal.registry_idempotency AS idempotency
                     ON idempotency.key_reference = action_result.key_reference
                  WHERE idempotency.result_kind = 'immediate_action'
                    AND action_result.target_entity_id = $1
                    AND action_result.target_record_id = $2
                    AND action_result.target_record_revision <= $3
             ),
             record_candidates AS (
                 SELECT idempotency.key_reference
                   FROM registry_internal.registry_idempotency AS idempotency
                  WHERE idempotency.result_kind = 'record'
                    AND EXISTS (
                        SELECT 1
                          FROM target_revision_refs AS target
                         WHERE target.record_reference = idempotency.record_reference
                           AND target.record_revision = idempotency.record_revision
                    )
             )
             UPDATE registry_internal.registry_idempotency AS idempotency
                SET result_kind = 'erased',
                    record_reference = NULL,
                    record_revision = NULL,
                    result_count = NULL,
                    response_status = 200,
                    response_body = CASE
                        WHEN idempotency.response_body IS NULL THEN NULL
                        ELSE $6::bytea
                    END,
                    response_headers = $7
              WHERE idempotency.result_kind IN ('record', 'batch', 'immediate_action')
                AND idempotency.key_reference IN (
                    SELECT key_reference FROM record_candidates
                    UNION
                    SELECT key_reference FROM batch_candidates
                    UNION
                    SELECT key_reference FROM immediate_action_candidates
                )",
            &[
                &entity_id,
                &record_id,
                &erase_through_revision,
                &snapshot_references,
                &record_id_text,
                &ERASED_TOMBSTONE_BODY,
                &headers,
            ],
        )
        .await
        .map_err(|error| {
            // A cached batch body is read back as JSON here. Bytes no reader
            // accepts are the row's own state, not an outage, and are named so
            // rather than retried behind a transport failure.
            if error
                .code()
                .is_some_and(|code| code == &tokio_postgres::error::SqlState::QUERY_CANCELED)
            {
                IdempotencyError::Timeout
            } else if stored_bytes::unreadable(&error, stored_bytes::Reader::IdempotencyCache) {
                IdempotencyError::CachedResponseUnreadable
            } else {
                IdempotencyError::Unavailable
            }
        })
}

async fn affected_snapshot_references(
    transaction: &Transaction<'_>,
    affected_positions: &[i64],
) -> Result<Vec<String>, IdempotencyError> {
    let rows = transaction
        .query(
            "SELECT snapshot_reference
               FROM registry_internal.registry_revision_commits
              WHERE commit_position = ANY($1::bigint[])
              ORDER BY commit_position",
            &[&affected_positions],
        )
        .await
        .map_err(map_database_error)?;
    Ok(rows
        .into_iter()
        .map(|row| SnapshotReference::for_uuid(row.get::<_, Uuid>(0)).to_string())
        .collect())
}

/// Drop the receipt of every spent key whose horizon passed at or before
/// `before`: its held response, and the raw issuer, subject, and key. The row
/// keeps its key reference, binding, scope, result references, and times, so
/// the key stays spent by its digest and an exact retry is still refused as
/// expired. A row whose held response an erasure already removed is dropped
/// the same way, so no raw caller outlives its horizon.
#[cfg(feature = "tooling")]
pub(crate) async fn drop_expired_receipts(
    transaction: &Transaction<'_>,
    before: chrono::DateTime<chrono::Utc>,
) -> Result<u64, IdempotencyError> {
    let headers = encode_headers(&BTreeMap::new())?;
    transaction
        .execute(
            "UPDATE registry_internal.registry_idempotency
                SET response_body = NULL,
                    response_headers = $2,
                    receipt_dropped_at = transaction_timestamp(),
                    caller_issuer = NULL,
                    caller_subject = NULL,
                    idempotency_key = NULL
              WHERE receipt_expires_at <= LEAST($1, transaction_timestamp())
                AND receipt_dropped_at IS NULL",
            &[&before, &headers],
        )
        .await
        .map_err(map_database_error)
}

/// Whether a receipt past its horizon at `cutoff` remains undropped.
#[cfg(feature = "tooling")]
pub(crate) async fn expired_receipts_remain(
    client: &tokio_postgres::Client,
    cutoff: chrono::DateTime<chrono::Utc>,
) -> Result<bool, IdempotencyError> {
    client
        .query_one(
            "SELECT EXISTS (
                 SELECT 1 FROM registry_internal.registry_idempotency
                  WHERE receipt_expires_at <= $1
                    AND receipt_dropped_at IS NULL
             )",
            &[&cutoff],
        )
        .await
        .map_err(map_database_error)?
        .try_get(0)
        .map_err(|_| IdempotencyError::Unavailable)
}

fn encode_headers(
    headers: &BTreeMap<PermittedResponseHeader, Vec<u8>>,
) -> Result<Vec<u8>, IdempotencyError> {
    let count = u16::try_from(headers.len()).map_err(|_| IdempotencyError::InvalidInput)?;
    let mut encoded = Vec::new();
    encoded.extend_from_slice(&count.to_be_bytes());
    for (name, value) in headers {
        let length = u32::try_from(value.len()).map_err(|_| IdempotencyError::InvalidInput)?;
        encoded.push(name.to_u8());
        encoded.extend_from_slice(&length.to_be_bytes());
        encoded.extend_from_slice(value);
    }
    Ok(encoded)
}

fn decode_headers(
    encoded: &[u8],
) -> Result<BTreeMap<PermittedResponseHeader, Vec<u8>>, IdempotencyError> {
    let Some(count) = encoded.get(..2) else {
        return Err(IdempotencyError::Unavailable);
    };
    let count = usize::from(u16::from_be_bytes([count[0], count[1]]));
    let mut offset = 2;
    let mut headers = BTreeMap::new();
    for _ in 0..count {
        let name = encoded
            .get(offset)
            .copied()
            .and_then(PermittedResponseHeader::from_u8)
            .ok_or(IdempotencyError::Unavailable)?;
        offset += 1;
        let length = encoded
            .get(offset..offset + 4)
            .ok_or(IdempotencyError::Unavailable)?;
        let length = u32::from_be_bytes([length[0], length[1], length[2], length[3]]) as usize;
        offset += 4;
        let value = encoded
            .get(offset..offset + length)
            .ok_or(IdempotencyError::Unavailable)?
            .to_vec();
        offset += length;
        if !valid_header_value(&value) || headers.insert(name, value).is_some() {
            return Err(IdempotencyError::Unavailable);
        }
    }
    if offset != encoded.len() {
        return Err(IdempotencyError::Unavailable);
    }
    Ok(headers)
}

fn valid_header_value(value: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= MAX_HEADER_VALUE_BYTES
        && value.iter().all(|byte| matches!(byte, b'\t' | 0x20..=0x7e))
}

fn method_name(method: HttpMethod) -> &'static str {
    match method {
        HttpMethod::Delete => "DELETE",
        HttpMethod::Get => "GET",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Post => "POST",
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

impl std::fmt::Display for PermittedResponseHeader {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::fmt::Debug for HeldResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HeldResponse")
            .field("status", &self.status)
            .field(
                "body",
                &format_args!("<redacted:{} bytes>", self.body.len()),
            )
            .field("headers", &self.headers.keys())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "postgres-test")]
    mod party {
        use super::*;

        const PARTY: Uuid = Uuid::from_u128(42);

        fn contexts() -> (ClaimContext, ActionClaimContext) {
            let record = ClaimContext::kernel_for_test(
                "caller".into(),
                "editor".into(),
                None,
                "north".into(),
            )
            .unwrap();
            let action = ActionClaimContext::new(
                "edit".into(),
                "caller".into(),
                "editor".into(),
                None,
                BTreeSet::new(),
            )
            .unwrap();
            (record, action)
        }

        fn bindings(
            party: Option<Uuid>,
            audit: Option<RequestAuditContext>,
        ) -> [ResolvedIdempotencyBinding; 2] {
            let profile =
                AuditProfile::production_from_secret_bytes(vec![0x51; 32].into()).unwrap();
            let policy = IdempotencyPolicy::default();
            let (record, action) = contexts();
            let record = record
                .with_audit_context(audit.clone())
                .with_acting_for(party);
            let action = action.with_audit_context(audit).with_acting_for(party);
            [
                resolve_binding(
                    &profile,
                    &policy,
                    &IdempotencyBinding {
                        key: "key",
                        context: &record,
                        method: HttpMethod::Post,
                        route: "/v1/records/entries",
                        target_record: None,
                        package_revision: "revision",
                        contract_reference: "sha256:contract",
                        response_fields: &BTreeSet::new(),
                        canonical_request_digest: [1; 32],
                        key_domain: IdempotencyKeyDomain::Caller,
                    },
                )
                .unwrap(),
                resolve_action_binding(
                    &profile,
                    &policy,
                    &ActionIdempotencyBinding {
                        key: "key",
                        context: &action,
                        method: HttpMethod::Post,
                        route: "/v1/actions/edit",
                        package_revision: "revision",
                        action_contract_fingerprint: "sha256:action",
                        target_authority: &BTreeMap::new(),
                        result_effects: &BTreeSet::new(),
                        canonical_request_digest: [1; 32],
                        answer_digest: None,
                    },
                )
                .unwrap(),
            ]
        }

        #[test]
        fn a_request_without_a_party_keeps_its_binding_digest() {
            let [record, action] = bindings(None, None);
            assert_eq!(
                record.binding_reference,
                "sha256:df3623f0ca80de26ba90fe259ba8ef69174eb6ad7a0723e80900373a3e918573"
            );
            assert_eq!(
                record.request_reference,
                "hmac-sha256:40554e10376bfb690ed74bcbf70b68f65c0a61d6619805fe4c6beb3478511097"
            );
            assert_eq!(
                action.binding_reference,
                "sha256:ac38e9bb165a564dee8e46e016885b2370fee733daa05743921e187bbc5b1676"
            );
            assert_eq!(
                action.request_reference,
                "hmac-sha256:7ef6b3a3079eb5f999fe42bc96369a8f1013f4b83390109fcb34b208e212dac2"
            );
        }

        #[test]
        fn a_party_binding_differs_from_the_receipt_without_a_basis() {
            let [record, action] = bindings(Some(PARTY), None);
            assert_ne!(
                record.binding_reference,
                "sha256:9a961dc83f6d4eefacf75b10f007fcb700f2cad4746b3260135f455cc066cdc7"
            );
            assert_ne!(
                record.request_reference,
                "hmac-sha256:77fe8c004ffde2e2393eb65fa14ad7391eefcb3ffde1b0242a0d22ee1ab333dc"
            );
            assert_ne!(
                action.binding_reference,
                "sha256:d08a0b7b937815fe2b0069292c0cc46ea99b6d91140d8ecd6fc8093f2fb2495f"
            );
            assert_ne!(
                action.request_reference,
                "hmac-sha256:4a590ba148c164c909789517d1c4055124844f88087e2bcfeca3551f6bd2ea99"
            );
        }

        #[tokio::test]
        async fn a_verified_person_context_changes_both_party_bindings_but_not_the_spent_key() {
            use registry_platform_oidc::call_context::{
                ActingForContext, CallContextCall, CallContextPerson, CallContextSigner,
                CallContextSigningInput, CallContextVerifier,
            };
            let signer = CallContextSigner::from_private_jwk(
                "https://session.example.test",
                registry_platform_testing::access_token_test_key(jsonwebtoken::Algorithm::ES256),
            )
            .unwrap();
            let jwks = serde_json::to_vec(&json!({"keys": [signer.public_jwk()]})).unwrap();
            let verifier =
                CallContextVerifier::from_jwks_bytes(signer.trust_domain(), &jwks).unwrap();
            let input = CallContextSigningInput {
                call_id: "edit-entry".into(),
                audience: "urn:register".into(),
                call: CallContextCall::DirectPageParty {
                    person: CallContextPerson {
                        sign_in_issuer: "https://issuer.example.test".into(),
                        subject: "caller".into(),
                        sign_in: "citizen".into(),
                    },
                    acting_for: ActingForContext {
                        register: "urn:register".into(),
                        party: PARTY.to_string(),
                    },
                },
            };
            let signed = signer.sign(&input, "bearer", 60).await.unwrap();
            let call = verifier
                .verify_token(signed.as_str(), &input.audience, "bearer")
                .unwrap();
            let claims = crate::api::VerifiedRequestClaims::authenticated(
                "sub",
                "caller",
                BTreeSet::new(),
                None,
                BTreeMap::new(),
            )
            .unwrap()
            .with_call_context(call);
            let signed = bindings(Some(PARTY), RequestAuditContext::from_claims(&claims));
            for (own, person) in bindings(Some(PARTY), None).into_iter().zip(signed) {
                assert_eq!(own.key_reference, person.key_reference);
                assert_ne!(own.binding_reference, person.binding_reference);
                assert_ne!(own.request_reference, person.request_reference);
            }
        }

        #[test]
        fn a_service_statement_binds_the_actor_and_pseudonymizes_it() {
            let profile =
                AuditProfile::production_from_secret_bytes(vec![0x51; 32].into()).unwrap();
            let statement = |actor: &str| {
                let party = PartyBinding::stated_for_test(PARTY, actor);
                let (record, action) = contexts();
                let record = record.with_party_binding(Some(party.clone()));
                let action = action.with_party_binding(Some(party));
                assert!(!format!("{record:?} {action:?}").contains(actor));
                assert!(matches!(
                    canonical_claim_context(&AuditProfile::unkeyed_dev_only(), &record, "revision"),
                    Err(IdempotencyError::InvalidInput)
                ));
                let exact = [
                    binding_claim_context(&record).unwrap(),
                    binding_action_context(&action),
                ];
                let pseudonymous = [
                    canonical_claim_context(&profile, &record, "revision").unwrap(),
                    canonical_action_context(&profile, &action, "revision").unwrap(),
                ];
                for value in &exact {
                    assert_eq!(value["basis"], "service-stated");
                    assert!(value["actor"] == actor);
                }
                for value in &pseudonymous {
                    assert!(!value.to_string().contains(actor));
                    assert_eq!(value["basis"], "service-stated");
                    assert_eq!(
                        value["actorReference"],
                        profile
                            .key_hasher()
                            .audit_reference_hash("breg-actor-v1", "revision", actor)
                            .unwrap()
                    );
                }
                (exact, pseudonymous)
            };
            let (first, references) = statement("actor-canary-one");
            let (second, others) = statement("actor-canary-two");
            for i in 0..2 {
                assert!(first[i] != second[i]);
                assert_ne!(references[i], others[i]);
            }
        }
    }

    #[test]
    fn only_an_action_call_has_a_reference_under_another_contract() {
        let profile = AuditProfile::production_from_secret_bytes(vec![0x51; 32].into()).unwrap();
        let policy = IdempotencyPolicy::default();
        let context = ActionClaimContext::new(
            "edit".into(),
            "caller".into(),
            "editor".into(),
            None,
            BTreeSet::new(),
        )
        .unwrap();
        let (target_authority, result_effects) = (BTreeMap::new(), BTreeSet::new());
        let call = |contract: &'static str, request: u8| ActionIdempotencyBinding {
            key: "key",
            context: &context,
            method: HttpMethod::Post,
            route: "/v1/actions/edit",
            package_revision: "revision",
            action_contract_fingerprint: contract,
            target_authority: &target_authority,
            result_effects: &result_effects,
            canonical_request_digest: [request; 32],
            answer_digest: None,
        };
        let resolve = |contract, request| {
            resolve_action_binding(&profile, &policy, &call(contract, request)).unwrap()
        };
        let sent = resolve("sha256:earlier", 1);
        let repeated = resolve("sha256:today", 1);
        assert_ne!(repeated.binding_reference, sent.binding_reference);
        assert_eq!(
            repeated.reference_under("sha256:earlier"),
            Ok(Some(sent.binding_reference.clone()))
        );
        assert_ne!(
            resolve("sha256:today", 2).reference_under("sha256:earlier"),
            Ok(Some(sent.binding_reference))
        );
        let hook =
            resolve_hook_action_binding(&profile, &policy, "delivery", &call("sha256:today", 1))
                .unwrap();
        assert_eq!(hook.reference_under("sha256:earlier"), Ok(None));
    }

    #[test]
    fn proposal_receipt_binding_preserves_the_request_and_recovers_the_original_side() {
        let binding = "original-request";
        assert_eq!(matched_proposal_thread_side(binding, binding), Ok(None));
        for side in [Side::Party, Side::Official] {
            let bound = proposal_thread_binding_reference(binding, side);
            assert_ne!(bound, binding);
            assert_eq!(
                matched_proposal_thread_side(binding, &bound),
                Ok(Some(side))
            );
            assert_eq!(
                matched_proposal_thread_side("another-request", &bound),
                Err(IdempotencyError::Conflict)
            );
        }
    }

    #[test]
    fn a_policy_refuses_every_issuer_the_engine_reserves() {
        for reserved in [
            "",
            EMBEDDED_CALLER_ISSUER,
            HOOK_DELIVERY_ISSUER,
            "urn:registry-breg:any-later-use",
        ] {
            assert_eq!(
                IdempotencyPolicy::new(reserved, DEFAULT_RECEIPT_RETENTION_DAYS),
                Err(IdempotencyError::InvalidInput),
                "{reserved}"
            );
        }
        assert!(IdempotencyPolicy::new(
            "https://issuer.example.test",
            DEFAULT_RECEIPT_RETENTION_DAYS
        )
        .is_ok());
        assert_eq!(
            IdempotencyPolicy::default().caller_issuer(),
            EMBEDDED_CALLER_ISSUER,
            "the embedded policy is built without the configured-issuer check"
        );
    }

    #[test]
    fn resolve_binding_and_action_binding_include_caller_issuer_in_audit_pseudonyms() {
        let project = crate::contract::parse_project_yaml(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .expect("minimal example project parses");
        let compiled = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .expect("project compiles");
        let profile = AuditProfile::production_from_secret_bytes(vec![0x51; 32].into())
            .expect("keyed audit profile");
        let policy =
            IdempotencyPolicy::new("https://staff.example", DEFAULT_RECEIPT_RETENTION_DAYS)
                .expect("policy");
        let revision = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
        let fields = BTreeSet::from(["name".to_owned()]);
        let digest = [0x22; 32];

        let base_claims = ClaimContext::for_compiled(
            &compiled,
            "contact",
            Some("alice".to_owned()),
            "directory-editor",
            Some("directory-administration".to_owned()),
            vec![RowBoundaryContext::Equals {
                field: "jurisdiction".to_owned(),
                value: "north".to_owned(),
            }],
        )
        .expect("claims");
        let staff_claims = base_claims
            .clone()
            .with_caller_issuer("https://staff.example")
            .expect("staff issuer");
        let partner_claims = base_claims
            .clone()
            .with_caller_issuer("https://partner.example")
            .expect("partner issuer");

        let resolve = |context: &ClaimContext| {
            resolve_binding(
                &profile,
                &policy,
                &IdempotencyBinding {
                    key: "k1",
                    context,
                    method: HttpMethod::Post,
                    route: "/v1/records/contacts",
                    target_record: None,
                    package_revision: revision,
                    contract_reference: "sha256:contract",
                    response_fields: &fields,
                    canonical_request_digest: digest,
                    key_domain: IdempotencyKeyDomain::Caller,
                },
            )
            .expect("binding resolves")
        };

        let single = resolve(&base_claims);
        let staff = resolve(&staff_claims);
        let partner = resolve(&partner_claims);
        let hasher = profile.key_hasher();
        assert_eq!(
            single.principal_reference,
            hasher
                .audit_reference_hash("breg-principal-v1", revision, "alice")
                .expect("single-issuer principal reference stays byte-identical")
        );
        assert_eq!(
            staff.principal_reference,
            crate::audit::principal_pseudonym(
                &hasher,
                revision,
                "alice",
                Some("https://staff.example"),
            )
            .expect("staff pseudonym")
        );
        assert_ne!(staff.principal_reference, partner.principal_reference);
        assert_ne!(staff.principal_reference, single.principal_reference);
        assert_ne!(staff.request_reference, partner.request_reference);
        assert_ne!(staff.request_reference, single.request_reference);

        let base_action = ActionClaimContext::new(
            "update-contact-email".to_owned(),
            "alice".to_owned(),
            "directory-editor".to_owned(),
            Some("directory-administration".to_owned()),
            BTreeSet::new(),
        )
        .expect("action claims");
        let staff_action = base_action
            .clone()
            .with_caller_issuer("https://staff.example")
            .expect("staff issuer");
        let partner_action = base_action
            .clone()
            .with_caller_issuer("https://partner.example")
            .expect("partner issuer");

        let resolve_action = |context: &ActionClaimContext| {
            resolve_action_binding(
                &profile,
                &policy,
                &ActionIdempotencyBinding {
                    key: "a1",
                    context,
                    method: HttpMethod::Post,
                    route: "/v1/actions/update-contact-email",
                    package_revision: revision,
                    action_contract_fingerprint: "sha256:action",
                    target_authority: &BTreeMap::new(),
                    result_effects: &BTreeSet::new(),
                    canonical_request_digest: digest,
                    answer_digest: None,
                },
            )
            .expect("action binding resolves")
        };

        let single_act = resolve_action(&base_action);
        let staff_act = resolve_action(&staff_action);
        let partner_act = resolve_action(&partner_action);
        assert_eq!(single_act.principal_reference, single.principal_reference);
        assert_eq!(staff_act.principal_reference, staff.principal_reference);
        assert_ne!(
            staff_act.principal_reference,
            partner_act.principal_reference
        );
        assert_ne!(staff_act.request_reference, partner_act.request_reference);
        assert_ne!(staff_act.request_reference, single_act.request_reference);
    }
}
