//! Fail-closed native Evidence audit through the platform audit writer.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions, TryLockError},
    io::{BufRead, BufReader, Error as IoError, ErrorKind, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_platform_audit::{
    AuditDestination, AuditEntry, AuditError, AuditKeyHasher, AuditPhase as EntryPhase,
    AuditProfile, AuditSegments, AuditUnavailable, AuditWriter, AuthorizationAuditEvent,
    AuthorizationOutcome, CallContextAudit, StoredAuditEntry,
};
use registry_platform_crypto::canonicalize_json;
use registry_platform_httpsec::TraceId;
use registry_platform_oidc::{call_context::VerifiedCallContext, ActorKind};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::config::{AssuranceProfile, MAXIMUM_HOLDER_BOUND_BATCH_SIZE};
use crate::model::EVIDENCE_REQUEST_BATCH_MAX_ITEMS;

/// Envelope schema of an authorized-material event.
pub const AUDIT_SCHEMA: &str = "registry.evidence.audit/v3";
/// The retained authorized-material schema accepted by local inspection.
const LEGACY_AUDIT_SCHEMA: &str = "registry.evidence.audit/v2";
/// Envelope schema of a request-batch event.
pub const REQUEST_BATCH_AUDIT_SCHEMA: &str = "registry.evidence.audit.request-batch/v3";
/// The retained request-batch schema accepted by local inspection.
const LEGACY_REQUEST_BATCH_AUDIT_SCHEMA: &str = "registry.evidence.audit.request-batch/v2";
/// Envelope schema of an authenticated authorization refusal.
pub const AUTHORIZATION_REFUSAL_AUDIT_SCHEMA: &str =
    "registry.evidence.audit.authorization-refusal/v2";
/// Envelope schema of an `evidence authority activate` request or response.
pub const ACTIVATION_AUDIT_SCHEMA: &str = "evidence-activation-audit/v1";
const ACTIVATION_EVENT: &str = "evidence.authority-activation";
/// Keyed-reference domain of the operator who made or approved a change.
pub(crate) const STATUS_OPERATOR_REFERENCE_DOMAIN: &str = "evidence-status-operator-reference-v1";
/// Keyed-reference domain of an operator change's case reference.
pub(crate) const STATUS_CASE_REFERENCE_DOMAIN: &str = "evidence-status-case-reference-v1";
/// The one scope of every status keyed reference, so an operator who holds
/// the audit key matches one entry's or one operator's records across
/// changes.
pub(crate) const STATUS_REFERENCE_SCOPE: &str = "credential-status";
/// Envelope schema of one unauthenticated public certificate check.
pub const PUBLIC_CHECK_AUDIT_SCHEMA: &str = "registry.evidence.audit.public-check/v1";
/// Envelope schema of one credential status record
/// (`status-audit-event.schema.yaml`).
pub const STATUS_AUDIT_SCHEMA: &str = "registry.evidence.audit.status/v1";
/// Envelope schema of one reconciliation run record
/// (`status-reconciliation-run-audit-event.schema.yaml`).
pub const STATUS_RUN_AUDIT_SCHEMA: &str = "registry.evidence.audit.status-reconciliation-run/v1";
/// The closed reasons a reconciliation run counts a record as ignored.
pub const STATUS_RUN_IGNORED_REASONS: [&str; 5] = [
    "selector-missing",
    "selector-invalid",
    "status-missing",
    "status-unmapped",
    "unmatched",
];
/// The one reason every public-check record carries: the active authority's
/// `publicCheck` activation, not a caller's grant, admitted the check.
const PUBLIC_CHECK_AUDIT_REASON: &str = "public-check.activated";

/// How one audited activation ended, written in its `response` entry.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActivationOutcome {
    /// The activation committed as the active authority.
    Applied,
    /// Validation refused the activation; nothing changed.
    Refused,
    /// The commit failed before replacing authority state.
    Failed,
    /// Commit durability could not be established; authority may have changed.
    Unfinished,
}

/// What one activation asked for. Operator records share the platform
/// envelope but are not Evidence requests.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ActivationRequestRecord {
    pub activation_id: String,
    pub package_digest: String,
    pub authority_revision: String,
    pub authority_digest: String,
    pub operator_reference_hash: Option<String>,
}

impl ActivationRequestRecord {
    fn validate(&self) -> Result<(), EvidenceAuditError> {
        if self.activation_id.parse::<ulid::Ulid>().is_err()
            || !registry_platform_config::is_sha256_label(&self.package_digest)
            || !registry_platform_config::is_sha256_label(&self.authority_revision)
            || !registry_platform_config::is_sha256_label(&self.authority_digest)
            || self.operator_reference_hash.as_ref().is_some_and(|hash| {
                hash.strip_prefix("hmac-sha256:").is_none_or(|digest| {
                    digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            })
        {
            return Err(EvidenceAuditError::InvalidEvent);
        }
        Ok(())
    }
}

const AUTHORIZATION_REFUSAL_ERROR_CATEGORY: &str = "not-authorized";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditPhase {
    AccessAttempt,
    DisclosureRelease,
    Denial,
    TransientFailure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditDecision {
    Authorized,
    Released,
    NoMatch,
    Ambiguous,
    Unresolved,
    FactMissing,
    DependencyFailure,
    EvaluationFailure,
    SigningFailure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthorizationRefusalAuditDecision {
    NotAuthorized,
}

mod audit_actor_kind {
    use registry_platform_oidc::ActorKind;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum Spelling {
        Human,
        Agent,
        Service,
        Unspecified,
    }

    pub(super) fn serialize<S: Serializer>(
        kind: &Option<ActorKind>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        kind.map_or("unspecified", ActorKind::as_str)
            .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<ActorKind>, D::Error> {
        Ok(match Spelling::deserialize(deserializer)? {
            Spelling::Human => Some(ActorKind::Human),
            Spelling::Agent => Some(ActorKind::Agent),
            Spelling::Service => Some(ActorKind::Service),
            Spelling::Unspecified => None,
        })
    }
}

/// Minimal native audit event for an authenticated authorization refusal.
///
/// This is deliberately a distinct closed shape from [`EvidenceAuditEvent`]:
/// authorization has not resolved an authority, requirement, subjects, source,
/// or response protection that could be recorded safely.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceAuthorizationRefusalAuditEvent {
    pub assurance_profile: AssuranceProfile,
    pub event_id: String,
    pub occurred_at: String,
    pub operation: String,
    pub phase: AuditPhase,
    pub bundle_revision: String,
    pub requester_pseudonym: String,
    #[serde(with = "audit_actor_kind")]
    pub actor_kind: Option<ActorKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_pseudonym: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_pseudonym: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_pseudonym: Option<String>,
    pub decision: AuthorizationRefusalAuditDecision,
    pub safe_error_category: String,
    pub reason: String,
    pub duration_milliseconds: u64,
}

impl EvidenceAuthorizationRefusalAuditEvent {
    pub fn new(
        assurance_profile: AssuranceProfile,
        operation: String,
        bundle_revision: String,
        requester_pseudonym: String,
        duration_milliseconds: u64,
    ) -> Self {
        Self {
            assurance_profile,
            event_id: format!("urn:ulid:{}", ulid::Ulid::generate()),
            occurred_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            operation,
            phase: AuditPhase::Denial,
            bundle_revision,
            requester_pseudonym,
            actor_kind: Some(ActorKind::Service),
            client_pseudonym: None,
            grant_pseudonym: None,
            actor_pseudonym: None,
            decision: AuthorizationRefusalAuditDecision::NotAuthorized,
            safe_error_category: AUTHORIZATION_REFUSAL_ERROR_CATEGORY.to_owned(),
            reason: "authorization.profile".to_owned(),
            duration_milliseconds,
        }
    }

    pub fn validate_phase_fields(&self) -> Result<(), EvidenceAuditError> {
        if self.phase != AuditPhase::Denial
            || self.decision != AuthorizationRefusalAuditDecision::NotAuthorized
            || !valid_uri(&self.event_id)
            || chrono::DateTime::parse_from_rfc3339(&self.occurred_at).is_err()
            || !(16..=128).contains(&self.operation.len())
            || !valid_revision(&self.bundle_revision)
            || !valid_pseudonym(&self.requester_pseudonym)
            || self
                .client_pseudonym
                .as_ref()
                .is_some_and(|value| !valid_pseudonym(value))
            || self
                .grant_pseudonym
                .as_ref()
                .is_some_and(|value| !valid_pseudonym(value))
            || self
                .actor_pseudonym
                .as_ref()
                .is_some_and(|value| !valid_pseudonym(value))
            || self.safe_error_category != AUTHORIZATION_REFUSAL_ERROR_CATEGORY
            || !valid_purpose(&self.reason, 128)
            || self.duration_milliseconds > 86_400_000
        {
            return Err(EvidenceAuditError::InvalidEvent);
        }
        if let Some(client) = &self.client_pseudonym {
            AuthorizationAuditEvent::denied_without_purpose(
                self.actor_kind.map_or("unspecified", ActorKind::as_str),
                self.requester_pseudonym.clone(),
                client.clone(),
                self.grant_pseudonym.clone(),
                None,
                self.operation.clone(),
                self.reason.clone(),
            )
            .map_err(|_| EvidenceAuditError::InvalidEvent)?;
        }
        Ok(())
    }
}

/// Closed non-secret response-protection mode resolved with authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseProtection {
    Signed,
    Unsigned,
    SdJwtVc,
}

impl ResponseProtection {
    /// Report whether release under this mode is cryptographically protected
    /// and therefore records the signing key identifier.
    pub fn is_signed(self) -> bool {
        matches!(self, Self::Signed | Self::SdJwtVc)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthorityKind {
    Statutory,
    Organizational,
    Consent,
    Delegated,
    ExplicitRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditAuthority {
    pub kind: AuthorityKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_pseudonym: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approver_pseudonym: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditSubject {
    pub role: String,
    #[serde(rename = "lookup")]
    pub selector_profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector_bundle_pseudonym: Option<String>,
}

/// The finite host-owned aggregate budget applied to one source acquisition.
///
/// This is a distinct audit type rather than the runtime configuration type:
/// the durable record carries the effective non-secret bounds, not an
/// operator-authored document or a new configuration surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceExecutionBounds {
    pub maximum_data_operations: u64,
    #[serde(rename = "acquisitionDeadlineMilliseconds")]
    pub deadline_milliseconds: u64,
    pub maximum_response_bytes: u64,
}

impl EvidenceExecutionBounds {
    fn is_valid(self) -> bool {
        self.maximum_data_operations > 0
            && self.deadline_milliseconds > 0
            && self.maximum_response_bytes > 0
    }
}

// A present bound object cannot collapse to absence: the schema forbids
// explicit null on both current and retained entry shapes.
fn deserialize_execution_bounds<'de, D>(
    deserializer: D,
) -> Result<Option<EvidenceExecutionBounds>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    EvidenceExecutionBounds::deserialize(deserializer).map(Some)
}

fn deserialize_trace_id<'de, D>(deserializer: D) -> Result<Option<TraceId>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    TraceId::deserialize(deserializer).map(Some)
}

// The shared projection treats null optional members as absent. Evidence
// requires omission, both for the context and for its optional members.
fn deserialize_call_context<'de, D>(deserializer: D) -> Result<Option<CallContextAudit>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let fields = serde_json::Map::deserialize(deserializer)?;
    if fields.values().any(serde_json::Value::is_null) {
        return Err(serde::de::Error::custom("null call context member"));
    }
    if fields.get("runAttempt").is_some_and(|attempt| attempt == 0) {
        return Err(serde::de::Error::custom("invalid call context run attempt"));
    }
    CallContextAudit::deserialize(serde_json::Value::Object(fields))
        .map(Some)
        .map_err(serde::de::Error::custom)
}

fn valid_access_fields(
    current_access: bool,
    bounds: Option<EvidenceExecutionBounds>,
    context: Option<&CallContextAudit>,
) -> bool {
    if !current_access {
        return bounds.is_none() && context.is_none();
    }
    bounds.is_some_and(EvidenceExecutionBounds::is_valid)
        && context.is_none_or(|context| {
            context
                .clone()
                .try_map_pseudonyms(|value| {
                    valid_pseudonym(value).then(|| value.to_owned()).ok_or(())
                })
                .is_ok()
        })
}

/// The closed phase vocabulary of one multi-subject request-batch operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceRequestBatchAuditPhase {
    AccessAttempt,
    DisclosureRelease,
    TerminalFailure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceRequestBatchAuditDecision {
    Authorized,
    Released,
    Aborted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceRequestBatchAuditOutcomeKind {
    Evidence,
    EvidenceNotAvailable,
}

/// One group of items whose selectors a single physical source call carries
/// under one identical authority decision.
///
/// Sequential execution emits one index and one group per call. A source that
/// accepts a native batch can group equal pseudonymous subject sets without
/// repeating them, while the ordered index partition preserves accountability
/// for every logical item without recording any selector or source value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceRequestBatchAuditItemGroup {
    pub item_indices: Vec<u8>,
    pub authority: AuditAuthority,
    pub subjects: Vec<AuditSubject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceRequestBatchAuditOutcome {
    pub item_index: u8,
    pub outcome: EvidenceRequestBatchAuditOutcomeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
}

/// Batch-native audit event. It deliberately does not reuse
/// [`EvidenceAuditEvent`]: the singular shape associates one subject set with
/// one access, while this shape has an explicit item-to-subject grouping and
/// exactly one terminal event for the outer operation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceRequestBatchAuditEvent {
    pub assurance_profile: AssuranceProfile,
    pub event_id: String,
    pub occurred_at: String,
    pub operation: String,
    pub phase: EvidenceRequestBatchAuditPhase,
    pub requirement: String,
    pub bundle_revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_grant_digest: Option<String>,
    pub purpose: String,
    pub requester_pseudonym: String,
    #[serde(with = "audit_actor_kind")]
    pub actor_kind: Option<ActorKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_pseudonym: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_pseudonym: Option<String>,
    pub response_protection: ResponseProtection,
    pub decision: EvidenceRequestBatchAuditDecision,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_execution_bounds"
    )]
    pub execution_bounds: Option<EvidenceExecutionBounds>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_call_context"
    )]
    pub call_context: Option<CallContextAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_indices: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_groups: Option<Vec<EvidenceRequestBatchAuditItemGroup>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disclosed_concepts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcomes: Option<Vec<EvidenceRequestBatchAuditOutcome>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safe_error_category: Option<String>,
    pub duration_milliseconds: u64,
}

impl EvidenceRequestBatchAuditEvent {
    #[must_use]
    pub fn with_authority_revision(
        mut self,
        revision: Option<String>,
        effective_digest: Option<String>,
    ) -> Self {
        self.authority_revision = revision;
        self.effective_grant_digest = effective_digest;
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        assurance_profile: AssuranceProfile,
        operation: String,
        phase: EvidenceRequestBatchAuditPhase,
        requirement: String,
        bundle_revision: String,
        purpose: String,
        requester_pseudonym: String,
        decision: EvidenceRequestBatchAuditDecision,
        duration_milliseconds: u64,
    ) -> Self {
        Self {
            assurance_profile,
            event_id: format!("urn:ulid:{}", ulid::Ulid::generate()),
            occurred_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            operation,
            phase,
            requirement,
            bundle_revision,
            authority_revision: None,
            effective_grant_digest: None,
            purpose,
            requester_pseudonym,
            actor_kind: Some(ActorKind::Service),
            client_pseudonym: None,
            actor_pseudonym: None,
            response_protection: ResponseProtection::Signed,
            decision,
            reason: "authorization.allowed".to_owned(),
            source_id: None,
            adapter_id: None,
            execution_bounds: None,
            call_context: None,
            item_indices: None,
            item_groups: None,
            disclosed_concepts: None,
            signing_key_id: None,
            outcomes: None,
            safe_error_category: None,
            duration_milliseconds,
        }
    }

    pub fn validate_phase_fields(&self) -> Result<(), EvidenceAuditError> {
        self.validate_phase_fields_for_schema(false)
    }

    fn validate_legacy_phase_fields(&self) -> Result<(), EvidenceAuditError> {
        self.validate_phase_fields_for_schema(true)
    }

    fn validate_phase_fields_for_schema(&self, legacy: bool) -> Result<(), EvidenceAuditError> {
        if self.authority_revision.is_some() != self.effective_grant_digest.is_some()
            || self
                .authority_revision
                .as_ref()
                .is_some_and(|revision| !registry_platform_config::is_sha256_label(revision))
            || self
                .effective_grant_digest
                .as_ref()
                .is_some_and(|digest| !registry_platform_config::is_sha256_label(digest))
        {
            return Err(EvidenceAuditError::InvalidEvent);
        }

        let common_valid = valid_uri(&self.event_id)
            && chrono::DateTime::parse_from_rfc3339(&self.occurred_at).is_ok()
            && (16..=128).contains(&self.operation.len())
            && valid_uri(&self.requirement)
            && valid_revision(&self.bundle_revision)
            && valid_purpose(&self.purpose, 128)
            && valid_pseudonym(&self.requester_pseudonym)
            && self
                .client_pseudonym
                .as_ref()
                .is_none_or(|value| valid_pseudonym(value))
            && self
                .actor_pseudonym
                .as_ref()
                .is_none_or(|value| valid_pseudonym(value))
            && self.response_protection == ResponseProtection::Signed
            && valid_access_fields(
                !legacy && self.phase == EvidenceRequestBatchAuditPhase::AccessAttempt,
                self.execution_bounds,
                self.call_context.as_ref(),
            )
            && valid_purpose(&self.reason, 128)
            && self.duration_milliseconds <= 86_400_000;
        if !common_valid {
            return Err(EvidenceAuditError::InvalidEvent);
        }

        let valid_access = || {
            let Some(item_indices) = self.item_indices.as_ref() else {
                return false;
            };
            let Some(item_groups) = self.item_groups.as_ref() else {
                return false;
            };
            valid_batch_item_indices(item_indices)
                && valid_batch_item_groups(item_groups, item_indices)
                && self
                    .source_id
                    .as_ref()
                    .is_some_and(|value| valid_local_name(value, 128))
                && self
                    .adapter_id
                    .as_ref()
                    .is_some_and(|value| valid_local_name(value, 128))
                && self.disclosed_concepts.is_none()
                && self.signing_key_id.is_none()
                && self.outcomes.is_none()
                && self.safe_error_category.is_none()
        };
        let valid_release = || {
            self.source_id.is_none()
                && self.adapter_id.is_none()
                && self.item_indices.is_none()
                && self.item_groups.as_ref().is_some_and(|groups| {
                    self.outcomes.as_ref().is_some_and(|outcomes| {
                        let expected = (0..outcomes.len())
                            .map(|index| u8::try_from(index).unwrap_or(u8::MAX))
                            .collect::<Vec<_>>();
                        valid_batch_item_groups(groups, &expected)
                    })
                })
                && self.safe_error_category.is_none()
                && self.disclosed_concepts.as_ref().is_some_and(|concepts| {
                    concepts.len() <= 16
                        && concepts.iter().all(|concept| valid_uri(concept))
                        && concepts.iter().collect::<BTreeSet<_>>().len() == concepts.len()
                })
                && self.outcomes.as_ref().is_some_and(|outcomes| {
                    let signed_any = outcomes.iter().any(|outcome| {
                        outcome.outcome == EvidenceRequestBatchAuditOutcomeKind::Evidence
                    });
                    valid_batch_outcomes(outcomes)
                        && self.signing_key_id.is_some() == signed_any
                        && self.signing_key_id.as_ref().is_none_or(|value| {
                            !value.is_empty()
                                && value.len() <= 256
                                && !value.chars().any(char::is_control)
                        })
                })
        };
        let valid_abort = || {
            self.source_id.is_none()
                && self.adapter_id.is_none()
                && self.item_indices.is_none()
                && self.item_groups.is_none()
                && self.disclosed_concepts.is_none()
                && self.signing_key_id.is_none()
                && self.outcomes.is_none()
                && self
                    .safe_error_category
                    .as_ref()
                    .is_some_and(|value| valid_local_name(value, 128))
        };

        let phase_valid = match (self.phase, self.decision) {
            (
                EvidenceRequestBatchAuditPhase::AccessAttempt,
                EvidenceRequestBatchAuditDecision::Authorized,
            ) => valid_access(),
            (
                EvidenceRequestBatchAuditPhase::DisclosureRelease,
                EvidenceRequestBatchAuditDecision::Released,
            ) => valid_release(),
            (
                EvidenceRequestBatchAuditPhase::TerminalFailure,
                EvidenceRequestBatchAuditDecision::Aborted,
            ) => valid_abort(),
            _ => false,
        };
        phase_valid
            .then_some(())
            .ok_or(EvidenceAuditError::InvalidEvent)
    }
}

fn valid_batch_item_indices(indices: &[u8]) -> bool {
    !indices.is_empty()
        && indices.len() <= EVIDENCE_REQUEST_BATCH_MAX_ITEMS
        && indices
            .iter()
            .all(|index| usize::from(*index) < EVIDENCE_REQUEST_BATCH_MAX_ITEMS)
        && indices.windows(2).all(|pair| pair[0] < pair[1])
}

fn valid_batch_item_groups(
    groups: &[EvidenceRequestBatchAuditItemGroup],
    item_indices: &[u8],
) -> bool {
    if groups.is_empty() || groups.len() > item_indices.len() {
        return false;
    }
    let mut grouped_indices = Vec::with_capacity(item_indices.len());
    let mut previous_first = None;
    for (group_index, group) in groups.iter().enumerate() {
        if !valid_batch_item_indices(&group.item_indices)
            || previous_first.is_some_and(|previous| previous >= group.item_indices[0])
            || groups[..group_index].iter().any(|previous| {
                previous.authority == group.authority && previous.subjects == group.subjects
            })
            || group
                .authority
                .grant_pseudonym
                .as_ref()
                .is_some_and(|value| !valid_pseudonym(value))
            || group
                .authority
                .approver_pseudonym
                .as_ref()
                .is_some_and(|value| !valid_pseudonym(value))
            || group.subjects.is_empty()
            || group.subjects.len() > 8
            || group.subjects.iter().any(|subject| {
                !valid_local_name(&subject.role, 64)
                    || !valid_local_name(&subject.selector_profile, 128)
                    || subject
                        .selector_bundle_pseudonym
                        .as_ref()
                        .is_some_and(|value| !valid_pseudonym(value))
            })
        {
            return false;
        }
        previous_first = group.item_indices.first().copied();
        grouped_indices.extend_from_slice(&group.item_indices);
    }
    grouped_indices.sort_unstable();
    grouped_indices.windows(2).all(|pair| pair[0] != pair[1]) && grouped_indices == item_indices
}

fn valid_batch_outcomes(outcomes: &[EvidenceRequestBatchAuditOutcome]) -> bool {
    (1..=EVIDENCE_REQUEST_BATCH_MAX_ITEMS).contains(&outcomes.len())
        && outcomes.iter().enumerate().all(|(index, outcome)| {
            usize::from(outcome.item_index) == index
                && match outcome.outcome {
                    EvidenceRequestBatchAuditOutcomeKind::Evidence => {
                        outcome.evidence_id.as_ref().is_some_and(|id| valid_uri(id))
                    }
                    EvidenceRequestBatchAuditOutcomeKind::EvidenceNotAvailable => {
                        outcome.evidence_id.is_none()
                    }
                }
        })
        && outcomes
            .iter()
            .filter_map(|outcome| outcome.evidence_id.as_ref())
            .collect::<BTreeSet<_>>()
            .len()
            == outcomes
                .iter()
                .filter(|outcome| outcome.evidence_id.is_some())
                .count()
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceAuditEvent {
    pub assurance_profile: AssuranceProfile,
    pub event_id: String,
    pub occurred_at: String,
    pub operation: String,
    pub phase: AuditPhase,
    pub requirement: String,
    pub bundle_revision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_grant_digest: Option<String>,
    pub purpose: String,
    pub requester_pseudonym: String,
    #[serde(with = "audit_actor_kind")]
    pub actor_kind: Option<ActorKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_pseudonym: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_pseudonym: Option<String>,
    pub authority: AuditAuthority,
    pub subjects: Vec<AuditSubject>,
    pub response_protection: ResponseProtection,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_execution_bounds"
    )]
    pub execution_bounds: Option<EvidenceExecutionBounds>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_call_context"
    )]
    pub call_context: Option<CallContextAudit>,
    /// Effective HTTP response trace for a singular access attempt, when served.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_trace_id"
    )]
    pub trace_id: Option<TraceId>,
    /// Every source executed by a multi-stage acquisition, in execution order,
    /// recorded only on the disclosure release that closed it. Absent for the
    /// frozen one and two stage kinds, whose release shape stays byte-identical:
    /// there the scalar names the last executed stage, and an earlier stage is
    /// read from its own access-attempt event, as it always has been.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ids: Option<Vec<String>>,
    /// The adapter of each executed stage, positionally aligned with
    /// [`Self::source_ids`]. Two stages may name one adapter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter_ids: Option<Vec<String>>,
    pub decision: AuditDecision,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disclosed_concepts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    /// Every assertion one release carried, in release order, recorded only
    /// where a single release covered more than one. A release of exactly one
    /// assertion leaves this unset and names that assertion in
    /// [`Self::evidence_id`], so the shape every existing release already had
    /// stays byte-identical.
    ///
    /// A batch is named here rather than in one event per member because the
    /// release gate writes one terminal event per operation: N events would
    /// either be N operations, losing the fact that one request released them,
    /// or N terminal events for one operation, which no reader could tell apart
    /// from a duplicated release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safe_error_category: Option<String>,
    pub duration_milliseconds: u64,
}

impl EvidenceAuditEvent {
    #[must_use]
    pub fn with_authority_revision(
        mut self,
        revision: Option<String>,
        effective_digest: Option<String>,
    ) -> Self {
        self.authority_revision = revision;
        self.effective_grant_digest = effective_digest;
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        assurance_profile: AssuranceProfile,
        operation: String,
        phase: AuditPhase,
        requirement: String,
        bundle_revision: String,
        purpose: String,
        requester_pseudonym: String,
        authority: AuditAuthority,
        subjects: Vec<AuditSubject>,
        response_protection: ResponseProtection,
        decision: AuditDecision,
        duration_milliseconds: u64,
    ) -> Self {
        Self {
            assurance_profile,
            event_id: format!("urn:ulid:{}", ulid::Ulid::generate()),
            occurred_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            operation,
            phase,
            requirement,
            bundle_revision,
            authority_revision: None,
            effective_grant_digest: None,
            purpose,
            requester_pseudonym,
            actor_kind: Some(ActorKind::Service),
            client_pseudonym: None,
            actor_pseudonym: None,
            authority,
            subjects,
            response_protection,
            source_id: None,
            adapter_id: None,
            execution_bounds: None,
            call_context: None,
            trace_id: None,
            source_ids: None,
            adapter_ids: None,
            decision,
            reason: "authorization.allowed".to_owned(),
            disclosed_concepts: None,
            evidence_id: None,
            evidence_ids: None,
            signing_key_id: None,
            safe_error_category: None,
            duration_milliseconds,
        }
    }

    pub fn validate_phase_fields(&self) -> Result<(), EvidenceAuditError> {
        self.validate_phase_fields_for_schema(false)
    }

    fn validate_legacy_phase_fields(&self) -> Result<(), EvidenceAuditError> {
        self.validate_phase_fields_for_schema(true)
    }

    fn validate_phase_fields_for_schema(&self, legacy: bool) -> Result<(), EvidenceAuditError> {
        if self.authority_revision.is_some() != self.effective_grant_digest.is_some()
            || self
                .authority_revision
                .as_ref()
                .is_some_and(|revision| !registry_platform_config::is_sha256_label(revision))
            || self
                .effective_grant_digest
                .as_ref()
                .is_some_and(|digest| !registry_platform_config::is_sha256_label(digest))
        {
            return Err(EvidenceAuditError::InvalidEvent);
        }

        let any_release_field = self.disclosed_concepts.is_some()
            || self.evidence_id.is_some()
            || self.evidence_ids.is_some();
        // A release names what it released exactly once: the scalar for the one
        // assertion, or the array for the set a batch carried. Both together
        // would let a reader count one release twice, and neither would leave a
        // release that names nothing.
        let names_the_released_set = self.evidence_id.is_some() ^ self.evidence_ids.is_some();
        let all_release_fields = self.disclosed_concepts.is_some() && names_the_released_set;
        if (self.phase == AuditPhase::DisclosureRelease && !all_release_fields)
            || (self.phase != AuditPhase::DisclosureRelease && any_release_field)
        {
            return Err(EvidenceAuditError::InvalidEvent);
        }
        // A signing key identity exists exactly for cryptographically
        // protected disclosure release.
        let signing_key_required =
            self.phase == AuditPhase::DisclosureRelease && self.response_protection.is_signed();
        if self.signing_key_id.is_some() != signing_key_required {
            return Err(EvidenceAuditError::InvalidEvent);
        }
        let phase_decision_is_native = matches!(
            (self.phase, self.decision),
            (AuditPhase::AccessAttempt, AuditDecision::Authorized)
                | (AuditPhase::DisclosureRelease, AuditDecision::Released)
                | (
                    AuditPhase::Denial,
                    AuditDecision::NoMatch
                        | AuditDecision::Ambiguous
                        | AuditDecision::Unresolved
                        | AuditDecision::FactMissing
                )
                | (
                    AuditPhase::TransientFailure,
                    AuditDecision::DependencyFailure
                        | AuditDecision::EvaluationFailure
                        | AuditDecision::SigningFailure
                )
        );
        // Stage arrays exist exactly for a disclosure release that closed a
        // multi-stage acquisition: one search and two to four members. They
        // are ordered, positionally aligned, and end at the stage the scalars
        // already name, so a reader of the scalars alone is never misled.
        let stage_arrays_are_valid = match (self.source_ids.as_ref(), self.adapter_ids.as_ref()) {
            (None, None) => true,
            (Some(source_ids), Some(adapter_ids)) => {
                self.phase == AuditPhase::DisclosureRelease
                    && (3..=5).contains(&source_ids.len())
                    && adapter_ids.len() == source_ids.len()
                    && source_ids.iter().all(|value| valid_local_name(value, 128))
                    && adapter_ids.iter().all(|value| valid_local_name(value, 128))
                    && source_ids.iter().collect::<BTreeSet<_>>().len() == source_ids.len()
                    && self.source_id.as_deref() == source_ids.last().map(String::as_str)
                    && self.adapter_id.as_deref() == adapter_ids.last().map(String::as_str)
            }
            _ => false,
        };
        // A released set exists exactly for a release that carried more than one
        // assertion, and stays within the ceiling the bundle's holder-bound
        // batch size is bounded by, so an audit reader never faces an unbounded
        // list.
        let evidence_ids_are_valid = self.evidence_ids.as_ref().is_none_or(|evidence_ids| {
            self.phase == AuditPhase::DisclosureRelease
                && (2..=usize::from(MAXIMUM_HOLDER_BOUND_BATCH_SIZE)).contains(&evidence_ids.len())
                && evidence_ids.iter().all(|value| valid_uri(value))
                && evidence_ids.iter().collect::<BTreeSet<_>>().len() == evidence_ids.len()
        });
        let concepts_are_valid = self.disclosed_concepts.as_ref().is_none_or(|concepts| {
            concepts.len() <= 16
                && concepts.iter().all(|concept| valid_uri(concept))
                && concepts.iter().collect::<BTreeSet<_>>().len() == concepts.len()
        });
        let current_access = !legacy && self.phase == AuditPhase::AccessAttempt;
        if !phase_decision_is_native
            || !valid_uri(&self.event_id)
            || chrono::DateTime::parse_from_rfc3339(&self.occurred_at).is_err()
            || !valid_uri(&self.requirement)
            || !valid_revision(&self.bundle_revision)
            || !valid_purpose(&self.purpose, 128)
            || !valid_pseudonym(&self.requester_pseudonym)
            || self
                .client_pseudonym
                .as_ref()
                .is_some_and(|value| !valid_pseudonym(value))
            || self
                .actor_pseudonym
                .as_ref()
                .is_some_and(|value| !valid_pseudonym(value))
            || self
                .authority
                .grant_pseudonym
                .as_ref()
                .is_some_and(|value| !valid_pseudonym(value))
            || self
                .authority
                .approver_pseudonym
                .as_ref()
                .is_some_and(|value| !valid_pseudonym(value))
            || self.subjects.is_empty()
            || self.subjects.len() > 8
            || !(16..=128).contains(&self.operation.len())
            || self.subjects.iter().any(|subject| {
                !valid_local_name(&subject.role, 64)
                    || !valid_local_name(&subject.selector_profile, 128)
                    || subject
                        .selector_bundle_pseudonym
                        .as_ref()
                        .is_some_and(|value| !valid_pseudonym(value))
            })
            || self
                .source_id
                .as_ref()
                .is_some_and(|value| !valid_local_name(value, 128))
            || self
                .adapter_id
                .as_ref()
                .is_some_and(|value| !valid_local_name(value, 128))
            || !valid_access_fields(
                current_access,
                self.execution_bounds,
                self.call_context.as_ref(),
            )
            || (!current_access && self.trace_id.is_some())
            || !stage_arrays_are_valid
            || !concepts_are_valid
            || !evidence_ids_are_valid
            || self
                .evidence_id
                .as_ref()
                .is_some_and(|value| !valid_uri(value))
            || self.signing_key_id.as_ref().is_some_and(|value| {
                value.is_empty() || value.len() > 256 || value.chars().any(char::is_control)
            })
            || self
                .safe_error_category
                .as_ref()
                .is_some_and(|value| !valid_local_name(value, 128))
            || self.duration_milliseconds > 86_400_000
            || !valid_purpose(&self.reason, 128)
        {
            return Err(EvidenceAuditError::InvalidEvent);
        }
        if let Some(client) = &self.client_pseudonym {
            AuthorizationAuditEvent::new(
                self.actor_kind.map_or("unspecified", ActorKind::as_str),
                self.requester_pseudonym.clone(),
                client.clone(),
                self.authority.grant_pseudonym.clone(),
                self.authority.approver_pseudonym.clone(),
                self.purpose.clone(),
                self.operation.clone(),
                AuthorizationOutcome::Allowed,
                self.reason.clone(),
            )
            .map_err(|_| EvidenceAuditError::InvalidEvent)?;
        }
        Ok(())
    }
}

/// The closed decision vocabulary of one public certificate check.
///
/// `code-mismatch` exists only here: the caller is answered with the same
/// not-found problem as every other miss, and only the operator can tell the
/// classes apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PublicCheckAuditDecision {
    Authorized,
    Released,
    NoMatch,
    Ambiguous,
    Unresolved,
    FactMissing,
    CodeMismatch,
    DependencyFailure,
    EvaluationFailure,
}

/// Native audit event of the unauthenticated public certificate check.
///
/// This is a distinct closed shape from [`EvidenceAuditEvent`]: the route has
/// no requester, actor, client, grant, or response protection, so the record
/// names none of them. It names the activation that admitted the check, the
/// one presented subject by keyed pseudonym, the Source that was read, and how
/// the check ended.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidencePublicCheckAuditEvent {
    pub assurance_profile: AssuranceProfile,
    pub event_id: String,
    pub occurred_at: String,
    pub operation: String,
    pub phase: AuditPhase,
    pub requirement: String,
    pub bundle_revision: String,
    pub authority_revision: String,
    pub effective_grant_digest: String,
    pub purpose: String,
    pub subjects: Vec<AuditSubject>,
    pub source_id: String,
    pub adapter_id: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_execution_bounds"
    )]
    pub execution_bounds: Option<EvidenceExecutionBounds>,
    pub decision: PublicCheckAuditDecision,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disclosed_concepts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safe_error_category: Option<String>,
    pub duration_milliseconds: u64,
}

impl EvidencePublicCheckAuditEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        assurance_profile: AssuranceProfile,
        operation: String,
        phase: AuditPhase,
        requirement: String,
        bundle_revision: String,
        authority_revision: String,
        effective_grant_digest: String,
        purpose: String,
        subject: AuditSubject,
        source_id: String,
        adapter_id: String,
        decision: PublicCheckAuditDecision,
        duration_milliseconds: u64,
    ) -> Self {
        Self {
            assurance_profile,
            event_id: format!("urn:ulid:{}", ulid::Ulid::generate()),
            occurred_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            operation,
            phase,
            requirement,
            bundle_revision,
            authority_revision,
            effective_grant_digest,
            purpose,
            subjects: vec![subject],
            source_id,
            adapter_id,
            execution_bounds: None,
            decision,
            reason: PUBLIC_CHECK_AUDIT_REASON.to_owned(),
            disclosed_concepts: None,
            safe_error_category: None,
            duration_milliseconds,
        }
    }

    pub fn validate_phase_fields(&self) -> Result<(), EvidenceAuditError> {
        use PublicCheckAuditDecision as Decision;
        // Each phase has exactly one shape: bounds on the access attempt, the
        // two released concepts on the release, and a safe category on every
        // miss or failure.
        let shape_is_native = match (self.phase, self.decision) {
            (AuditPhase::AccessAttempt, Decision::Authorized) => {
                self.execution_bounds
                    .is_some_and(EvidenceExecutionBounds::is_valid)
                    && self.disclosed_concepts.is_none()
                    && self.safe_error_category.is_none()
            }
            (AuditPhase::DisclosureRelease, Decision::Released) => {
                self.execution_bounds.is_none()
                    && self.safe_error_category.is_none()
                    && self.disclosed_concepts.as_ref().is_some_and(|concepts| {
                        concepts.len() == 2
                            && concepts[0] != concepts[1]
                            && concepts.iter().all(|concept| valid_uri(concept))
                    })
            }
            (
                AuditPhase::Denial,
                Decision::NoMatch
                | Decision::Ambiguous
                | Decision::Unresolved
                | Decision::FactMissing
                | Decision::CodeMismatch,
            )
            | (
                AuditPhase::TransientFailure,
                Decision::DependencyFailure | Decision::EvaluationFailure,
            ) => {
                self.execution_bounds.is_none()
                    && self.disclosed_concepts.is_none()
                    && self
                        .safe_error_category
                        .as_ref()
                        .is_some_and(|value| valid_local_name(value, 128))
            }
            _ => false,
        };
        let subject_is_valid = match self.subjects.as_slice() {
            [subject] => {
                valid_local_name(&subject.role, 64)
                    && valid_local_name(&subject.selector_profile, 128)
                    && subject
                        .selector_bundle_pseudonym
                        .as_ref()
                        .is_some_and(|value| valid_pseudonym(value))
            }
            _ => false,
        };
        if !shape_is_native
            || !subject_is_valid
            || !valid_uri(&self.event_id)
            || chrono::DateTime::parse_from_rfc3339(&self.occurred_at).is_err()
            || !(16..=128).contains(&self.operation.len())
            || !valid_uri(&self.requirement)
            || !valid_revision(&self.bundle_revision)
            || !valid_revision(&self.authority_revision)
            || !valid_revision(&self.effective_grant_digest)
            || !valid_purpose(&self.purpose, 128)
            || !valid_local_name(&self.source_id, 128)
            || !valid_local_name(&self.adapter_id, 128)
            || self.reason != PUBLIC_CHECK_AUDIT_REASON
            || self.duration_milliseconds > 86_400_000
        {
            return Err(EvidenceAuditError::InvalidEvent);
        }
        Ok(())
    }
}

fn valid_uri(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && url::Url::parse(value).is_ok()
}

fn valid_revision(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

fn valid_purpose(value: &str, maximum: usize) -> bool {
    let mut bytes = value.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && value.len() <= maximum
        && bytes.all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b':' | b'-')
        })
}

fn valid_local_name(value: &str, maximum: usize) -> bool {
    let mut bytes = value.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && value.len() <= maximum
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

fn valid_pseudonym(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("hmac-sha256:v") else {
        return false;
    };
    let Some((version, digest)) = rest.split_once(':') else {
        return false;
    };
    !version.is_empty()
        && !version.starts_with('0')
        && version.bytes().all(|byte| byte.is_ascii_digit())
        && digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// What a credential status record describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatusAuditEvent {
    Transition,
}

/// What asked for a status change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatusAuditCause {
    Hook,
    Operator,
    Reconciliation,
}

/// A status as the audit names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatusAuditStatus {
    Valid,
    Suspended,
    Revoked,
}

/// How a status request ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatusAuditOutcome {
    Applied,
    Unchanged,
    Stale,
    RefusedTerminal,
    RefusedUnauthorized,
}

/// One credential status record, written before the change it describes
/// commits. It names the entry only by a keyed reference, and carries no
/// selector value, record identifier, holder key or list position.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceStatusAuditRecord {
    pub assurance_profile: AssuranceProfile,
    pub event_id: String,
    pub occurred_at: String,
    pub event: StatusAuditEvent,
    pub entry_reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<StatusAuditCause>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<StatusAuditStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<StatusAuditStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_version: Option<u32>,
    pub outcome: StatusAuditOutcome,
}

impl EvidenceStatusAuditRecord {
    /// A transition record with a fresh event id, timestamped now.
    #[must_use]
    pub fn transition(
        assurance_profile: AssuranceProfile,
        entry_reference: String,
        cause: StatusAuditCause,
        outcome: StatusAuditOutcome,
    ) -> Self {
        Self {
            assurance_profile,
            event_id: format!("urn:ulid:{}", ulid::Ulid::generate()),
            occurred_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            event: StatusAuditEvent::Transition,
            entry_reference,
            requirement: None,
            cause: Some(cause),
            from: None,
            to: None,
            reason_category: None,
            operator: None,
            source_revision: None,
            mapping_version: None,
            outcome,
        }
    }

    /// The contract's rules a typed record can still break: the reference
    /// shapes, the cause of every change, the operator reference exactly for
    /// an operator change, and positive provenance numbers.
    pub fn validate(&self) -> Result<(), EvidenceAuditError> {
        let operator_expected = self.cause == Some(StatusAuditCause::Operator);
        let valid = valid_uri(&self.event_id)
            && valid_pseudonym(&self.entry_reference)
            && self.requirement.as_deref().is_none_or(valid_uri)
            && self.cause.is_some()
            && operator_expected == self.operator.is_some()
            && self.operator.as_deref().is_none_or(valid_pseudonym)
            && self
                .reason_category
                .as_deref()
                .is_none_or(|reason| valid_local_name(reason, 64) && !reason.contains(['.', '_']))
            && self.source_revision.is_none_or(|revision| revision > 0)
            && self
                .mapping_version
                .is_none_or(|version| (1..=2_147_483_647).contains(&version));
        if valid {
            Ok(())
        } else {
            Err(EvidenceAuditError::InvalidEvent)
        }
    }
}

/// How a reconciliation run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatusRunOutcome {
    /// The run changed what the extract called for.
    Applied,
    /// The run would have suspended more than the mapping's share of live
    /// entries, or valid entries as absent under a pseudonym key its ring
    /// lacks, and changed nothing.
    GuardStopped,
    /// The extract was refused, and nothing changed.
    Refused,
    /// The ledger or the audit failed part way; changes made before the
    /// failure stand.
    Failed,
}

/// The guard's view of one reconciliation run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatusRunGuard {
    /// The requirement's live entries when the run read the ledger.
    pub live_entries: u64,
    /// The valid entries the run would suspend.
    pub would_suspend: u64,
    pub maximum_change_percent: u32,
    /// The count an operator accepted for this run, when one was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_bound: Option<u64>,
    /// The pseudonym key versions the run's ring lacked, that valid entries
    /// it would suspend as absent are under.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub missing_pseudonym_key_versions: BTreeSet<u32>,
}

/// What one reconciliation run counted. It holds no value from the extract.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatusRunCounts {
    /// Record lines read.
    pub records_read: u64,
    /// Records that matched a live entry.
    pub matched: u64,
    /// Records that changed nothing, by closed reason
    /// ([`STATUS_RUN_IGNORED_REASONS`]).
    pub ignored: BTreeMap<String, u64>,
    /// Entries the run moved from valid to suspended.
    pub suspended: u64,
    /// Entries whose source says revoked, which the run suspends and an
    /// operator may confirm.
    pub source_says_revoked: u64,
    /// Entries whose source says revoked and that were already suspended, so
    /// the run changed nothing for them.
    pub already_suspended_source_says_revoked: u64,
    /// Suspended entries whose source says valid, which wait in the pending
    /// list for an operator.
    pub valid_for_suspended: u64,
    /// Entries whose subject has no record in the extract, other than those
    /// issued after it was published.
    pub absent: u64,
    /// Entries whose subject has no record in the extract and whose
    /// credential was issued after it was published, which the run leaves
    /// as they are.
    pub issued_after_extract: u64,
    /// Records and entries whose revision was not newer than what the
    /// ledger already reflects.
    pub stale_or_equal: u64,
}

/// One reconciliation run record, written when the run ends.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceStatusRunAuditRecord {
    pub assurance_profile: AssuranceProfile,
    pub event_id: String,
    pub occurred_at: String,
    pub cause: StatusAuditCause,
    pub requirement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extract_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extract_id: Option<String>,
    pub outcome: StatusRunOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
    pub guard: StatusRunGuard,
    pub counts: StatusRunCounts,
}

impl EvidenceStatusRunAuditRecord {
    /// The contract's rules a typed record can still break.
    pub fn validate(&self) -> Result<(), EvidenceAuditError> {
        let valid = valid_uri(&self.event_id)
            && self.cause == StatusAuditCause::Reconciliation
            && valid_uri(&self.requirement)
            && self.run_id.as_deref().is_none_or(|run| {
                run.strip_prefix("urn:uuid:")
                    .and_then(|uuid| uuid::Uuid::parse_str(uuid).ok())
                    .is_some_and(|uuid| run == format!("urn:uuid:{uuid}"))
            })
            && self.extract_digest.as_deref().is_none_or(valid_revision)
            && self.extract_id.as_deref().is_none_or(|id| {
                (1..=128).contains(&id.len())
                    && id.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    })
            })
            && (self.outcome == StatusRunOutcome::Refused) == self.refusal.is_some()
            && self
                .refusal
                .as_deref()
                .is_none_or(|reason| valid_local_name(reason, 64) && !reason.contains(['.', '_']))
            && self
                .counts
                .ignored
                .keys()
                .all(|reason| STATUS_RUN_IGNORED_REASONS.contains(&reason.as_str()));
        if valid {
            Ok(())
        } else {
            Err(EvidenceAuditError::InvalidEvent)
        }
    }
}

#[derive(Debug, Error)]
pub enum EvidenceAuditError {
    #[error("audit configuration is invalid")]
    Configuration,
    #[error("audit event is invalid")]
    InvalidEvent,
    #[error("audit initialization or read failed")]
    Audit(#[from] AuditError),
    /// The writer did not accept an entry. Every caller refuses the request
    /// that needed it with the existing service-unavailable problem.
    #[error("audit destination did not accept the entry")]
    Unavailable(#[from] AuditUnavailable),
    /// The stopped local audit files read and hold no operation, as before a
    /// local service has answered its first request. Reported apart from a
    /// read failure because it is a complete answer.
    #[error("stopped local audit retains no operation")]
    NoOperation,
    /// The last operation the stopped local audit retains is a request batch,
    /// which the minimized local view does not show. Reported apart from a
    /// read failure because the history read and is well formed.
    #[error("the last local audit operation is a request batch")]
    RequestBatchOperation,
}

/// Evidence's audit boundary: the closed native record families, their keyed
/// pseudonyms, and the one platform writer every entry goes through.
///
/// Every entry's correlation is the record's server-minted `operation`, so an
/// access attempt and the terminal event it led to share one correlation.
pub struct EvidenceAuditLog {
    writer: AuditWriter,
    key_hasher: AuditKeyHasher,
    key_version: u32,
}

impl std::fmt::Debug for EvidenceAuditLog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EvidenceAuditLog")
            .field("writer", &self.writer)
            .field("key_version", &self.key_version)
            .finish_non_exhaustive()
    }
}

impl EvidenceAuditLog {
    /// Derive the identifier key, then open the configured destination. The
    /// key is derived first, so an unusable secret never creates an audit
    /// file.
    pub async fn initialize(
        destination: AuditDestination,
        master_secret: Vec<u8>,
        key_version: u32,
        posture: registry_platform_config::Posture,
    ) -> Result<Self, EvidenceAuditError> {
        let key_hasher = identifier_key_hasher(master_secret, key_version)?;
        let writer = AuditWriter::open(destination, posture).await?;
        Ok(Self {
            writer,
            key_hasher,
            key_version,
        })
    }

    /// Wrap a writer that is already open, such as one built with
    /// [`AuditWriter::from_line_sink`] to observe or refuse writes.
    pub fn with_writer(
        writer: AuditWriter,
        master_secret: Vec<u8>,
        key_version: u32,
    ) -> Result<Self, EvidenceAuditError> {
        let key_hasher = identifier_key_hasher(master_secret, key_version)?;
        Ok(Self {
            writer,
            key_hasher,
            key_version,
        })
    }

    /// Prove everything [`Self::initialize`] proves except the writer lock,
    /// for a candidate staged beside the running writer that holds it.
    ///
    /// The hash key and key version are checked as startup checks them, and
    /// the destination is checked with [`AuditDestination::check_writable`]:
    /// the directory and file modes, write access, and a complete final entry
    /// in the active file. Nothing is appended and the running writer's lock
    /// is never taken, so a second writer is not detected here.
    pub fn preflight(
        destination: &AuditDestination,
        master_secret: Vec<u8>,
        key_version: u32,
    ) -> Result<(), EvidenceAuditError> {
        identifier_key_hasher(master_secret, key_version)?;
        destination.check_writable()?;
        Ok(())
    }

    pub fn pseudonym(
        &self,
        class: &str,
        scope: &str,
        protected_input: &[u8],
    ) -> Result<String, EvidenceAuditError> {
        if protected_input.is_empty() {
            return Err(EvidenceAuditError::InvalidEvent);
        }
        let transient = URL_SAFE_NO_PAD.encode(protected_input);
        let digest = self
            .key_hasher
            .audit_reference_hash(class, scope, &transient)
            .map_err(|_| EvidenceAuditError::InvalidEvent)?;
        self.versioned_pseudonym(&digest)
    }

    fn versioned_pseudonym(&self, digest: &str) -> Result<String, EvidenceAuditError> {
        let digest = digest
            .strip_prefix("hmac-sha256:")
            .ok_or(EvidenceAuditError::InvalidEvent)?;
        Ok(format!("hmac-sha256:v{}:{digest}", self.key_version))
    }

    pub(crate) fn call_context(
        &self,
        context: &VerifiedCallContext,
    ) -> Result<CallContextAudit, EvidenceAuditError> {
        // A direct page requires a represented party, which Evidence refuses.
        if context.function.is_none() {
            return Err(EvidenceAuditError::InvalidEvent);
        }
        let audit = context
            .to_audit(Some(&self.key_hasher))
            .map_err(|_| EvidenceAuditError::InvalidEvent)?;
        // The shared constructors already keyed the identities in their own domains.
        audit.try_map_pseudonyms(|digest| self.versioned_pseudonym(digest))
    }

    /// Key the reference to one activation, using the shared operator contract.
    pub(crate) fn activation_operator_reference(
        &self,
        activation_id: &str,
        reference: &str,
    ) -> Result<String, EvidenceAuditError> {
        self.key_hasher
            .audit_reference_hash(
                "evidence-activation-operator-reference-v1",
                activation_id,
                reference,
            )
            .map_err(|_| EvidenceAuditError::InvalidEvent)
    }

    /// Append the `request` entry of one activation, before the authority
    /// lock is taken. Refused, the activation changes nothing.
    pub(crate) async fn activation_request(
        &self,
        record: &ActivationRequestRecord,
    ) -> Result<(), EvidenceAuditError> {
        record.validate()?;
        self.write(
            ACTIVATION_AUDIT_SCHEMA,
            EntryPhase::Request,
            &record.activation_id,
            &serde_json::json!({
                "event": ACTIVATION_EVENT,
                "activationId": record.activation_id,
                "packageDigest": record.package_digest,
                "authorityRevision": record.authority_revision,
                "authorityDigest": record.authority_digest,
                "operatorReferenceHash": record.operator_reference_hash,
            }),
        )
        .await
    }

    /// Append the `response` entry of one activation, after its commit
    /// succeeded, was refused, failed, or remains unfinished. Only `applied`
    /// names a sequence established by a complete durability boundary.
    pub(crate) async fn activation_response(
        &self,
        activation_id: &str,
        outcome: ActivationOutcome,
        activation_sequence: Option<u64>,
    ) -> Result<(), EvidenceAuditError> {
        if activation_id.parse::<ulid::Ulid>().is_err()
            || !matches!(
                (outcome, activation_sequence),
                (ActivationOutcome::Applied, Some(1..))
                    | (
                        ActivationOutcome::Refused
                            | ActivationOutcome::Failed
                            | ActivationOutcome::Unfinished,
                        None
                    )
            )
        {
            return Err(EvidenceAuditError::InvalidEvent);
        }
        self.write(
            ACTIVATION_AUDIT_SCHEMA,
            EntryPhase::Response,
            activation_id,
            &serde_json::json!({
                "event": ACTIVATION_EVENT,
                "activationId": activation_id,
                "outcome": outcome,
                "activationSequence": activation_sequence,
            }),
        )
        .await
    }

    /// Append an authorized-material event. An access attempt is a `request`
    /// entry; every terminal phase is a `response` entry.
    pub async fn append(&self, event: EvidenceAuditEvent) -> Result<(), EvidenceAuditError> {
        event.validate_phase_fields()?;
        let phase = if event.phase == AuditPhase::AccessAttempt {
            EntryPhase::Request
        } else {
            EntryPhase::Response
        };
        self.write(AUDIT_SCHEMA, phase, &event.operation, &event)
            .await
    }

    /// Append an authorization refusal. It is decided before any protected
    /// I/O, so it is one `response` entry with no `request` entry before it.
    pub async fn append_authorization_refusal(
        &self,
        event: EvidenceAuthorizationRefusalAuditEvent,
    ) -> Result<(), EvidenceAuditError> {
        event.validate_phase_fields()?;
        self.write(
            AUTHORIZATION_REFUSAL_AUDIT_SCHEMA,
            EntryPhase::Response,
            &event.operation,
            &event,
        )
        .await
    }

    /// Append a request-batch event. A physical source access is a `request`
    /// entry; the terminal release or failure is a `response` entry.
    pub async fn append_request_batch(
        &self,
        event: EvidenceRequestBatchAuditEvent,
    ) -> Result<(), EvidenceAuditError> {
        event.validate_phase_fields()?;
        let phase = if event.phase == EvidenceRequestBatchAuditPhase::AccessAttempt {
            EntryPhase::Request
        } else {
            EntryPhase::Response
        };
        self.write(REQUEST_BATCH_AUDIT_SCHEMA, phase, &event.operation, &event)
            .await
    }

    pub(crate) async fn append_request_batch_access(
        &self,
        event: EvidenceRequestBatchAuditEvent,
        trace_id: Option<TraceId>,
    ) -> Result<(), EvidenceAuditError> {
        if event.phase != EvidenceRequestBatchAuditPhase::AccessAttempt {
            return Err(EvidenceAuditError::InvalidEvent);
        }
        event.validate_phase_fields()?;
        self.write_access(
            REQUEST_BATCH_AUDIT_SCHEMA,
            &event.operation,
            &event,
            trace_id,
        )
        .await
    }

    /// Append a public certificate check event. The access attempt before the
    /// Source read is a `request` entry; every terminal phase is a `response`
    /// entry.
    pub async fn append_public_check(
        &self,
        event: EvidencePublicCheckAuditEvent,
    ) -> Result<(), EvidenceAuditError> {
        event.validate_phase_fields()?;
        let phase = if event.phase == AuditPhase::AccessAttempt {
            EntryPhase::Request
        } else {
            EntryPhase::Response
        };
        self.write(PUBLIC_CHECK_AUDIT_SCHEMA, phase, &event.operation, &event)
            .await
    }

    pub(crate) async fn append_public_check_access(
        &self,
        event: EvidencePublicCheckAuditEvent,
        trace_id: Option<TraceId>,
    ) -> Result<(), EvidenceAuditError> {
        if event.phase != AuditPhase::AccessAttempt {
            return Err(EvidenceAuditError::InvalidEvent);
        }
        event.validate_phase_fields()?;
        self.write_access(
            PUBLIC_CHECK_AUDIT_SCHEMA,
            &event.operation,
            &event,
            trace_id,
        )
        .await
    }

    /// The keyed reference to one status entry: HMAC-SHA-256 under the
    /// audit pseudonymization key over the list identifier and the index,
    /// with the key version.
    pub fn status_entry_reference(
        &self,
        list_id: &str,
        idx: u32,
    ) -> Result<String, EvidenceAuditError> {
        self.pseudonym("evidence-status-entry-v1", list_id, &idx.to_be_bytes())
    }

    /// Append one credential status record. Its correlation is its own
    /// event id, so each record stands alone.
    pub async fn append_status(
        &self,
        record: &EvidenceStatusAuditRecord,
    ) -> Result<(), EvidenceAuditError> {
        record.validate()?;
        self.write(
            STATUS_AUDIT_SCHEMA,
            EntryPhase::Response,
            &record.event_id,
            record,
        )
        .await
    }

    /// Append one reconciliation run record, correlated by its own event id.
    pub async fn append_status_run(
        &self,
        record: &EvidenceStatusRunAuditRecord,
    ) -> Result<(), EvidenceAuditError> {
        record.validate()?;
        self.write(
            STATUS_RUN_AUDIT_SCHEMA,
            EntryPhase::Response,
            &record.event_id,
            record,
        )
        .await
    }

    async fn write_access<T: Serialize>(
        &self,
        schema: &str,
        operation: &str,
        event: &T,
        trace_id: Option<TraceId>,
    ) -> Result<(), EvidenceAuditError> {
        // HTTP correlation belongs only to access records. Keep the public
        // batch and public-check event types unchanged for offline callers.
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct TracedAccess<'a, T> {
            #[serde(flatten)]
            event: &'a T,
            trace_id: TraceId,
        }

        let Some(trace_id) = trace_id else {
            return self
                .write(schema, EntryPhase::Request, operation, event)
                .await;
        };
        self.write(
            schema,
            EntryPhase::Request,
            operation,
            &TracedAccess { event, trace_id },
        )
        .await
    }

    async fn write<T: Serialize>(
        &self,
        schema: &str,
        phase: EntryPhase,
        correlation: &str,
        event: &T,
    ) -> Result<(), EvidenceAuditError> {
        let record = serde_json::to_value(event).map_err(AuditError::Json)?;
        self.writer
            .append(AuditEntry::new(schema, phase, correlation, record))
            .await?;
        Ok(())
    }

    pub async fn ready(&self) -> bool {
        self.writer.ready().await
    }

    /// Durable writes performed so far, for proving that concurrent appends
    /// share them rather than each paying an `fsync`.
    #[cfg(test)]
    pub(crate) fn durable_writes(&self) -> usize {
        usize::try_from(self.writer.durable_writes()).unwrap_or(usize::MAX)
    }
}

/// The identifier hasher behind every pseudonym. Derivation is the platform
/// profile's, so pseudonyms stay byte-identical for one secret and key
/// version.
fn identifier_key_hasher(
    master_secret: Vec<u8>,
    key_version: u32,
) -> Result<AuditKeyHasher, EvidenceAuditError> {
    if key_version == 0 {
        return Err(EvidenceAuditError::Configuration);
    }
    let profile = AuditProfile::production_from_secret_bytes(Zeroizing::new(master_secret))?;
    Ok(profile.key_hasher())
}

pub const LOCAL_AUDIT_OPERATION_VIEW_SCHEMA: &str = "registry.evidence.local-audit-operation/v2";

/// Minimized verified view of one native audit operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalAuditOperationView {
    schema: &'static str,
    operation: String,
    events: Vec<LocalAuditOperationEvent>,
    /// How many other operations the retained history holds an access entry
    /// for and no terminal entry, such as a request the process stopped
    /// during. A count, never their identities, so the view stays minimized.
    unmatched_earlier_operations: usize,
    #[serde(skip)]
    assurance_profile: AssuranceProfile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum LocalAuditOperationEvent {
    Authorized(LocalAuthorizedOperationEvent),
    AuthorizationRefusal(LocalAuthorizationRefusalOperationEvent),
    PublicCheck(LocalPublicCheckOperationEvent),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LocalAuthorizedOperationEvent {
    occurred_at: String,
    phase: AuditPhase,
    decision: AuditDecision,
    requirement: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    authority_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    effective_grant_digest: Option<String>,
    purpose: String,
    requester_pseudonym: String,
    response_protection: ResponseProtection,
    #[serde(skip_serializing_if = "Option::is_none")]
    disclosed_concepts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_id: Option<String>,
    /// Carried through so a local reader sees the same released set the durable
    /// record names, and never a batch release that appears to have released
    /// nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LocalAuthorizationRefusalOperationEvent {
    occurred_at: String,
    phase: AuditPhase,
    decision: AuthorizationRefusalAuditDecision,
    requester_pseudonym: String,
    safe_error_category: String,
}

/// The minimized view of one public certificate check entry. It names the
/// definition, the Source read, and how the check ended; it carries no
/// subject, not even as a pseudonym, because a public check has no caller and
/// the presented document number is never recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LocalPublicCheckOperationEvent {
    occurred_at: String,
    phase: AuditPhase,
    decision: PublicCheckAuditDecision,
    requirement: String,
    authority_revision: String,
    effective_grant_digest: String,
    purpose: String,
    source_id: String,
    adapter_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    disclosed_concepts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    safe_error_category: Option<String>,
}

/// Largest stored line the local reader accepts, matching the writer's entry
/// bound.
const MAXIMUM_LOCAL_AUDIT_LINE_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy)]
struct LocalAuditInspectionBounds {
    maximum_segments: usize,
    maximum_records: usize,
    maximum_output_bytes: usize,
}

impl LocalAuditInspectionBounds {
    const DEFAULT: Self = Self {
        maximum_segments: 1024,
        maximum_records: 10_000,
        maximum_output_bytes: 256 * 1024,
    };
}

struct PendingPublicCheck {
    event: EvidencePublicCheckAuditEvent,
}

struct PendingLocalOperation {
    event: EvidenceAuditEvent,
    view: LocalAuditOperationEvent,
    legacy_schema: bool,
    /// Whether this entry was read from the oldest retained file.
    from_oldest_file: bool,
}

/// What a request batch's later entries must agree with: the latest entry
/// read, and the authority and subjects each item was accessed under.
struct PendingRequestBatch {
    last: EvidenceRequestBatchAuditEvent,
    items: BTreeMap<u8, (AuditAuthority, Vec<AuditSubject>)>,
    legacy_schema: bool,
}

impl PendingRequestBatch {
    /// Accept `event` as the batch's next entry if it shares the batch's
    /// context, follows the latest entry in time, and names every item under
    /// the authority and subjects it was accessed under.
    fn follow(&mut self, event: &EvidenceRequestBatchAuditEvent) -> Result<(), AuditError> {
        if (self.last.phase == EvidenceRequestBatchAuditPhase::AccessAttempt
            && event.phase == EvidenceRequestBatchAuditPhase::AccessAttempt
            && self.last.execution_bounds != event.execution_bounds)
            || !coherent_request_batch_entries(&self.last, event)
        {
            return Err(invalid_audit_data());
        }
        bind_request_batch_items(&mut self.items, event)
    }
}

/// Record the authority and subjects each item group of `event` names,
/// refusing an item already bound to different ones.
fn bind_request_batch_items(
    items: &mut BTreeMap<u8, (AuditAuthority, Vec<AuditSubject>)>,
    event: &EvidenceRequestBatchAuditEvent,
) -> Result<(), AuditError> {
    for group in event.item_groups.iter().flatten() {
        for index in &group.item_indices {
            match items.entry(*index) {
                std::collections::btree_map::Entry::Occupied(bound) => {
                    let (authority, subjects) = bound.get();
                    if *authority != group.authority || *subjects != group.subjects {
                        return Err(invalid_audit_data());
                    }
                }
                std::collections::btree_map::Entry::Vacant(unbound) => {
                    unbound.insert((group.authority.clone(), group.subjects.clone()));
                }
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct LocalAuditCollector {
    bounds: Option<LocalAuditInspectionBounds>,
    records: usize,
    /// Each open operation's access entries, one per source stage, in order.
    pending: BTreeMap<String, Vec<PendingLocalOperation>>,
    completed: BTreeSet<String>,
    /// The operation of each entry read, in order, with consecutive entries of
    /// one operation recorded once.
    operations: Vec<String>,
    /// Operations whose earlier entries retention deleted. They are neither
    /// inspectable nor the last operation.
    cut: BTreeSet<String>,
    /// Every request-batch operation read. The local view does not show one.
    request_batches: BTreeSet<String>,
    /// Request-batch operations with an access entry and no terminal entry.
    pending_request_batches: BTreeMap<String, PendingRequestBatch>,
    /// Public-check operations with an access entry and no terminal entry.
    pending_public_checks: BTreeMap<String, PendingPublicCheck>,
    /// Every public-check operation read, so one operation identifier never
    /// spans record families.
    public_checks: BTreeSet<String>,
    last_completed: Option<LocalAuditOperationView>,
    /// Whether the entries read come from the oldest retained file, where a
    /// terminal entry may follow an access entry retention deleted.
    oldest_file: bool,
}

impl LocalAuditCollector {
    fn new(bounds: LocalAuditInspectionBounds) -> Self {
        Self {
            bounds: Some(bounds),
            ..Self::default()
        }
    }

    // Only an access attempt can carry the HTTP trace. Validate it
    // before decoding the closed event and omit it from the local view.
    fn record_without_access_trace(
        mut record: serde_json::Value,
        phase: EntryPhase,
    ) -> Result<serde_json::Value, AuditError> {
        if let Some(trace) = record.as_object_mut().and_then(|r| r.remove("traceId")) {
            if phase != EntryPhase::Request {
                return Err(invalid_audit_data());
            }
            TraceId::deserialize(trace).map_err(|_| invalid_audit_data())?;
        }
        Ok(record)
    }

    fn collect(&mut self, entry: StoredAuditEntry) -> Result<(), AuditError> {
        let bounds = self.bounds.ok_or_else(invalid_audit_data)?;
        self.records = self.records.checked_add(1).ok_or_else(file_size_error)?;
        if self.records > bounds.maximum_records {
            return Err(file_size_error());
        }
        if entry.event_id.is_empty() || entry.time.is_empty() {
            return Err(invalid_audit_data());
        }
        match entry.schema.as_str() {
            AUDIT_SCHEMA => {
                let event: EvidenceAuditEvent =
                    serde_json::from_value(entry.record).map_err(|_| invalid_audit_data())?;
                let expected_phase = if event.phase == AuditPhase::AccessAttempt {
                    EntryPhase::Request
                } else {
                    EntryPhase::Response
                };
                if entry.phase != expected_phase || entry.correlation != event.operation {
                    return Err(invalid_audit_data());
                }
                self.collect_authorized(event, false)
            }
            LEGACY_AUDIT_SCHEMA => {
                let event: EvidenceAuditEvent =
                    serde_json::from_value(entry.record).map_err(|_| invalid_audit_data())?;
                let expected_phase = if event.phase == AuditPhase::AccessAttempt {
                    EntryPhase::Request
                } else {
                    EntryPhase::Response
                };
                if entry.phase != expected_phase || entry.correlation != event.operation {
                    return Err(invalid_audit_data());
                }
                self.collect_authorized(event, true)
            }
            AUTHORIZATION_REFUSAL_AUDIT_SCHEMA => {
                let event: EvidenceAuthorizationRefusalAuditEvent =
                    serde_json::from_value(entry.record).map_err(|_| invalid_audit_data())?;
                if entry.phase != EntryPhase::Response || entry.correlation != event.operation {
                    return Err(invalid_audit_data());
                }
                self.collect_authorization_refusal(event)
            }
            REQUEST_BATCH_AUDIT_SCHEMA => {
                let record = Self::record_without_access_trace(entry.record, entry.phase)?;
                let event: EvidenceRequestBatchAuditEvent =
                    serde_json::from_value(record).map_err(|_| invalid_audit_data())?;
                let expected_phase = if event.phase == EvidenceRequestBatchAuditPhase::AccessAttempt
                {
                    EntryPhase::Request
                } else {
                    EntryPhase::Response
                };
                if entry.phase != expected_phase || entry.correlation != event.operation {
                    return Err(invalid_audit_data());
                }
                self.collect_request_batch(event, false)
            }
            LEGACY_REQUEST_BATCH_AUDIT_SCHEMA => {
                let event: EvidenceRequestBatchAuditEvent =
                    serde_json::from_value(entry.record).map_err(|_| invalid_audit_data())?;
                let expected_phase = if event.phase == EvidenceRequestBatchAuditPhase::AccessAttempt
                {
                    EntryPhase::Request
                } else {
                    EntryPhase::Response
                };
                if entry.phase != expected_phase || entry.correlation != event.operation {
                    return Err(invalid_audit_data());
                }
                self.collect_request_batch(event, true)
            }
            PUBLIC_CHECK_AUDIT_SCHEMA => {
                let record = Self::record_without_access_trace(entry.record, entry.phase)?;
                let event: EvidencePublicCheckAuditEvent =
                    serde_json::from_value(record).map_err(|_| invalid_audit_data())?;
                let expected_phase = if event.phase == AuditPhase::AccessAttempt {
                    EntryPhase::Request
                } else {
                    EntryPhase::Response
                };
                if entry.phase != expected_phase || entry.correlation != event.operation {
                    return Err(invalid_audit_data());
                }
                self.collect_public_check(event)
            }
            // A status record belongs to no request operation, so the local
            // operation view checks it and shows nothing of it.
            STATUS_AUDIT_SCHEMA => {
                let record: EvidenceStatusAuditRecord =
                    serde_json::from_value(entry.record).map_err(|_| invalid_audit_data())?;
                if entry.phase != EntryPhase::Response
                    || entry.correlation != record.event_id
                    || record.validate().is_err()
                {
                    return Err(invalid_audit_data());
                }
                Ok(())
            }
            STATUS_RUN_AUDIT_SCHEMA => {
                let record: EvidenceStatusRunAuditRecord =
                    serde_json::from_value(entry.record).map_err(|_| invalid_audit_data())?;
                if entry.phase != EntryPhase::Response
                    || entry.correlation != record.event_id
                    || record.validate().is_err()
                {
                    return Err(invalid_audit_data());
                }
                Ok(())
            }
            _ => Err(invalid_audit_data()),
        }
    }

    /// Check a public-check entry and record its operation. A check writes one
    /// access entry before its Source read and at most one terminal entry, and
    /// the terminal entry must agree with the access entry on everything the
    /// check was admitted under.
    fn collect_public_check(
        &mut self,
        event: EvidencePublicCheckAuditEvent,
    ) -> Result<(), AuditError> {
        event
            .validate_phase_fields()
            .map_err(|_| invalid_audit_data())?;
        let operation = event.operation.clone();
        // One operation identifier belongs to one record family.
        if self.request_batches.contains(&operation)
            || self.pending.contains_key(&operation)
            || (self.completed.contains(&operation) && !self.public_checks.contains(&operation))
        {
            return Err(invalid_audit_data());
        }
        self.record_operation(&operation);
        self.public_checks.insert(operation.clone());
        if event.phase == AuditPhase::AccessAttempt {
            if self.completed.contains(&operation)
                || self.pending_public_checks.contains_key(&operation)
            {
                return Err(invalid_audit_data());
            }
            self.pending_public_checks
                .insert(operation, PendingPublicCheck { event });
            return Ok(());
        }
        let Some(access) = self.pending_public_checks.remove(&operation) else {
            // As for a single request, only the oldest retained file may open
            // with a terminal entry whose access entry retention deleted.
            if !self.oldest_file || !self.completed.insert(operation.clone()) {
                return Err(invalid_audit_data());
            }
            self.cut.insert(operation);
            return Ok(());
        };
        if !coherent_public_check_pair(&access.event, &event)
            || !self.completed.insert(operation.clone())
        {
            return Err(invalid_audit_data());
        }
        self.last_completed = Some(LocalAuditOperationView {
            schema: LOCAL_AUDIT_OPERATION_VIEW_SCHEMA,
            operation,
            events: vec![
                LocalAuditOperationEvent::from(&access.event),
                LocalAuditOperationEvent::from(&event),
            ],
            unmatched_earlier_operations: 0,
            assurance_profile: event.assurance_profile,
        });
        Ok(())
    }

    /// Check a request-batch entry and record its operation. A batch is
    /// never the operation the view shows, but its entries are held to the
    /// same shape, order, and coherence as a single request's, so a batch
    /// whose entries disagree fails the read like any incoherent history.
    fn collect_request_batch(
        &mut self,
        event: EvidenceRequestBatchAuditEvent,
        legacy_schema: bool,
    ) -> Result<(), AuditError> {
        if legacy_schema {
            event.validate_legacy_phase_fields()
        } else {
            event.validate_phase_fields()
        }
        .map_err(|_| invalid_audit_data())?;
        let operation = event.operation.clone();
        // One operation identifier belongs to one record family.
        if self.pending.contains_key(&operation)
            || self.public_checks.contains(&operation)
            || (self.completed.contains(&operation) && !self.request_batches.contains(&operation))
        {
            return Err(invalid_audit_data());
        }
        self.record_operation(&operation);
        self.request_batches.insert(operation.clone());
        if event.phase == EvidenceRequestBatchAuditPhase::AccessAttempt {
            // A batch writes one access entry per physical source call, all
            // before its one terminal entry.
            if self.completed.contains(&operation) {
                return Err(invalid_audit_data());
            }
            match self.pending_request_batches.entry(operation) {
                std::collections::btree_map::Entry::Occupied(mut pending) => {
                    let pending = pending.get_mut();
                    if pending.legacy_schema != legacy_schema {
                        return Err(invalid_audit_data());
                    }
                    pending.follow(&event)?;
                    pending.last = event;
                }
                std::collections::btree_map::Entry::Vacant(unopened) => {
                    let mut items = BTreeMap::new();
                    bind_request_batch_items(&mut items, &event)?;
                    unopened.insert(PendingRequestBatch {
                        last: event,
                        items,
                        legacy_schema,
                    });
                }
            }
            return Ok(());
        }
        // A batch may end before any source call, so a terminal entry needs
        // no access entry before it, but an operation ends once.
        if let Some(mut pending) = self.pending_request_batches.remove(&operation) {
            if pending.legacy_schema != legacy_schema {
                return Err(invalid_audit_data());
            }
            pending.follow(&event)?;
        }
        if !self.completed.insert(operation) {
            return Err(invalid_audit_data());
        }
        Ok(())
    }

    fn record_operation(&mut self, operation: &str) {
        if self.operations.last().map(String::as_str) != Some(operation) {
            self.operations.push(operation.to_owned());
        }
    }

    fn collect_authorized(
        &mut self,
        event: EvidenceAuditEvent,
        legacy_schema: bool,
    ) -> Result<(), AuditError> {
        if legacy_schema {
            event.validate_legacy_phase_fields()
        } else {
            event.validate_phase_fields()
        }
        .map_err(|_| invalid_audit_data())?;
        let operation = event.operation.clone();
        if self.request_batches.contains(&operation) || self.public_checks.contains(&operation) {
            return Err(invalid_audit_data());
        }
        self.record_operation(&operation);
        let view = LocalAuditOperationEvent::from(&event);

        if event.phase == AuditPhase::AccessAttempt {
            if self.completed.contains(&operation) {
                return Err(invalid_audit_data());
            }
            let stages = self.pending.entry(operation).or_default();
            // A multi-stage acquisition writes one access entry per source
            // call; each later stage shares the operation's context.
            if let Some(previous) = stages.last() {
                if previous.legacy_schema != legacy_schema
                    || previous.event.execution_bounds != event.execution_bounds
                    || !occurred_in_order(&previous.event, &event)
                    || !same_operation_context(&previous.event, &event)
                {
                    return Err(invalid_audit_data());
                }
            }
            stages.push(PendingLocalOperation {
                event,
                view,
                legacy_schema,
                from_oldest_file: self.oldest_file,
            });
            return Ok(());
        }

        let Some(stages) = self.pending.remove(&operation) else {
            // Retention deletes whole sealed files, so the oldest retained
            // file may open with terminal entries whose access entries were
            // deleted. Such an operation is no longer inspectable and is not
            // the last operation; anywhere later, a terminal entry without
            // its access entry is corrupt.
            if !self.oldest_file || !self.completed.insert(operation.clone()) {
                return Err(invalid_audit_data());
            }
            self.cut.insert(operation);
            return Ok(());
        };
        // The terminal entry names the source of the last stage that ran.
        let last = stages.last().ok_or_else(invalid_audit_data)?;
        if last.legacy_schema != legacy_schema
            || !coherent_operation_pair(&last.event, &event)
            || !self.completed.insert(operation.clone())
        {
            return Err(invalid_audit_data());
        }
        // A release that closed a multi-stage acquisition names every stage
        // that ran. The retained stages must be the tail of that sequence;
        // a shorter tail is an operation whose first stages retention
        // deleted, which only the oldest retained file can begin inside.
        if let (Some(source_ids), Some(adapter_ids)) = (&event.source_ids, &event.adapter_ids) {
            let executed = source_ids.iter().zip(adapter_ids);
            let removed = source_ids
                .len()
                .checked_sub(stages.len())
                .ok_or_else(invalid_audit_data)?;
            let retained = stages.iter().map(|stage| {
                (
                    stage.event.source_id.as_ref(),
                    stage.event.adapter_id.as_ref(),
                )
            });
            if !executed
                .skip(removed)
                .map(|(source, adapter)| (Some(source), Some(adapter)))
                .eq(retained)
            {
                return Err(invalid_audit_data());
            }
            if removed > 0 {
                if !stages.first().is_some_and(|stage| stage.from_oldest_file) {
                    return Err(invalid_audit_data());
                }
                self.cut.insert(operation);
                return Ok(());
            }
        }
        let assurance_profile = last.event.assurance_profile;
        let mut events: Vec<_> = stages.into_iter().map(|stage| stage.view).collect();
        events.push(view);
        self.last_completed = Some(LocalAuditOperationView {
            schema: LOCAL_AUDIT_OPERATION_VIEW_SCHEMA,
            operation,
            events,
            unmatched_earlier_operations: 0,
            assurance_profile,
        });
        Ok(())
    }

    fn collect_authorization_refusal(
        &mut self,
        event: EvidenceAuthorizationRefusalAuditEvent,
    ) -> Result<(), AuditError> {
        event
            .validate_phase_fields()
            .map_err(|_| invalid_audit_data())?;
        let operation = event.operation.clone();
        if self.request_batches.contains(&operation) || self.public_checks.contains(&operation) {
            return Err(invalid_audit_data());
        }
        self.record_operation(&operation);
        if self.pending.contains_key(&operation) || !self.completed.insert(operation.clone()) {
            return Err(invalid_audit_data());
        }
        self.last_completed = Some(LocalAuditOperationView {
            schema: LOCAL_AUDIT_OPERATION_VIEW_SCHEMA,
            operation,
            events: vec![LocalAuditOperationEvent::from(&event)],
            unmatched_earlier_operations: 0,
            assurance_profile: event.assurance_profile,
        });
        Ok(())
    }

    fn finish(mut self) -> Result<LocalAuditOperationView, EvidenceAuditError> {
        let bounds = self.bounds.take().ok_or(EvidenceAuditError::InvalidEvent)?;
        let last = self
            .operations
            .iter()
            .rev()
            .find(|operation| !self.cut.contains(*operation))
            .cloned()
            .ok_or(EvidenceAuditError::NoOperation)?;
        if self.request_batches.contains(&last) {
            return Err(EvidenceAuditError::RequestBatchOperation);
        }
        // Every other operation still waiting for its terminal entry, whether
        // a single request or a batch, is reported as a count.
        let unmatched_earlier_operations = self
            .pending
            .len()
            .saturating_add(self.pending_request_batches.len())
            .saturating_add(self.pending_public_checks.len())
            .saturating_sub(usize::from(
                self.pending.contains_key(&last) || self.pending_public_checks.contains_key(&last),
            ));
        let mut view = if let Some(stages) = self.pending.remove(&last) {
            let assurance_profile = stages
                .first()
                .ok_or(EvidenceAuditError::InvalidEvent)?
                .event
                .assurance_profile;
            LocalAuditOperationView {
                schema: LOCAL_AUDIT_OPERATION_VIEW_SCHEMA,
                operation: last,
                events: stages.into_iter().map(|stage| stage.view).collect(),
                unmatched_earlier_operations: 0,
                assurance_profile,
            }
        } else if let Some(access) = self.pending_public_checks.remove(&last) {
            LocalAuditOperationView {
                schema: LOCAL_AUDIT_OPERATION_VIEW_SCHEMA,
                operation: last,
                events: vec![LocalAuditOperationEvent::from(&access.event)],
                unmatched_earlier_operations: 0,
                assurance_profile: access.event.assurance_profile,
            }
        } else {
            self.last_completed
                .take()
                .filter(|completed| completed.operation == last)
                .ok_or(EvidenceAuditError::InvalidEvent)?
        };
        view.unmatched_earlier_operations = unmatched_earlier_operations;
        let starts_with_complete_native_event =
            view.events.first().is_some_and(|event| match event {
                LocalAuditOperationEvent::Authorized(event) => {
                    event.phase == AuditPhase::AccessAttempt
                        && event.decision == AuditDecision::Authorized
                }
                LocalAuditOperationEvent::AuthorizationRefusal(event) => {
                    event.phase == AuditPhase::Denial
                        && event.decision == AuthorizationRefusalAuditDecision::NotAuthorized
                }
                LocalAuditOperationEvent::PublicCheck(event) => {
                    event.phase == AuditPhase::AccessAttempt
                        && event.decision == PublicCheckAuditDecision::Authorized
                }
            });
        if !starts_with_complete_native_event || view.assurance_profile != AssuranceProfile::Local {
            return Err(EvidenceAuditError::InvalidEvent);
        }
        let serialized = serde_json::to_value(&view).map_err(AuditError::Json)?;
        if canonicalize_json(&serialized)
            .map_err(|_| invalid_audit_data())?
            .len()
            > bounds.maximum_output_bytes
        {
            return Err(EvidenceAuditError::Configuration);
        }
        Ok(view)
    }
}

impl From<&EvidenceAuditEvent> for LocalAuditOperationEvent {
    fn from(event: &EvidenceAuditEvent) -> Self {
        Self::Authorized(LocalAuthorizedOperationEvent {
            occurred_at: event.occurred_at.clone(),
            phase: event.phase,
            decision: event.decision,
            requirement: event.requirement.clone(),
            authority_revision: event.authority_revision.clone(),
            effective_grant_digest: event.effective_grant_digest.clone(),
            purpose: event.purpose.clone(),
            requester_pseudonym: event.requester_pseudonym.clone(),
            response_protection: event.response_protection,
            disclosed_concepts: event.disclosed_concepts.clone(),
            evidence_id: event.evidence_id.clone(),
            evidence_ids: event.evidence_ids.clone(),
        })
    }
}

impl From<&EvidenceAuthorizationRefusalAuditEvent> for LocalAuditOperationEvent {
    fn from(event: &EvidenceAuthorizationRefusalAuditEvent) -> Self {
        Self::AuthorizationRefusal(LocalAuthorizationRefusalOperationEvent {
            occurred_at: event.occurred_at.clone(),
            phase: event.phase,
            decision: event.decision,
            requester_pseudonym: event.requester_pseudonym.clone(),
            safe_error_category: event.safe_error_category.clone(),
        })
    }
}

impl From<&EvidencePublicCheckAuditEvent> for LocalAuditOperationEvent {
    fn from(event: &EvidencePublicCheckAuditEvent) -> Self {
        Self::PublicCheck(LocalPublicCheckOperationEvent {
            occurred_at: event.occurred_at.clone(),
            phase: event.phase,
            decision: event.decision,
            requirement: event.requirement.clone(),
            authority_revision: event.authority_revision.clone(),
            effective_grant_digest: event.effective_grant_digest.clone(),
            purpose: event.purpose.clone(),
            source_id: event.source_id.clone(),
            adapter_id: event.adapter_id.clone(),
            disclosed_concepts: event.disclosed_concepts.clone(),
            safe_error_category: event.safe_error_category.clone(),
        })
    }
}

fn coherent_public_check_pair(
    access: &EvidencePublicCheckAuditEvent,
    terminal: &EvidencePublicCheckAuditEvent,
) -> bool {
    timestamps_in_order(&access.occurred_at, &terminal.occurred_at)
        && access.assurance_profile == terminal.assurance_profile
        && access.requirement == terminal.requirement
        && access.bundle_revision == terminal.bundle_revision
        && access.authority_revision == terminal.authority_revision
        && access.effective_grant_digest == terminal.effective_grant_digest
        && access.purpose == terminal.purpose
        && access.subjects == terminal.subjects
        && access.source_id == terminal.source_id
        && access.adapter_id == terminal.adapter_id
        && access.reason == terminal.reason
}

fn coherent_operation_pair(access: &EvidenceAuditEvent, terminal: &EvidenceAuditEvent) -> bool {
    occurred_in_order(access, terminal)
        && same_operation_context(access, terminal)
        && access.source_id == terminal.source_id
        && access.adapter_id == terminal.adapter_id
}

fn occurred_in_order(earlier: &EvidenceAuditEvent, later: &EvidenceAuditEvent) -> bool {
    timestamps_in_order(&earlier.occurred_at, &later.occurred_at)
}

fn timestamps_in_order(earlier: &str, later: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(earlier)
        .ok()
        .zip(chrono::DateTime::parse_from_rfc3339(later).ok())
        .is_some_and(|(earlier, later)| earlier <= later)
}

/// Whether `later` follows `earlier` in time and shares everything every
/// entry of one request batch carries. The source, adapter, and item fields
/// are per physical call or per phase, and are held apart by item instead.
fn coherent_request_batch_entries(
    earlier: &EvidenceRequestBatchAuditEvent,
    later: &EvidenceRequestBatchAuditEvent,
) -> bool {
    timestamps_in_order(&earlier.occurred_at, &later.occurred_at)
        && earlier.operation == later.operation
        && earlier.assurance_profile == later.assurance_profile
        && earlier.requirement == later.requirement
        && earlier.bundle_revision == later.bundle_revision
        && earlier.authority_revision == later.authority_revision
        && earlier.effective_grant_digest == later.effective_grant_digest
        && earlier.purpose == later.purpose
        && earlier.requester_pseudonym == later.requester_pseudonym
        && earlier.actor_kind == later.actor_kind
        && earlier.client_pseudonym == later.client_pseudonym
        && earlier.actor_pseudonym == later.actor_pseudonym
        && earlier.reason == later.reason
        && earlier.response_protection == later.response_protection
}

/// Everything two entries of one operation share, whichever source stage
/// each names.
fn same_operation_context(access: &EvidenceAuditEvent, terminal: &EvidenceAuditEvent) -> bool {
    access.operation == terminal.operation
        && access.assurance_profile == terminal.assurance_profile
        && access.requirement == terminal.requirement
        && access.bundle_revision == terminal.bundle_revision
        && access.authority_revision == terminal.authority_revision
        && access.effective_grant_digest == terminal.effective_grant_digest
        && access.purpose == terminal.purpose
        && access.requester_pseudonym == terminal.requester_pseudonym
        && access.actor_kind == terminal.actor_kind
        && access.client_pseudonym == terminal.client_pseudonym
        && access.actor_pseudonym == terminal.actor_pseudonym
        && access.reason == terminal.reason
        && access.authority == terminal.authority
        && access.subjects == terminal.subjects
        && access.response_protection == terminal.response_protection
}

/// Read the stopped local audit file and its retained sealed files in order,
/// and derive the last operation from the entries read.
///
/// The reader takes the writer's lock for the whole read, so it refuses while
/// an Evidence process still writes the file.
pub fn last_local_audit_operation(
    path: &Path,
) -> Result<LocalAuditOperationView, EvidenceAuditError> {
    last_local_audit_operation_with_bounds(path, LocalAuditInspectionBounds::DEFAULT)
}

fn last_local_audit_operation_with_bounds(
    path: &Path,
    bounds: LocalAuditInspectionBounds,
) -> Result<LocalAuditOperationView, EvidenceAuditError> {
    if bounds.maximum_segments == 0
        || bounds.maximum_records == 0
        || bounds.maximum_output_bytes == 0
    {
        return Err(EvidenceAuditError::Configuration);
    }
    if !path.is_absolute() {
        return Err(EvidenceAuditError::Configuration);
    }

    let segments = AuditSegments::new(path);
    let _writer_lock = lock_stopped_audit_file(&segments)?;
    let files = local_audit_files(&segments, bounds.maximum_segments)?;
    let mut collector = LocalAuditCollector::new(bounds);
    for (index, file) in files.iter().enumerate() {
        collector.oldest_file = index == 0;
        read_local_audit_file(file, &mut collector)?;
    }
    collector.finish()
}

/// The writer's lock, held by an offline reader until it is dropped.
///
/// Closing the file is not enough to release it: a child process that this
/// process is starting holds a copy of every open descriptor until it runs its
/// own program, and the lock stays held as long as any copy is open. An
/// explicit unlock releases it for every copy.
struct StoppedAuditLock(File);

impl Drop for StoppedAuditLock {
    fn drop(&mut self) {
        if let Err(error) = self.0.unlock() {
            tracing::error!(%error, "the audit reader lock was not released");
        }
    }
}

/// Take the writer's lock, refusing while a writer holds it.
fn lock_stopped_audit_file(segments: &AuditSegments) -> Result<StoppedAuditLock, AuditError> {
    let lock_path = segments.lock();
    let lock = open_local_audit_file(&lock_path)?;
    match lock.try_lock() {
        Ok(()) => Ok(StoppedAuditLock(lock)),
        Err(TryLockError::WouldBlock) => Err(AuditError::SinkLocked {
            path: lock_path.display().to_string(),
            // This lock check is not a companion-process collision; it only
            // confirms a writer still holds the file before an offline read.
            role: None,
        }),
        Err(TryLockError::Error(error)) => Err(AuditError::Io(error)),
    }
}

/// The retained sealed files in sequence order, then the active file. The
/// writer's own namespace decides what is a sealed segment, so a file another
/// stream owns is never read as this stream's history.
fn local_audit_files(
    segments: &AuditSegments,
    maximum_files: usize,
) -> Result<Vec<PathBuf>, AuditError> {
    let maximum_sealed = maximum_files.checked_sub(1).ok_or_else(file_size_error)?;
    let mut files: Vec<PathBuf> = segments
        .sealed(maximum_sealed)?
        .into_iter()
        .map(|sealed| sealed.path)
        .collect();
    files.push(segments.active().to_path_buf());
    Ok(files)
}

fn read_local_audit_file(
    path: &Path,
    collector: &mut LocalAuditCollector,
) -> Result<(), AuditError> {
    let file = open_local_audit_file(path)?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = (&mut reader)
            .take(MAXIMUM_LOCAL_AUDIT_LINE_BYTES + 1)
            .read_until(b'\n', &mut line)
            .map_err(AuditError::Io)?;
        if read == 0 {
            return Ok(());
        }
        // A line without its newline is either longer than any entry the
        // writer produces or a torn final write; neither is a whole entry.
        if line.pop() != Some(b'\n') {
            return Err(invalid_audit_data());
        }
        let entry = AuditSegments::parse_line(&line)?;
        collector.collect(entry)?;
    }
}

/// Open an audit file for reading without following a symbolic link, and
/// require a regular file.
fn open_local_audit_file(path: &Path) -> Result<File, AuditError> {
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
        .map_err(AuditError::Io)?;
    if !file.metadata().map_err(AuditError::Io)?.is_file() {
        return Err(invalid_audit_data());
    }
    Ok(file)
}

fn invalid_audit_data() -> AuditError {
    AuditError::Io(IoError::new(
        ErrorKind::InvalidData,
        "audit record is invalid",
    ))
}

fn file_size_error() -> AuditError {
    AuditError::Io(IoError::other("audit file size bound exceeded"))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
    )]
    use super::*;
    use std::{
        io::{Seek, SeekFrom, Write},
        sync::Arc,
    };

    use registry_platform_audit::FileDestination;

    fn request_batch_item_group(
        indices: Vec<u8>,
        pseudonym_digit: char,
    ) -> EvidenceRequestBatchAuditItemGroup {
        EvidenceRequestBatchAuditItemGroup {
            item_indices: indices,
            authority: AuditAuthority {
                kind: AuthorityKind::Statutory,
                grant_pseudonym: None,
                approver_pseudonym: None,
            },
            subjects: vec![AuditSubject {
                role: "subject".to_owned(),
                selector_profile: "profile-v1".to_owned(),
                selector_bundle_pseudonym: Some(format!(
                    "hmac-sha256:v1:{}",
                    pseudonym_digit.to_string().repeat(64)
                )),
            }],
        }
    }

    fn request_batch_event(
        phase: EvidenceRequestBatchAuditPhase,
        decision: EvidenceRequestBatchAuditDecision,
    ) -> EvidenceRequestBatchAuditEvent {
        let mut event = EvidenceRequestBatchAuditEvent::new(
            AssuranceProfile::EvidenceGrade,
            "operation-request-batch-audit".to_owned(),
            phase,
            "urn:example:requirement:v1".to_owned(),
            format!("sha256:{}", "0".repeat(64)),
            "casework".to_owned(),
            "hmac-sha256:v1:1111111111111111111111111111111111111111111111111111111111111111"
                .to_owned(),
            decision,
            5,
        );
        if phase == EvidenceRequestBatchAuditPhase::AccessAttempt {
            event.execution_bounds = Some(test_execution_bounds());
        }
        event
    }

    fn test_execution_bounds() -> EvidenceExecutionBounds {
        EvidenceExecutionBounds {
            maximum_data_operations: 5,
            deadline_milliseconds: 30_000,
            maximum_response_bytes: 1_048_576,
        }
    }

    #[test]
    fn execution_bounds_may_be_absent_but_never_explicitly_null() {
        let mut single =
            serde_json::to_value(event(&captured_log().0)).expect("singular event serializes");
        single
            .as_object_mut()
            .expect("event is an object")
            .remove("executionBounds");
        let absent = serde_json::from_value::<EvidenceAuditEvent>(single.clone())
            .expect("absent bounds remain representable for retained and terminal events");
        assert!(absent.execution_bounds.is_none());
        single["executionBounds"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<EvidenceAuditEvent>(single).is_err());

        let mut batch = serde_json::to_value(request_batch_event(
            EvidenceRequestBatchAuditPhase::AccessAttempt,
            EvidenceRequestBatchAuditDecision::Authorized,
        ))
        .expect("batch event serializes");
        batch
            .as_object_mut()
            .expect("event is an object")
            .remove("executionBounds");
        let absent = serde_json::from_value::<EvidenceRequestBatchAuditEvent>(batch.clone())
            .expect("absent bounds remain representable for retained and terminal events");
        assert!(absent.execution_bounds.is_none());
        batch["executionBounds"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<EvidenceRequestBatchAuditEvent>(batch).is_err());
    }

    #[test]
    fn execution_bounds_are_closed_nonzero_and_access_only() {
        let expected = EvidenceExecutionBounds {
            maximum_data_operations: 3,
            deadline_milliseconds: 45_000,
            maximum_response_bytes: 262_144,
        };

        let mut access = event(&captured_log().0);
        access.execution_bounds = Some(expected);
        access
            .validate_phase_fields()
            .expect("singular access carries the effective acquisition bounds");
        assert_eq!(
            serde_json::to_value(access.execution_bounds).expect("bounds serialize"),
            serde_json::json!({
                "maximumDataOperations": 3,
                "acquisitionDeadlineMilliseconds": 45_000,
                "maximumResponseBytes": 262_144
            })
        );

        let mut batch = request_batch_event(
            EvidenceRequestBatchAuditPhase::AccessAttempt,
            EvidenceRequestBatchAuditDecision::Authorized,
        );
        batch.source_id = Some("source-a".to_owned());
        batch.adapter_id = Some("adapter-a".to_owned());
        batch.item_indices = Some(vec![0]);
        batch.item_groups = Some(vec![request_batch_item_group(vec![0], '2')]);
        batch.execution_bounds = Some(expected);
        batch
            .validate_phase_fields()
            .expect("batch access carries the same closed bounds shape");

        for invalid in [
            EvidenceExecutionBounds {
                maximum_data_operations: 0,
                ..expected
            },
            EvidenceExecutionBounds {
                deadline_milliseconds: 0,
                ..expected
            },
            EvidenceExecutionBounds {
                maximum_response_bytes: 0,
                ..expected
            },
        ] {
            let mut invalid_access = batch.clone();
            invalid_access.execution_bounds = Some(invalid);
            assert!(matches!(
                invalid_access.validate_phase_fields(),
                Err(EvidenceAuditError::InvalidEvent)
            ));
        }

        let mut terminal = batch;
        terminal.phase = EvidenceRequestBatchAuditPhase::TerminalFailure;
        terminal.decision = EvidenceRequestBatchAuditDecision::Aborted;
        terminal.source_id = None;
        terminal.adapter_id = None;
        terminal.item_indices = None;
        terminal.item_groups = None;
        terminal.safe_error_category = Some("source-status".to_owned());
        assert!(matches!(
            terminal.validate_phase_fields(),
            Err(EvidenceAuditError::InvalidEvent)
        ));
    }

    #[test]
    fn request_batch_audit_groups_partition_items_and_terminal_shapes_are_closed() {
        let mut access = request_batch_event(
            EvidenceRequestBatchAuditPhase::AccessAttempt,
            EvidenceRequestBatchAuditDecision::Authorized,
        );
        access.source_id = Some("source-a".to_owned());
        access.adapter_id = Some("adapter-a".to_owned());
        access.item_indices = Some(vec![0, 1, 2]);
        // Equal items may be grouped even when their positions are not
        // adjacent. Groups remain ordered by their first item index.
        access.item_groups = Some(vec![
            request_batch_item_group(vec![0, 2], '2'),
            request_batch_item_group(vec![1], '3'),
        ]);
        access
            .validate_phase_fields()
            .expect("non-adjacent equal item grouping is a complete partition");

        let mut split_equivalent_groups = access.clone();
        split_equivalent_groups.item_groups = Some(vec![
            request_batch_item_group(vec![0], '2'),
            request_batch_item_group(vec![1], '3'),
            request_batch_item_group(vec![2], '2'),
        ]);
        assert!(matches!(
            split_equivalent_groups.validate_phase_fields(),
            Err(EvidenceAuditError::InvalidEvent)
        ));

        let mut release = request_batch_event(
            EvidenceRequestBatchAuditPhase::DisclosureRelease,
            EvidenceRequestBatchAuditDecision::Released,
        );
        release.item_groups = access.item_groups.clone();
        release.disclosed_concepts = Some(Vec::new());
        release.outcomes = Some(vec![
            EvidenceRequestBatchAuditOutcome {
                item_index: 0,
                outcome: EvidenceRequestBatchAuditOutcomeKind::EvidenceNotAvailable,
                evidence_id: None,
            },
            EvidenceRequestBatchAuditOutcome {
                item_index: 1,
                outcome: EvidenceRequestBatchAuditOutcomeKind::EvidenceNotAvailable,
                evidence_id: None,
            },
            EvidenceRequestBatchAuditOutcome {
                item_index: 2,
                outcome: EvidenceRequestBatchAuditOutcomeKind::EvidenceNotAvailable,
                evidence_id: None,
            },
        ]);
        release
            .validate_phase_fields()
            .expect("all-unavailable release correctly names no signing key");
        release.signing_key_id = Some("signing-key-that-was-not-used".to_owned());
        assert!(matches!(
            release.validate_phase_fields(),
            Err(EvidenceAuditError::InvalidEvent)
        ));

        let mut aborted = request_batch_event(
            EvidenceRequestBatchAuditPhase::TerminalFailure,
            EvidenceRequestBatchAuditDecision::Aborted,
        );
        aborted.safe_error_category = Some("source-status".to_owned());
        aborted
            .validate_phase_fields()
            .expect("value-free terminal failure is valid");
        aborted.item_groups = access.item_groups;
        assert!(matches!(
            aborted.validate_phase_fields(),
            Err(EvidenceAuditError::InvalidEvent)
        ));
    }

    #[test]
    fn request_batch_audit_contract_schema_accepts_every_phase_and_rejects_mixed_shapes() {
        let validator = audit_validator(REQUEST_BATCH_AUDIT_SCHEMA);

        let mut access = request_batch_event(
            EvidenceRequestBatchAuditPhase::AccessAttempt,
            EvidenceRequestBatchAuditDecision::Authorized,
        );
        access.source_id = Some("source-a".to_owned());
        access.adapter_id = Some("adapter-a".to_owned());
        access.item_indices = Some(vec![0, 1]);
        access.item_groups = Some(vec![
            request_batch_item_group(vec![0], '2'),
            request_batch_item_group(vec![1], '3'),
        ]);

        let mut mixed_release = request_batch_event(
            EvidenceRequestBatchAuditPhase::DisclosureRelease,
            EvidenceRequestBatchAuditDecision::Released,
        );
        mixed_release.item_groups = access.item_groups.clone();
        mixed_release.disclosed_concepts = Some(vec!["urn:example:concept:eligible".to_owned()]);
        mixed_release.signing_key_id = Some("signing-key-a".to_owned());
        mixed_release.outcomes = Some(vec![
            EvidenceRequestBatchAuditOutcome {
                item_index: 0,
                outcome: EvidenceRequestBatchAuditOutcomeKind::Evidence,
                evidence_id: Some("urn:example:evidence:batch-item-0".to_owned()),
            },
            EvidenceRequestBatchAuditOutcome {
                item_index: 1,
                outcome: EvidenceRequestBatchAuditOutcomeKind::EvidenceNotAvailable,
                evidence_id: None,
            },
        ]);

        let mut all_unavailable_release = mixed_release.clone();
        all_unavailable_release.disclosed_concepts = Some(Vec::new());
        all_unavailable_release.signing_key_id = None;
        all_unavailable_release.outcomes = Some(vec![
            EvidenceRequestBatchAuditOutcome {
                item_index: 0,
                outcome: EvidenceRequestBatchAuditOutcomeKind::EvidenceNotAvailable,
                evidence_id: None,
            },
            EvidenceRequestBatchAuditOutcome {
                item_index: 1,
                outcome: EvidenceRequestBatchAuditOutcomeKind::EvidenceNotAvailable,
                evidence_id: None,
            },
        ]);

        let mut abort = request_batch_event(
            EvidenceRequestBatchAuditPhase::TerminalFailure,
            EvidenceRequestBatchAuditDecision::Aborted,
        );
        abort.safe_error_category = Some("source-status".to_owned());

        for (name, event) in [
            ("access", &access),
            ("mixed-release", &mixed_release),
            ("all-unavailable-release", &all_unavailable_release),
            ("abort", &abort),
        ] {
            event
                .validate_phase_fields()
                .unwrap_or_else(|error| panic!("native rules reject {name}: {error}"));
            let value = serde_json::to_value(event).expect("request-batch event serializes");
            assert!(validator.is_valid(&value), "schema rejects {name}");
        }

        let mut release_fields_on_access = access.clone();
        release_fields_on_access.disclosed_concepts = Some(Vec::new());
        release_fields_on_access.outcomes = all_unavailable_release.outcomes.clone();

        let mut source_fields_on_release = mixed_release.clone();
        source_fields_on_release.source_id = Some("source-a".to_owned());
        source_fields_on_release.adapter_id = Some("adapter-a".to_owned());

        let mut item_fields_on_abort = abort.clone();
        item_fields_on_abort.item_groups = access.item_groups.clone();

        let mut signing_key_on_all_unavailable = all_unavailable_release.clone();
        signing_key_on_all_unavailable.signing_key_id = Some("unused-signing-key".to_owned());

        for (name, event) in [
            ("release-fields-on-access", release_fields_on_access),
            ("source-fields-on-release", source_fields_on_release),
            ("item-fields-on-abort", item_fields_on_abort),
            (
                "signing-key-on-all-unavailable",
                signing_key_on_all_unavailable,
            ),
        ] {
            assert!(
                matches!(
                    event.validate_phase_fields(),
                    Err(EvidenceAuditError::InvalidEvent)
                ),
                "native rules accept mixed request-batch event {name}"
            );
            let value = serde_json::to_value(event).expect("request-batch event serializes");
            assert!(
                !validator.is_valid(&value),
                "schema accepts mixed event {name}"
            );
        }

        let mut access_without_bounds =
            serde_json::to_value(&access).expect("request-batch access serializes");
        access_without_bounds
            .as_object_mut()
            .expect("request-batch access is an object")
            .remove("executionBounds");
        assert!(
            !validator.is_valid(&access_without_bounds),
            "schema accepts an access event without execution bounds"
        );

        let mut terminal_with_bounds =
            serde_json::to_value(&abort).expect("request-batch terminal serializes");
        terminal_with_bounds
            .as_object_mut()
            .expect("request-batch terminal is an object")
            .insert(
                "executionBounds".to_owned(),
                serde_json::to_value(test_execution_bounds()).expect("bounds serialize"),
            );
        assert!(
            !validator.is_valid(&terminal_with_bounds),
            "schema accepts execution bounds on a terminal event"
        );

        let mut open_bounds = serde_json::to_value(&access).expect("access serializes");
        open_bounds["executionBounds"]
            .as_object_mut()
            .expect("execution bounds are an object")
            .insert("credentialLimit".to_owned(), serde_json::json!(1));
        assert!(
            !validator.is_valid(&open_bounds),
            "schema accepts an uncontracted execution bound"
        );

        let mut request_derived_canary =
            serde_json::to_value(access).expect("request-batch access serializes");
        request_derived_canary
            .as_object_mut()
            .expect("request-batch access is an object")
            .insert(
                "requestNonce".to_owned(),
                serde_json::json!("request-derived-canary"),
            );
        assert!(
            !validator.is_valid(&request_derived_canary),
            "schema accepts a request-derived field"
        );
        assert!(
            serde_json::from_value::<EvidenceRequestBatchAuditEvent>(request_derived_canary)
                .is_err(),
            "native event type accepts a request-derived field"
        );
    }

    fn event(log: &EvidenceAuditLog) -> EvidenceAuditEvent {
        let mut event = EvidenceAuditEvent::new(
            AssuranceProfile::EvidenceGrade,
            "01K1EXAMPLE0000000000000000".to_string(),
            AuditPhase::AccessAttempt,
            "urn:example:requirement:v1".to_string(),
            format!("sha256:{}", "0".repeat(64)),
            "casework".to_string(),
            log.pseudonym("requester-v1", "urn:example:trust", b"principal-canary")
                .expect("pseudonym builds"),
            AuditAuthority {
                kind: AuthorityKind::Statutory,
                grant_pseudonym: None,
                approver_pseudonym: None,
            },
            vec![AuditSubject {
                role: "subject".to_string(),
                selector_profile: "person-v1".to_string(),
                selector_bundle_pseudonym: Some(
                    log.pseudonym("subject-v1", "casework", b"selector-canary")
                        .expect("pseudonym builds"),
                ),
            }],
            ResponseProtection::Signed,
            AuditDecision::Authorized,
            5,
        );
        event.execution_bounds = Some(test_execution_bounds());
        event
    }

    /// Frozen shape of a release that closed a multi-stage acquisition: three
    /// executed stages in execution order, two of which share one adapter, and
    /// scalars naming the last stage.
    fn fixture_multi_stage_release() -> EvidenceAuditEvent {
        let mut release = EvidenceAuditEvent::new(
            AssuranceProfile::EvidenceGrade,
            "fixture-operation-00000003".to_owned(),
            AuditPhase::DisclosureRelease,
            "urn:example:fixture:requirement:property:v1".to_owned(),
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "fixture-procedure".to_owned(),
            "hmac-sha256:v1:1111111111111111111111111111111111111111111111111111111111111111"
                .to_owned(),
            AuditAuthority {
                kind: AuthorityKind::Statutory,
                grant_pseudonym: None,
                approver_pseudonym: None,
            },
            vec![AuditSubject {
                role: "subject".to_owned(),
                selector_profile: "opaque-record-v1".to_owned(),
                selector_bundle_pseudonym: Some(
                    "hmac-sha256:v1:2222222222222222222222222222222222222222222222222222222222222222"
                        .to_owned(),
                ),
            }],
            ResponseProtection::Signed,
            AuditDecision::Released,
            21,
        );
        release.event_id = "urn:example:fixture:audit:release-003".to_owned();
        release.occurred_at = "2026-08-02T00:00:04Z".to_owned();
        release.source_id = Some("source-c".to_owned());
        release.adapter_id = Some("adapter-b".to_owned());
        release.source_ids = Some(vec![
            "source-a".to_owned(),
            "source-b".to_owned(),
            "source-c".to_owned(),
        ]);
        release.adapter_ids = Some(vec![
            "adapter-a".to_owned(),
            "adapter-b".to_owned(),
            "adapter-b".to_owned(),
        ]);
        release.disclosed_concepts = Some(vec!["urn:example:fixture:concept:boolean-a".to_owned()]);
        release.evidence_id = Some("urn:example:fixture:evidence:002".to_owned());
        release.signing_key_id = Some("_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo".to_owned());
        release
    }

    #[test]
    fn frozen_audit_fixture_matches_native_event_shape_and_phase_rules() {
        let fixture: serde_json::Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/fixtures/conformance/audit-events.yaml"
        ))
        .expect("frozen audit fixture parses");
        assert_eq!(
            fixture["fixture"],
            serde_json::json!("registry.evidence.audit-events/v3")
        );
        assert_eq!(fixture["synthetic_only"], serde_json::json!(true));

        let access = EvidenceAuditEvent {
            assurance_profile: AssuranceProfile::EvidenceGrade,
            event_id: "urn:example:fixture:audit:access-001".to_owned(),
            occurred_at: "2026-08-02T00:00:00Z".to_owned(),
            operation: "fixture-operation-00000001".to_owned(),
            phase: AuditPhase::AccessAttempt,
            requirement: "urn:example:fixture:requirement:property:v1".to_owned(),
            bundle_revision:
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_owned(),
            authority_revision: None,
            effective_grant_digest: None,
            purpose: "fixture-procedure".to_owned(),
            requester_pseudonym:
                "hmac-sha256:v1:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_owned(),
            actor_kind: Some(ActorKind::Service),
            client_pseudonym: None,
            actor_pseudonym: None,
            authority: AuditAuthority {
                kind: AuthorityKind::Statutory,
                grant_pseudonym: None,
                approver_pseudonym: None,
            },
            subjects: vec![AuditSubject {
                role: "subject".to_owned(),
                selector_profile: "opaque-record-v1".to_owned(),
                selector_bundle_pseudonym: Some(
                    "hmac-sha256:v1:2222222222222222222222222222222222222222222222222222222222222222"
                        .to_owned(),
                ),
            }],
            response_protection: ResponseProtection::Signed,
            source_id: Some("source-a".to_owned()),
            adapter_id: Some("adapter-a".to_owned()),
            execution_bounds: Some(test_execution_bounds()),
            call_context: None,
            trace_id: None,
            source_ids: None,
            adapter_ids: None,
            decision: AuditDecision::Authorized,
            reason: "authorization.allowed".to_owned(),
            disclosed_concepts: None,
            evidence_id: None,
            evidence_ids: None,
            signing_key_id: None,
            safe_error_category: None,
            duration_milliseconds: 2,
        };
        access
            .validate_phase_fields()
            .expect("fixture access event satisfies native phase rules");
        assert_eq!(
            serde_json::to_value(&access).expect("access event serializes"),
            fixture["access_attempt"]
        );

        let mut release = access.clone();
        release.event_id = "urn:example:fixture:audit:release-001".to_owned();
        release.occurred_at = "2026-08-02T00:00:01Z".to_owned();
        release.phase = AuditPhase::DisclosureRelease;
        release.decision = AuditDecision::Released;
        release.execution_bounds = None;
        release.disclosed_concepts = Some(vec!["urn:example:fixture:concept:boolean-a".to_owned()]);
        release.evidence_id = Some("urn:example:fixture:evidence:001".to_owned());
        release.signing_key_id = Some("_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo".to_owned());
        release.duration_milliseconds = 12;
        release
            .validate_phase_fields()
            .expect("fixture release event satisfies native phase rules");
        assert_eq!(
            serde_json::to_value(&release).expect("release event serializes"),
            fixture["disclosure_release"]
        );

        let mut unsigned_release = release.clone();
        unsigned_release.event_id = "urn:example:fixture:audit:release-002".to_owned();
        unsigned_release.occurred_at = "2026-08-02T00:00:02Z".to_owned();
        unsigned_release.response_protection = ResponseProtection::Unsigned;
        unsigned_release.signing_key_id = None;
        unsigned_release
            .validate_phase_fields()
            .expect("fixture unsigned release event satisfies native phase rules");
        assert_eq!(
            serde_json::to_value(&unsigned_release).expect("unsigned release event serializes"),
            fixture["unsigned_disclosure_release"]
        );
        unsigned_release.signing_key_id =
            Some("_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo".to_owned());
        assert!(matches!(
            unsigned_release.validate_phase_fields(),
            Err(EvidenceAuditError::InvalidEvent)
        ));

        let fetch_set_release = fixture_multi_stage_release();
        fetch_set_release
            .validate_phase_fields()
            .expect("fixture multi-stage release event satisfies native phase rules");
        assert_eq!(
            serde_json::to_value(&fetch_set_release).expect("multi-stage release event serializes"),
            fixture["disclosure_release_fetch_set"]
        );

        // The stage arrays are additive: a single-stage acquisition emits no
        // key for them at all, so every frozen shape stays byte-identical.
        for (name, event) in [("access", &access), ("release", &release)] {
            let serialized = serde_json::to_value(event).expect("event serializes");
            let object = serialized.as_object().expect("event is an object");
            assert!(
                !object.contains_key("sourceIds") && !object.contains_key("adapterIds"),
                "single-stage {name} event emits a stage array key"
            );
        }

        let refusal = EvidenceAuthorizationRefusalAuditEvent {
            assurance_profile: AssuranceProfile::EvidenceGrade,
            event_id: "urn:example:fixture:audit:authorization-refusal-001".to_owned(),
            occurred_at: "2026-08-02T00:00:03Z".to_owned(),
            operation: "fixture-operation-00000002".to_owned(),
            phase: AuditPhase::Denial,
            bundle_revision:
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            requester_pseudonym:
                "hmac-sha256:v1:3333333333333333333333333333333333333333333333333333333333333333"
                    .to_owned(),
            actor_kind: Some(ActorKind::Service),
            client_pseudonym: None,
            grant_pseudonym: None,
            actor_pseudonym: Some(
                "hmac-sha256:v1:4444444444444444444444444444444444444444444444444444444444444444"
                    .to_owned(),
            ),
            decision: AuthorizationRefusalAuditDecision::NotAuthorized,
            safe_error_category: "not-authorized".to_owned(),
            reason: "authorization.profile".to_owned(),
            duration_milliseconds: 3,
        };
        refusal
            .validate_phase_fields()
            .expect("fixture authorization refusal satisfies native phase rules");
        assert_eq!(
            serde_json::to_value(&refusal).expect("authorization refusal serializes"),
            fixture["authorization_refusal"]
        );

        let mut signed_release_without_key = release.clone();
        signed_release_without_key.signing_key_id = None;
        assert!(matches!(
            signed_release_without_key.validate_phase_fields(),
            Err(EvidenceAuditError::InvalidEvent)
        ));

        let mut release_fields_on_access = access;
        release_fields_on_access.disclosed_concepts = release.disclosed_concepts.clone();
        release_fields_on_access.evidence_id = release.evidence_id.clone();
        release_fields_on_access.signing_key_id = release.signing_key_id.clone();
        assert!(matches!(
            release_fields_on_access.validate_phase_fields(),
            Err(EvidenceAuditError::InvalidEvent)
        ));
        release.evidence_id = None;
        assert!(matches!(
            release.validate_phase_fields(),
            Err(EvidenceAuditError::InvalidEvent)
        ));

        assert_eq!(
            fixture["order"],
            serde_json::json!({
                "authorization_refusal_durable_before": ["not-authorized-response"],
                "access_attempt_durable_before": ["credential-resolution", "source-access"],
                "disclosure_release_durable_after": ["signing"],
                "disclosure_release_durable_before": ["response-release"]
            })
        );
        assert_eq!(
            fixture["negative"],
            serde_json::json!([
                "raw-principal",
                "raw-actor-or-grant",
                "raw-selector-value",
                "separate-field-hash",
                "plain-sha256-subject-hash",
                "base64url-reencoded-audit-hmac",
                "globally-stable-subject-pseudonym",
                "source-or-supported-value",
                "credential-token-or-private-key",
                "candidate-count-score-hint-or-comparison",
                "release-fields-on-access-event",
                "missing-release-fields-on-release-event",
                "signing-key-on-unsigned-release-event",
                "missing-signing-key-on-signed-release-event",
                "request-derived-field-on-authorization-refusal",
                "unmatched-authority-on-authorization-refusal",
                "response-protection-on-authorization-refusal",
                "missing-authorization-refusal-category",
                "authorization-refusal-under-authorized-envelope-schema",
                "authorized-event-under-refusal-envelope-schema",
                "request-nonce-in-any-event",
                "stage-arrays-on-non-release-event",
                "mismatched-stage-arrays-on-release-event"
            ])
        );
    }

    #[test]
    fn audit_contract_schema_accepts_each_native_shape_and_rejects_mixed_shapes() {
        let validator = audit_validator(AUDIT_SCHEMA);
        let fixture: serde_json::Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/fixtures/conformance/audit-events.yaml"
        ))
        .expect("frozen audit fixture parses");

        for name in [
            "access_attempt",
            "disclosure_release",
            "unsigned_disclosure_release",
            "disclosure_release_fetch_set",
            "authorization_refusal",
        ] {
            assert!(
                validator.is_valid(&fixture[name]),
                "schema rejects positive fixture {name}"
            );
        }

        let mut unresolved = fixture["access_attempt"].clone();
        unresolved["phase"] = serde_json::json!("denial");
        unresolved["decision"] = serde_json::json!("unresolved");
        unresolved["safeErrorCategory"] = serde_json::json!("unresolved");
        unresolved
            .as_object_mut()
            .expect("denial fixture is an object")
            .remove("executionBounds");
        assert!(
            validator.is_valid(&unresolved),
            "schema rejects the neutral declared-unresolved denial"
        );

        // The schema id is the envelope's, never a record field.
        let mut refusal_with_record_schema = fixture["authorization_refusal"].clone();
        refusal_with_record_schema["schema"] =
            serde_json::json!(AUTHORIZATION_REFUSAL_AUDIT_SCHEMA);

        let mut authorized_with_record_schema = fixture["access_attempt"].clone();
        authorized_with_record_schema["schema"] = serde_json::json!(AUDIT_SCHEMA);

        let mut polluted_refusal = fixture["authorization_refusal"].clone();
        let polluted = polluted_refusal
            .as_object_mut()
            .expect("refusal fixture is an object");
        polluted.insert(
            "requirement".to_owned(),
            serde_json::json!("urn:example:requirement:probe:v1"),
        );
        polluted.insert("purpose".to_owned(), serde_json::json!("probe"));
        polluted.insert(
            "authority".to_owned(),
            serde_json::json!({"kind": "statutory"}),
        );
        polluted.insert(
            "subjects".to_owned(),
            serde_json::json!([{"role": "subject", "lookup": "person-v1"}]),
        );
        polluted.insert("responseProtection".to_owned(), serde_json::json!("signed"));
        polluted.insert(
            "requestNonce".to_owned(),
            serde_json::json!("request-derived-canary"),
        );

        let mut stage_arrays_on_access = fixture["access_attempt"].clone();
        let access_object = stage_arrays_on_access
            .as_object_mut()
            .expect("access fixture is an object");
        access_object.insert(
            "sourceIds".to_owned(),
            fixture["disclosure_release_fetch_set"]["sourceIds"].clone(),
        );
        access_object.insert(
            "adapterIds".to_owned(),
            fixture["disclosure_release_fetch_set"]["adapterIds"].clone(),
        );

        let mut release_without_adapter_ids = fixture["disclosure_release_fetch_set"].clone();
        release_without_adapter_ids
            .as_object_mut()
            .expect("multi-stage release fixture is an object")
            .remove("adapterIds");

        let mut release_without_source_ids = fixture["disclosure_release_fetch_set"].clone();
        release_without_source_ids
            .as_object_mut()
            .expect("multi-stage release fixture is an object")
            .remove("sourceIds");

        let mut release_without_scalar_source = fixture["disclosure_release_fetch_set"].clone();
        release_without_scalar_source
            .as_object_mut()
            .expect("multi-stage release fixture is an object")
            .remove("sourceId");

        let mut release_with_one_stage_array = fixture["disclosure_release_fetch_set"].clone();
        release_with_one_stage_array["sourceIds"] = serde_json::json!(["source-a"]);

        let mut release_with_repeated_source = fixture["disclosure_release_fetch_set"].clone();
        release_with_repeated_source["sourceIds"] =
            serde_json::json!(["source-a", "source-a", "source-c"]);

        // The arrays are positionally aligned, so one more adapter than source
        // describes no acquisition. An external reader validating against the
        // published schema alone must reject it, exactly as this runtime does.
        let mut release_with_unequal_arrays = fixture["disclosure_release_fetch_set"].clone();
        release_with_unequal_arrays["adapterIds"] =
            serde_json::json!(["adapter-a", "adapter-b", "adapter-c", "adapter-d"]);

        let mut refusal_with_stage_arrays = fixture["authorization_refusal"].clone();
        refusal_with_stage_arrays
            .as_object_mut()
            .expect("refusal fixture is an object")
            .insert(
                "sourceIds".to_owned(),
                fixture["disclosure_release_fetch_set"]["sourceIds"].clone(),
            );

        let mut access_without_bounds = fixture["access_attempt"].clone();
        access_without_bounds
            .as_object_mut()
            .expect("access fixture is an object")
            .remove("executionBounds");

        let mut release_with_bounds = fixture["disclosure_release"].clone();
        release_with_bounds["executionBounds"] =
            fixture["access_attempt"]["executionBounds"].clone();

        let mut access_with_open_bounds = fixture["access_attempt"].clone();
        access_with_open_bounds["executionBounds"]["credentialLimit"] = serde_json::json!(1);

        for (name, candidate) in [
            ("refusal-with-record-schema", refusal_with_record_schema),
            (
                "authorized-with-record-schema",
                authorized_with_record_schema,
            ),
            ("polluted-refusal", polluted_refusal),
            ("stage-arrays-on-access", stage_arrays_on_access),
            ("release-without-adapter-ids", release_without_adapter_ids),
            ("release-without-source-ids", release_without_source_ids),
            (
                "release-without-scalar-source",
                release_without_scalar_source,
            ),
            ("release-with-one-stage-array", release_with_one_stage_array),
            ("release-with-repeated-source", release_with_repeated_source),
            ("release-with-unequal-arrays", release_with_unequal_arrays),
            ("refusal-with-stage-arrays", refusal_with_stage_arrays),
            ("access-without-bounds", access_without_bounds),
            ("release-with-bounds", release_with_bounds),
            ("access-with-open-bounds", access_with_open_bounds),
        ] {
            assert!(
                !validator.is_valid(&candidate),
                "schema accepts mixed audit shape {name}"
            );
        }
    }

    #[test]
    fn multi_stage_release_names_every_executed_stage_in_execution_order() {
        let release = fixture_multi_stage_release();
        release
            .validate_phase_fields()
            .expect("a multi-stage release names every executed stage");

        // Two members may legitimately read one register through one adapter,
        // so only the source identities are required to be distinct.
        let mut shared_adapter = release.clone();
        shared_adapter.adapter_ids = Some(vec!["adapter-a".to_owned(); 3]);
        shared_adapter.adapter_id = Some("adapter-a".to_owned());
        shared_adapter
            .validate_phase_fields()
            .expect("members may share one adapter");

        let mut widest = release.clone();
        widest.source_ids = Some(vec![
            "source-a".to_owned(),
            "source-b".to_owned(),
            "source-c".to_owned(),
            "source-d".to_owned(),
            "source-e".to_owned(),
        ]);
        widest.adapter_ids = Some(vec!["adapter-a".to_owned(); 5]);
        widest.adapter_id = Some("adapter-a".to_owned());
        widest.source_id = Some("source-e".to_owned());
        widest
            .validate_phase_fields()
            .expect("a search and four members is the widest acquisition");

        let mut arrays_on_access = release.clone();
        arrays_on_access.phase = AuditPhase::AccessAttempt;
        arrays_on_access.decision = AuditDecision::Authorized;
        arrays_on_access.disclosed_concepts = None;
        arrays_on_access.evidence_id = None;
        arrays_on_access.signing_key_id = None;

        let mut source_ids_alone = release.clone();
        source_ids_alone.adapter_ids = None;

        let mut adapter_ids_alone = release.clone();
        adapter_ids_alone.source_ids = None;

        let mut unequal_lengths = release.clone();
        unequal_lengths.adapter_ids = Some(vec!["adapter-a".to_owned(), "adapter-b".to_owned()]);

        let mut too_narrow = release.clone();
        too_narrow.source_ids = Some(vec!["source-a".to_owned(), "source-c".to_owned()]);
        too_narrow.adapter_ids = Some(vec!["adapter-a".to_owned(), "adapter-b".to_owned()]);

        let mut too_wide = release.clone();
        too_wide.source_ids = Some(vec![
            "source-a".to_owned(),
            "source-b".to_owned(),
            "source-d".to_owned(),
            "source-e".to_owned(),
            "source-f".to_owned(),
            "source-c".to_owned(),
        ]);
        too_wide.adapter_ids = Some(vec!["adapter-b".to_owned(); 6]);

        let mut stale_scalar_source = release.clone();
        stale_scalar_source.source_id = Some("source-a".to_owned());

        let mut stale_scalar_adapter = release.clone();
        stale_scalar_adapter.adapter_id = Some("adapter-a".to_owned());

        let mut missing_scalars = release.clone();
        missing_scalars.source_id = None;
        missing_scalars.adapter_id = None;

        let mut repeated_source = release.clone();
        repeated_source.source_ids = Some(vec![
            "source-a".to_owned(),
            "source-a".to_owned(),
            "source-c".to_owned(),
        ]);

        let mut unnamed_stage = release.clone();
        unnamed_stage.source_ids = Some(vec![
            "source-a".to_owned(),
            "Source-B".to_owned(),
            "source-c".to_owned(),
        ]);

        for (name, candidate) in [
            ("arrays-on-access", arrays_on_access),
            ("source-ids-alone", source_ids_alone),
            ("adapter-ids-alone", adapter_ids_alone),
            ("unequal-lengths", unequal_lengths),
            ("too-narrow", too_narrow),
            ("too-wide", too_wide),
            ("stale-scalar-source", stale_scalar_source),
            ("stale-scalar-adapter", stale_scalar_adapter),
            ("missing-scalars", missing_scalars),
            ("repeated-source", repeated_source),
            ("unnamed-stage", unnamed_stage),
        ] {
            assert!(
                matches!(
                    candidate.validate_phase_fields(),
                    Err(EvidenceAuditError::InvalidEvent)
                ),
                "native phase rules accept invalid stage arrays {name}"
            );
        }
    }

    /// A release that carried more than one assertion, named as one terminal
    /// event over the complete released set.
    fn fixture_batch_release() -> EvidenceAuditEvent {
        let mut release = fixture_multi_stage_release();
        release.event_id = "urn:example:fixture:audit:release-004".to_owned();
        release.occurred_at = "2026-08-02T00:00:05Z".to_owned();
        release.evidence_id = None;
        release.evidence_ids = Some(vec![
            "urn:example:fixture:evidence:003".to_owned(),
            "urn:example:fixture:evidence:004".to_owned(),
        ]);
        release
    }

    #[test]
    fn a_release_names_the_set_it_released_exactly_once() {
        fixture_batch_release()
            .validate_phase_fields()
            .expect("a batch release names the complete released set");

        let mut widest = fixture_batch_release();
        widest.evidence_ids = Some(
            (0..usize::from(MAXIMUM_HOLDER_BOUND_BATCH_SIZE))
                .map(|index| format!("urn:example:fixture:evidence:batch-{index}"))
                .collect(),
        );
        widest
            .validate_phase_fields()
            .expect("the batch ceiling is a releasable size");

        // Both names present would let a reader count one release twice, and
        // neither leaves the terminal event without the set it released.
        let mut both_names = fixture_batch_release();
        both_names.evidence_id = Some("urn:example:fixture:evidence:003".to_owned());

        let mut neither_name = fixture_batch_release();
        neither_name.evidence_ids = None;

        // The set names a batch, so one member is the scalar's shape, not this
        // one, and a repeated identifier describes no release at all.
        let mut single_member = fixture_batch_release();
        single_member.evidence_ids = Some(vec!["urn:example:fixture:evidence:003".to_owned()]);

        let mut repeated_member = fixture_batch_release();
        repeated_member.evidence_ids = Some(vec![
            "urn:example:fixture:evidence:003".to_owned(),
            "urn:example:fixture:evidence:003".to_owned(),
        ]);

        let mut past_the_ceiling = fixture_batch_release();
        past_the_ceiling.evidence_ids = Some(
            (0..=usize::from(MAXIMUM_HOLDER_BOUND_BATCH_SIZE))
                .map(|index| format!("urn:example:fixture:evidence:batch-{index}"))
                .collect(),
        );

        let mut unnamed_member = fixture_batch_release();
        unnamed_member.evidence_ids = Some(vec![
            "urn:example:fixture:evidence:003".to_owned(),
            "not an identifier".to_owned(),
        ]);

        let mut set_on_access = fixture_batch_release();
        set_on_access.phase = AuditPhase::AccessAttempt;
        set_on_access.decision = AuditDecision::Authorized;
        set_on_access.disclosed_concepts = None;
        set_on_access.signing_key_id = None;
        set_on_access.source_ids = None;
        set_on_access.adapter_ids = None;

        for (name, candidate) in [
            ("both-names", both_names),
            ("neither-name", neither_name),
            ("single-member", single_member),
            ("repeated-member", repeated_member),
            ("past-the-ceiling", past_the_ceiling),
            ("unnamed-member", unnamed_member),
            ("set-on-access", set_on_access),
        ] {
            assert!(
                matches!(
                    candidate.validate_phase_fields(),
                    Err(EvidenceAuditError::InvalidEvent)
                ),
                "native phase rules accept invalid released set {name}"
            );
        }

        // A release of one assertion stays byte-identical: the batch key is
        // additive, so no existing frozen shape moves.
        let one_assertion = fixture_multi_stage_release();
        let serialized = serde_json::to_value(&one_assertion).expect("release serializes");
        assert!(
            !serialized
                .as_object()
                .expect("release is an object")
                .contains_key("evidenceIds"),
            "a release of one assertion emits the batch key"
        );
    }

    #[test]
    fn audit_contract_schema_agrees_on_the_released_set() {
        let validator = audit_validator(AUDIT_SCHEMA);

        let batch =
            serde_json::to_value(fixture_batch_release()).expect("batch release serializes");
        assert!(
            validator.is_valid(&batch),
            "schema rejects a release naming the complete released set"
        );

        let mut both_names = batch.clone();
        both_names["evidenceId"] = serde_json::json!("urn:example:fixture:evidence:003");

        let mut neither_name = batch.clone();
        neither_name
            .as_object_mut()
            .expect("batch release is an object")
            .remove("evidenceIds");

        let mut single_member = batch.clone();
        single_member["evidenceIds"] = serde_json::json!(["urn:example:fixture:evidence:003"]);

        let mut repeated_member = batch.clone();
        repeated_member["evidenceIds"] = serde_json::json!([
            "urn:example:fixture:evidence:003",
            "urn:example:fixture:evidence:003"
        ]);

        let mut set_on_access = batch.clone();
        let access_object = set_on_access
            .as_object_mut()
            .expect("batch release is an object");
        access_object.insert("phase".to_owned(), serde_json::json!("access-attempt"));
        access_object.insert("decision".to_owned(), serde_json::json!("authorized"));
        access_object.remove("disclosedConcepts");
        access_object.remove("signingKeyId");
        access_object.remove("sourceIds");
        access_object.remove("adapterIds");

        let mut set_on_refusal = batch;
        let refusal_object = set_on_refusal
            .as_object_mut()
            .expect("batch release is an object");
        refusal_object.insert("phase".to_owned(), serde_json::json!("denial"));
        refusal_object.insert("decision".to_owned(), serde_json::json!("not-authorized"));
        refusal_object.insert(
            "safeErrorCategory".to_owned(),
            serde_json::json!("not-authorized"),
        );

        for (name, candidate) in [
            ("both-names", both_names),
            ("neither-name", neither_name),
            ("single-member", single_member),
            ("repeated-member", repeated_member),
            ("set-on-access", set_on_access),
            ("set-on-refusal", set_on_refusal),
        ] {
            assert!(
                !validator.is_valid(&candidate),
                "schema accepts invalid released set {name}"
            );
        }
    }

    const MASTER: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn file_destination(path: &Path) -> AuditDestination {
        AuditDestination::File(FileDestination::new(path).expect("audit path is absolute"))
    }

    #[tokio::test]
    async fn activation_response_sequence_is_reserved_for_applied() {
        let directory = tempfile::tempdir().unwrap();
        let log = file_log(&directory.path().join("activation.jsonl")).await;
        let id = ulid::Ulid::generate().to_string();
        for outcome in [
            ActivationOutcome::Refused,
            ActivationOutcome::Failed,
            ActivationOutcome::Unfinished,
        ] {
            assert!(log
                .activation_response(&id, outcome, Some(1))
                .await
                .is_err());
            log.activation_response(&id, outcome, None).await.unwrap();
        }
        assert!(log
            .activation_response(&id, ActivationOutcome::Applied, None)
            .await
            .is_err());
        assert!(log
            .activation_response(&id, ActivationOutcome::Applied, Some(0))
            .await
            .is_err());
        log.activation_response(&id, ActivationOutcome::Applied, Some(1))
            .await
            .unwrap();
    }

    async fn file_log(path: &Path) -> EvidenceAuditLog {
        EvidenceAuditLog::initialize(
            file_destination(path),
            MASTER.to_vec(),
            1,
            registry_platform_config::Posture::Production,
        )
        .await
        .expect("audit initializes")
    }

    /// Lines a stream writer emitted, shared with the test that reads them.
    #[derive(Clone, Default)]
    struct CapturedLines(Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for CapturedLines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("capture lock")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl CapturedLines {
        fn entries(&self) -> Vec<serde_json::Value> {
            let bytes = self.0.lock().expect("capture lock").clone();
            String::from_utf8(bytes)
                .expect("entries are UTF-8")
                .lines()
                .map(|line| serde_json::from_str(line).expect("entry is JSON"))
                .collect()
        }
    }

    fn captured_log() -> (EvidenceAuditLog, CapturedLines) {
        let captured = CapturedLines::default();
        let writer = AuditWriter::from_line_sink(
            Box::new(captured.clone()),
            registry_platform_config::Posture::Production,
        );
        let log =
            EvidenceAuditLog::with_writer(writer, MASTER.to_vec(), 1).expect("audit key derives");
        (log, captured)
    }

    fn status_contract_validator() -> jsonschema::JSONSchema {
        let schema: serde_norway::Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/contracts/status-audit-event.schema.yaml"
        ))
        .expect("the status audit contract is YAML");
        let schema = serde_json::to_value(schema).expect("the contract converts to JSON");
        jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .should_validate_formats(true)
            .compile(&schema)
            .expect("the status audit contract compiles")
    }

    /// The contract and the record types name only the records the service
    /// writes: transitions, and the outcomes a transition can end in.
    #[test]
    fn the_status_audit_contract_names_only_the_records_that_are_written() {
        let schema: serde_norway::Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/contracts/status-audit-event.schema.yaml"
        ))
        .expect("the status audit contract is YAML");
        let schema = serde_json::to_value(schema).expect("the contract converts to JSON");
        let events = ["transition"];
        let outcomes = [
            "applied",
            "unchanged",
            "stale",
            "refused-terminal",
            "refused-unauthorized",
        ];
        assert_eq!(
            schema["properties"]["event"]["enum"],
            serde_json::json!(events)
        );
        assert_eq!(
            schema["properties"]["outcome"]["enum"],
            serde_json::json!(outcomes)
        );
        for written in events {
            assert!(serde_json::from_value::<StatusAuditEvent>(serde_json::json!(written)).is_ok());
        }
        for written in outcomes {
            assert!(
                serde_json::from_value::<StatusAuditOutcome>(serde_json::json!(written)).is_ok()
            );
        }
        for never_written in [
            "allocation",
            "pending-reinstatement",
            "reinstatement-approval",
        ] {
            assert!(
                serde_json::from_value::<StatusAuditEvent>(serde_json::json!(never_written))
                    .is_err()
            );
        }
        for never_written in ["allocated", "refused-reinstatement"] {
            assert!(
                serde_json::from_value::<StatusAuditOutcome>(serde_json::json!(never_written))
                    .is_err()
            );
        }
    }

    fn hook_transition(log: &EvidenceAuditLog) -> EvidenceStatusAuditRecord {
        let mut record = EvidenceStatusAuditRecord::transition(
            AssuranceProfile::Production,
            log.status_entry_reference("AAAAAAAAAAAAAAAAAAAAAA", 7)
                .expect("the entry keys"),
            StatusAuditCause::Hook,
            StatusAuditOutcome::Applied,
        );
        record.requirement = Some("urn:example:requirement:licence:v1".to_owned());
        record.from = Some(StatusAuditStatus::Valid);
        record.to = Some(StatusAuditStatus::Suspended);
        record.reason_category = Some("source-change".to_owned());
        record.source_revision = Some(4);
        record.mapping_version = Some(1);
        record
    }

    #[tokio::test]
    async fn a_status_record_is_written_under_its_contract_and_read_back() {
        let (log, captured) = captured_log();
        let record = hook_transition(&log);
        let reference = record.entry_reference.clone();
        assert_ne!(
            reference,
            log.status_entry_reference("AAAAAAAAAAAAAAAAAAAAAA", 8)
                .unwrap(),
            "each entry has its own reference"
        );
        assert!(!reference.contains("AAAAAAAAAAAAAAAAAAAAAA"));
        log.append_status(&record)
            .await
            .expect("the record is written");
        let entries = captured.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["schema"], STATUS_AUDIT_SCHEMA);
        assert_eq!(entries[0]["phase"], "response");
        let written = &entries[0]["record"];
        assert!(status_contract_validator().is_valid(written), "{written}");
        assert_eq!(
            serde_json::from_value::<EvidenceStatusAuditRecord>(written.clone()).unwrap(),
            record
        );
    }

    #[tokio::test]
    async fn a_status_record_that_breaks_its_contract_is_not_written() {
        let (log, captured) = captured_log();
        let mut operator_on_hook = hook_transition(&log);
        operator_on_hook.operator = Some(operator_on_hook.entry_reference.clone());
        let mut no_cause = hook_transition(&log);
        no_cause.cause = None;
        let mut raw_reference = hook_transition(&log);
        raw_reference.entry_reference = "AAAAAAAAAAAAAAAAAAAAAA:7".to_owned();
        let mut zero_revision = hook_transition(&log);
        zero_revision.source_revision = Some(0);
        for record in [operator_on_hook, no_cause, raw_reference, zero_revision] {
            assert!(matches!(
                log.append_status(&record).await,
                Err(EvidenceAuditError::InvalidEvent)
            ));
        }
        assert!(captured.entries().is_empty());
    }

    struct RefusingSink;

    impl Write for RefusingSink {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("destination refused the write"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Write entries exactly as given, bypassing the native record checks, so
    /// the local reader's own checks are what a test exercises.
    async fn append_raw_entries(path: &Path, entries: Vec<AuditEntry>) {
        let writer = AuditWriter::open(
            file_destination(path),
            registry_platform_config::Posture::Production,
        )
        .await
        .expect("raw writer opens");
        for entry in entries {
            writer.append(entry).await.expect("raw entry appends");
        }
    }

    fn raw_authorized_entry(schema: &str, event: &EvidenceAuditEvent) -> AuditEntry {
        let record = serde_json::to_value(event).expect("audit event serializes");
        if event.phase == AuditPhase::AccessAttempt {
            AuditEntry::request(schema, &event.operation, record)
        } else {
            AuditEntry::response(schema, &event.operation, record)
        }
    }

    fn raw_request_batch_entry(schema: &str, event: &EvidenceRequestBatchAuditEvent) -> AuditEntry {
        let record = serde_json::to_value(event).expect("batch audit event serializes");
        if event.phase == EvidenceRequestBatchAuditPhase::AccessAttempt {
            AuditEntry::request(schema, &event.operation, record)
        } else {
            AuditEntry::response(schema, &event.operation, record)
        }
    }

    /// Seal the active file under the next sequence, as rotation does, so a
    /// test can build history across files without writing a whole rotation's
    /// worth of entries.
    fn seal_active_file(path: &Path, sequence: u64) {
        let mut sealed = path.as_os_str().to_os_string();
        sealed.push(format!(".{sequence:08}"));
        std::fs::rename(path, PathBuf::from(sealed)).expect("active file is sealed");
    }

    #[tokio::test]
    async fn audit_is_durable_keyed_and_redacted() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        assert!(log.ready().await, "an opened destination is ready");
        log.append(event(&log)).await.expect("event appends");
        assert!(log.ready().await);

        let contents = std::fs::read_to_string(&path).expect("audit reads");
        assert!(!contents.contains("principal-canary"));
        assert!(!contents.contains("selector-canary"));
        assert!(contents.contains("hmac-sha256:v1:"));
        assert!(!contents.contains("hmac-sha256:v1:hmac-sha256:"));
        assert!(contents.ends_with('\n'));

        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .and_then(|mut file| file.write_all(b"{}\n"))
            .expect("tamper audit file");
        assert!(!log.ready().await, "readiness detects an external write");
    }

    #[test]
    fn pseudonyms_are_byte_identical_for_one_secret_and_key_version() {
        let (log, _) = captured_log();
        assert_eq!(
            log.pseudonym("requester-v1", "urn:example:trust", b"principal-canary")
                .expect("pseudonym builds"),
            "hmac-sha256:v1:4e879be5e2b07e5d7cdd40680e24f165c40712e3d375306d4c7d6ae50c66b68c",
        );
    }

    /// Entries are not chained, so nothing at startup can compare a master
    /// against earlier entries. What keeps two key epochs apart in one log is
    /// the pseudonym itself: the version is stamped into its prefix, and a
    /// different master yields a different digest for the same input.
    #[test]
    fn pseudonyms_keep_key_epochs_distinguishable() {
        let pseudonym = |master: &[u8], version: u32| {
            let writer = AuditWriter::from_line_sink(
                Box::new(CapturedLines::default()),
                registry_platform_config::Posture::Production,
            );
            EvidenceAuditLog::with_writer(writer, master.to_vec(), version)
                .expect("audit key derives")
                .pseudonym("requester-v1", "urn:example:trust", b"principal-canary")
                .expect("pseudonym builds")
        };
        let original = pseudonym(MASTER, 1);
        let next_version = pseudonym(MASTER, 2);
        let replaced_master = pseudonym(b"fedcba9876543210fedcba9876543210", 2);

        assert!(original.starts_with("hmac-sha256:v1:"));
        assert!(next_version.starts_with("hmac-sha256:v2:"));
        assert_ne!(original, next_version);
        assert_ne!(
            next_version, replaced_master,
            "a different master yields a different pseudonym for the same input"
        );
    }

    #[tokio::test]
    async fn entries_carry_the_envelope_schema_phase_and_correlation() {
        let (log, captured) = captured_log();
        let access = local_access(&log, "local-operation-0000000000000001");
        let release = local_release(&access);
        let refusal = local_authorization_refusal(&log, "local-refusal-000000000000000002");
        let mut batch_access = request_batch_event(
            EvidenceRequestBatchAuditPhase::AccessAttempt,
            EvidenceRequestBatchAuditDecision::Authorized,
        );
        batch_access.source_id = Some("source-a".to_owned());
        batch_access.adapter_id = Some("adapter-a".to_owned());
        batch_access.item_indices = Some(vec![0]);
        batch_access.item_groups = Some(vec![request_batch_item_group(vec![0], '2')]);
        let mut batch_abort = request_batch_event(
            EvidenceRequestBatchAuditPhase::TerminalFailure,
            EvidenceRequestBatchAuditDecision::Aborted,
        );
        batch_abort.safe_error_category = Some("source-status".to_owned());

        let expected = [
            (
                AUDIT_SCHEMA,
                "request",
                access.operation.clone(),
                serde_json::to_value(&access).expect("access serializes"),
            ),
            (
                AUDIT_SCHEMA,
                "response",
                release.operation.clone(),
                serde_json::to_value(&release).expect("release serializes"),
            ),
            (
                AUTHORIZATION_REFUSAL_AUDIT_SCHEMA,
                "response",
                refusal.operation.clone(),
                serde_json::to_value(&refusal).expect("refusal serializes"),
            ),
            (
                REQUEST_BATCH_AUDIT_SCHEMA,
                "request",
                batch_access.operation.clone(),
                serde_json::to_value(&batch_access).expect("batch access serializes"),
            ),
            (
                REQUEST_BATCH_AUDIT_SCHEMA,
                "response",
                batch_abort.operation.clone(),
                serde_json::to_value(&batch_abort).expect("batch abort serializes"),
            ),
        ];

        log.append(access).await.expect("access appends");
        log.append(release).await.expect("release appends");
        log.append_authorization_refusal(refusal)
            .await
            .expect("refusal appends");
        log.append_request_batch(batch_access)
            .await
            .expect("batch access appends");
        log.append_request_batch(batch_abort)
            .await
            .expect("batch abort appends");

        let entries = captured.entries();
        assert_eq!(entries.len(), expected.len());
        for (entry, (schema, phase, correlation, record)) in entries.iter().zip(expected) {
            assert_eq!(
                entry
                    .as_object()
                    .expect("entry is an object")
                    .keys()
                    .collect::<Vec<_>>(),
                [
                    "correlation",
                    "eventId",
                    "phase",
                    "posture",
                    "record",
                    "schema",
                    "time"
                ]
            );
            assert_eq!(entry["posture"], "production");
            assert_eq!(entry["schema"], serde_json::json!(schema));
            assert_eq!(entry["phase"], serde_json::json!(phase));
            assert_eq!(entry["correlation"], serde_json::json!(correlation));
            assert_eq!(entry["record"], record, "the record is the native event");
            assert!(
                entry["record"].get("schema").is_none(),
                "the schema id is the envelope's, never a record field"
            );
        }
    }

    #[tokio::test]
    async fn a_refused_write_stops_every_later_append() {
        let writer = AuditWriter::from_line_sink(
            Box::new(RefusingSink),
            registry_platform_config::Posture::Production,
        );
        let log =
            EvidenceAuditLog::with_writer(writer, MASTER.to_vec(), 1).expect("audit key derives");
        assert!(matches!(
            log.append(event(&log)).await,
            Err(EvidenceAuditError::Unavailable(_))
        ));
        assert!(!log.ready().await, "a refused write stops the writer");
        assert!(matches!(
            log.append_authorization_refusal(local_authorization_refusal(
                &log,
                "local-refusal-000000000000000001"
            ))
            .await,
            Err(EvidenceAuditError::Unavailable(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_appends_record_each_entry_exactly_once() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = Arc::new(file_log(&path).await);

        const CONCURRENCY: usize = 16;
        let mut handles = Vec::with_capacity(CONCURRENCY);
        for index in 0..CONCURRENCY {
            let log = Arc::clone(&log);
            handles.push(tokio::spawn(async move {
                let mut event = event(log.as_ref());
                event.operation = format!("concurrent-operation-{index:04}");
                log.append(event).await
            }));
        }
        for handle in handles {
            handle
                .await
                .expect("append task joins")
                .expect("a concurrent append is accepted");
        }
        assert!(log.ready().await);

        let mut correlations: Vec<String> = std::fs::read_to_string(&path)
            .expect("audit reads")
            .lines()
            .map(|line| {
                let entry = AuditSegments::parse_line(line.as_bytes()).expect("entry parses");
                assert_eq!(entry.schema, AUDIT_SCHEMA);
                assert_eq!(entry.phase, EntryPhase::Request);
                entry.correlation
            })
            .collect();
        correlations.sort_unstable();
        let expected: Vec<String> = (0..CONCURRENCY)
            .map(|index| format!("concurrent-operation-{index:04}"))
            .collect();
        assert_eq!(
            correlations, expected,
            "every concurrent append is durably recorded exactly once"
        );
    }

    #[tokio::test]
    async fn restart_appends_to_the_same_destination() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        {
            let log = file_log(&path).await;
            log.append(event(&log)).await.expect("event appends");
        }

        let restarted = file_log(&path).await;
        assert!(restarted.ready().await);
        restarted
            .append(event(&restarted))
            .await
            .expect("restarted writer accepts an append");
        assert_eq!(
            std::fs::read_to_string(&path)
                .expect("audit reads")
                .lines()
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn same_length_external_mutation_fails_readiness_and_future_appends() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        log.append(event(&log)).await.expect("event appends");

        std::thread::sleep(std::time::Duration::from_millis(2));
        let mut external = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("audit file opens for mutation");
        external
            .seek(SeekFrom::Start(0))
            .and_then(|_| external.write_all(b"["))
            .and_then(|_| external.sync_all())
            .expect("same-length mutation persists");

        assert!(!log.ready().await);
        assert!(log.append(event(&log)).await.is_err());
    }

    #[tokio::test]
    async fn invalid_release_shape_fails_closed_before_any_write() {
        let (log, captured) = captured_log();
        let mut invalid = event(&log);
        invalid.phase = AuditPhase::DisclosureRelease;
        assert!(matches!(
            log.append(invalid).await,
            Err(EvidenceAuditError::InvalidEvent)
        ));
        assert!(
            captured.entries().is_empty(),
            "an invalid event is never written"
        );
    }

    #[tokio::test]
    async fn second_writer_is_rejected() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let first = file_log(&path).await;
        let second = EvidenceAuditLog::initialize(
            file_destination(&path),
            MASTER.to_vec(),
            1,
            registry_platform_config::Posture::Production,
        )
        .await;
        assert!(matches!(
            second,
            Err(EvidenceAuditError::Audit(AuditError::SinkLocked { .. }))
        ));
        drop(first);
    }

    #[tokio::test]
    async fn an_unusable_key_version_opens_no_destination() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        assert!(matches!(
            EvidenceAuditLog::initialize(
                file_destination(&path),
                MASTER.to_vec(),
                0,
                registry_platform_config::Posture::Production
            )
            .await,
            Err(EvidenceAuditError::Configuration)
        ));
        assert!(
            !path.exists(),
            "key derivation runs before the file is created"
        );
    }

    #[tokio::test]
    async fn pathname_replacement_never_redirects_the_pinned_audit_writer() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let displaced = directory.path().join("displaced.jsonl");
        let log = file_log(&path).await;

        std::fs::rename(&path, &displaced).expect("initialized file is displaced");
        std::fs::write(&path, b"replacement-canary\n").expect("replacement is created");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("replacement mode is owner-only");

        assert!(!log.ready().await);
        assert_eq!(
            std::fs::read_to_string(&path).expect("replacement reads"),
            "replacement-canary\n"
        );
    }

    fn local_access(log: &EvidenceAuditLog, operation: &str) -> EvidenceAuditEvent {
        let mut event = EvidenceAuditEvent::new(
            AssuranceProfile::Local,
            operation.to_owned(),
            AuditPhase::AccessAttempt,
            "urn:example:requirement:age-bracket:v1".to_owned(),
            format!("sha256:{}", "a".repeat(64)),
            "benefit:eligibility".to_owned(),
            log.pseudonym(
                "requester-v1",
                "urn:example:trust",
                b"raw-requester-token-canary",
            )
            .expect("requester pseudonym builds"),
            AuditAuthority {
                kind: AuthorityKind::Delegated,
                grant_pseudonym: Some(
                    log.pseudonym("grant-v1", "urn:example:trust", b"raw-grant-token-canary")
                        .expect("grant pseudonym builds"),
                ),
                approver_pseudonym: Some(
                    log.pseudonym(
                        "approver-v1",
                        "urn:example:trust",
                        b"raw-approver-token-canary",
                    )
                    .expect("approver pseudonym builds"),
                ),
            },
            vec![AuditSubject {
                role: "subject".to_owned(),
                selector_profile: "person-v1".to_owned(),
                selector_bundle_pseudonym: Some(
                    log.pseudonym(
                        "subject-v1",
                        "benefit:eligibility",
                        b"person-id-raw-selector-canary",
                    )
                    .expect("subject pseudonym builds"),
                ),
            }],
            ResponseProtection::Signed,
            AuditDecision::Authorized,
            4,
        );
        event.actor_pseudonym = Some(
            log.pseudonym("actor-v1", "urn:example:trust", b"raw-actor-token-canary")
                .expect("actor pseudonym builds"),
        );
        event.source_id = Some("source-private-canary".to_owned());
        event.adapter_id = Some("adapter-private-canary".to_owned());
        event.execution_bounds = Some(test_execution_bounds());
        event
    }

    fn local_release(access: &EvidenceAuditEvent) -> EvidenceAuditEvent {
        let mut release = access.clone();
        release.event_id = format!("urn:ulid:{}", ulid::Ulid::generate());
        release.occurred_at = chrono::Utc::now()
            .checked_add_signed(chrono::Duration::milliseconds(1))
            .expect("timestamp advances")
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        release.phase = AuditPhase::DisclosureRelease;
        release.decision = AuditDecision::Released;
        release.execution_bounds = None;
        release.disclosed_concepts = Some(vec!["urn:example:concept:age-bracket".to_owned()]);
        release.evidence_id = Some(format!("urn:example:evidence:{}", ulid::Ulid::generate()));
        release.signing_key_id = Some("local-signing-key-1".to_owned());
        release.duration_milliseconds = 19;
        release
    }

    fn local_authorization_refusal(
        log: &EvidenceAuditLog,
        operation: &str,
    ) -> EvidenceAuthorizationRefusalAuditEvent {
        let mut event = EvidenceAuthorizationRefusalAuditEvent::new(
            AssuranceProfile::Local,
            operation.to_owned(),
            format!("sha256:{}", "a".repeat(64)),
            log.pseudonym(
                "requester-v1",
                "urn:example:trust",
                b"raw-refused-requester-token-canary",
            )
            .expect("requester pseudonym builds"),
            3,
        );
        event.actor_pseudonym = Some(
            log.pseudonym(
                "actor-v1",
                "urn:example:trust",
                b"raw-refused-actor-token-canary",
            )
            .expect("actor pseudonym builds"),
        );
        event
    }

    async fn append_local_operation(log: &EvidenceAuditLog, operation: &str) {
        let access = local_access(log, operation);
        let release = local_release(&access);
        log.append(access).await.expect("access event appends");
        log.append(release).await.expect("release event appends");
    }

    /// A request batch's access and release entries, as the batch route
    /// writes them for `operation`.
    fn local_request_batch(
        operation: &str,
    ) -> (
        EvidenceRequestBatchAuditEvent,
        EvidenceRequestBatchAuditEvent,
    ) {
        let mut access = request_batch_event(
            EvidenceRequestBatchAuditPhase::AccessAttempt,
            EvidenceRequestBatchAuditDecision::Authorized,
        );
        access.assurance_profile = AssuranceProfile::Local;
        access.operation = operation.to_owned();
        access.source_id = Some("source-a".to_owned());
        access.adapter_id = Some("adapter-a".to_owned());
        access.item_indices = Some(vec![0]);
        access.item_groups = Some(vec![request_batch_item_group(vec![0], '2')]);
        let mut release = request_batch_event(
            EvidenceRequestBatchAuditPhase::DisclosureRelease,
            EvidenceRequestBatchAuditDecision::Released,
        );
        release.assurance_profile = AssuranceProfile::Local;
        release.operation = operation.to_owned();
        release.item_groups = access.item_groups.clone();
        release.disclosed_concepts = Some(Vec::new());
        release.outcomes = Some(vec![EvidenceRequestBatchAuditOutcome {
            item_index: 0,
            outcome: EvidenceRequestBatchAuditOutcomeKind::EvidenceNotAvailable,
            evidence_id: None,
        }]);
        (access, release)
    }

    fn stored(entry: AuditEntry) -> StoredAuditEntry {
        StoredAuditEntry {
            schema: entry.schema().to_owned(),
            event_id: entry.record()["eventId"].as_str().unwrap().to_owned(),
            time: entry.record()["occurredAt"].as_str().unwrap().to_owned(),
            phase: entry.phase(),
            posture: Some(registry_platform_config::Posture::Production),
            correlation: entry.correlation().to_owned(),
            record: entry.record().clone(),
        }
    }

    fn audit_pairs(legacy: bool) -> [(StoredAuditEntry, StoredAuditEntry); 2] {
        let mut access = local_access(&captured_log().0, "context-operation-00001");
        let (mut batch, release) = local_request_batch("context-batch-operation-00001");
        let (single_schema, batch_schema) = if legacy {
            access.execution_bounds = None;
            batch.execution_bounds = None;
            (LEGACY_AUDIT_SCHEMA, LEGACY_REQUEST_BATCH_AUDIT_SCHEMA)
        } else {
            (AUDIT_SCHEMA, REQUEST_BATCH_AUDIT_SCHEMA)
        };
        [
            (
                stored(raw_request_batch_entry(batch_schema, &batch)),
                stored(raw_request_batch_entry(batch_schema, &release)),
            ),
            (
                stored(raw_authorized_entry(single_schema, &access)),
                stored(raw_authorized_entry(single_schema, &local_release(&access))),
            ),
        ]
    }

    fn service_call_context() -> serde_json::Value {
        serde_json::json!({
            "callerKind": "service",
            "via": "machine",
            "callId": "call-context-canary",
            "function": "lookup",
            "declarationDigest": format!("sha256:{}", "a".repeat(64)),
            "clientPseudonym": format!("hmac-sha256:v17:{}", "b".repeat(64)),
            "callerRole": "caller",
            "serviceRole": "reader"
        })
    }

    fn audit_validator(schema: &str) -> jsonschema::JSONSchema {
        let yaml = match schema {
            AUDIT_SCHEMA => {
                include_str!("../../../products/evidence/contracts/audit-event.schema.yaml")
            }
            REQUEST_BATCH_AUDIT_SCHEMA => include_str!(
                "../../../products/evidence/contracts/request-batch-audit-event.schema.yaml"
            ),
            PUBLIC_CHECK_AUDIT_SCHEMA => include_str!(
                "../../../products/evidence/contracts/public-check-audit-event.schema.yaml"
            ),
            _ => panic!("unexpected schema"),
        };
        jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&serde_norway::from_str(yaml).expect("audit schema parses"))
            .expect("audit schema compiles")
    }

    #[test]
    fn evidence_access_attempt_with_call_context_validates_against_v3_schema() {
        for (mut access, _) in audit_pairs(false) {
            let validator = audit_validator(&access.schema);
            assert!(validator.is_valid(&access.record));
            access.record["callContext"] = service_call_context();
            assert!(validator.is_valid(&access.record), "{}", access.schema);
        }
    }

    #[tokio::test]
    async fn call_context_on_request_phase_only() {
        for (mut access, release) in audit_pairs(false) {
            let directory = tempfile::tempdir().expect("temporary directory");
            let path = directory.path().join("audit.jsonl");
            access.record["callContext"] = service_call_context();
            let request = AuditEntry::request(&access.schema, access.correlation, access.record);
            let response =
                AuditEntry::response(release.schema, release.correlation, release.record);
            append_raw_entries(&path, vec![request, response]).await;
            let result = last_local_audit_operation(&path);
            if access.schema == REQUEST_BATCH_AUDIT_SCHEMA {
                assert!(matches!(
                    result,
                    Err(EvidenceAuditError::RequestBatchOperation)
                ));
            } else {
                let view = result.expect("contextual access pairs with a context-free release");
                assert_eq!(view.events.len(), 2);
                let json = serde_json::to_string(&view).expect("local view serializes");
                assert!(!json.contains("callContext"));
                assert!(!json.contains("call-context-canary"));
            }
        }
    }

    fn assert_invalid_entry(collector: &mut LocalAuditCollector, entry: StoredAuditEntry) {
        assert!(matches!(
            collector.collect(entry),
            Err(AuditError::Io(error)) if error.kind() == ErrorKind::InvalidData
        ));
    }

    #[test]
    fn v2_and_v3_entries_without_call_context_still_collect() {
        for legacy in [false, true] {
            for (access, release) in audit_pairs(legacy) {
                assert!(access.record.get("callContext").is_none());
                assert!(release.record.get("callContext").is_none());
                assert!(access.record.get("traceId").is_none());
                assert!(release.record.get("traceId").is_none());
                let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
                collector.collect(access).expect("access collects");
                collector.collect(release).expect("release collects");
            }
        }
    }

    #[test]
    fn trace_id_is_optional_and_canonical_only_on_singular_v3_access() {
        let validator = audit_validator(AUDIT_SCHEMA);
        let trace = serde_json::json!("0123456789abcdef0123456789abcdef");
        let [_, (mut access, release)] = audit_pairs(false);
        assert!(validator.is_valid(&access.record));
        access.record["traceId"] = trace.clone();
        assert!(validator.is_valid(&access.record));
        let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
        collector.collect(access).expect("traced access collects");
        collector.collect(release).expect("untraced release pairs");

        for invalid in [
            serde_json::Value::Null,
            serde_json::json!("00000000000000000000000000000000"),
            serde_json::json!("0123456789ABCDEF0123456789ABCDEF"),
            serde_json::json!("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"),
        ] {
            let [_, (mut access, _)] = audit_pairs(false);
            access.record["traceId"] = invalid;
            assert!(!validator.is_valid(&access.record));
            let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
            assert_invalid_entry(&mut collector, access);
        }

        let [_, (mut legacy, _)] = audit_pairs(true);
        legacy.record["traceId"] = trace.clone();
        let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
        assert_invalid_entry(&mut collector, legacy);

        let [_, (access, mut release)] = audit_pairs(false);
        let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
        collector.collect(access).expect("access collects");
        release.record["traceId"] = trace;
        assert!(!validator.is_valid(&release.record));
        assert_invalid_entry(&mut collector, release);
    }

    #[test]
    fn request_batch_trace_id_is_optional_and_canonical_only_on_v3_access() {
        use serde_json::json;
        let validator = audit_validator(REQUEST_BATCH_AUDIT_SCHEMA);
        let trace = json!("0123456789abcdef0123456789abcdef");
        let [(mut access, release), _] = audit_pairs(false);
        access.record["traceId"] = trace.clone();
        assert!(validator.is_valid(&access.record));
        let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
        collector
            .collect(access)
            .expect("traced batch access collects");
        collector.collect(release).expect("untraced release pairs");

        for invalid in [
            json!(null),
            json!("00000000000000000000000000000000"),
            json!("0123456789ABCDEF0123456789ABCDEF"),
            json!("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"),
        ] {
            let [(mut access, _), _] = audit_pairs(false);
            access.record["traceId"] = invalid;
            assert!(!validator.is_valid(&access.record));
            let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
            assert_invalid_entry(&mut collector, access);
        }

        let [(mut legacy, _), _] = audit_pairs(true);
        legacy.record["traceId"] = trace.clone();
        let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
        assert_invalid_entry(&mut collector, legacy);

        let [(_, release), _] = audit_pairs(false);
        let mut abort = request_batch_event(
            EvidenceRequestBatchAuditPhase::TerminalFailure,
            EvidenceRequestBatchAuditDecision::Aborted,
        );
        abort.safe_error_category = Some("source-status".to_owned());
        for mut terminal in [
            release,
            stored(raw_request_batch_entry(REQUEST_BATCH_AUDIT_SCHEMA, &abort)),
        ] {
            assert!(validator.is_valid(&terminal.record));
            terminal.record["traceId"] = trace.clone();
            assert!(!validator.is_valid(&terminal.record));
            let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
            assert_invalid_entry(&mut collector, terminal);
        }
    }

    #[test]
    fn call_context_is_refused_on_v2_and_terminal_records() {
        for (mut access, _) in audit_pairs(true) {
            access.record["callContext"] = service_call_context();
            let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
            assert_invalid_entry(&mut collector, access);
        }
        for (access, mut release) in audit_pairs(false) {
            let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
            collector.collect(access).expect("access collects");
            let validator = audit_validator(&release.schema);
            assert!(validator.is_valid(&release.record));
            release.record["callContext"] = service_call_context();
            assert!(!validator.is_valid(&release.record));
            assert_invalid_entry(&mut collector, release);
        }
    }

    fn assert_context_refused(context: &serde_json::Value) {
        for (mut access, _) in audit_pairs(false) {
            access.record["callContext"] = context.clone();
            assert!(!audit_validator(&access.schema).is_valid(&access.record));
            let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
            assert_invalid_entry(&mut collector, access);
        }
    }

    #[test]
    fn call_context_with_unknown_member_is_refused_by_collector() {
        let mut context = service_call_context();
        context["subject"] = serde_json::json!("unrecognized");
        assert_context_refused(&context);
    }

    #[test]
    fn call_context_refuses_null_and_zero_run_attempts() {
        assert_context_refused(&serde_json::Value::Null);
        let mut context = service_call_context();
        context["via"] = serde_json::json!("coordinator");
        context["runId"] = serde_json::json!("run-1");
        context["runStep"] = serde_json::json!("lookup");
        context["runAttempt"] = serde_json::json!(0);
        assert_context_refused(&context);
    }

    #[test]
    fn call_context_pseudonyms_carry_key_version() {
        let person = serde_json::json!({
            "callerKind": "person",
            "via": "page",
            "callId": "call-context-canary",
            "signIn": "resident",
            "principalPseudonym": format!("hmac-sha256:v17:{}", "a".repeat(64)),
            "actingForRegister": "register",
            "actingForReference": format!("hmac-sha256:v17:{}", "b".repeat(64))
        });
        for (mut access, _) in audit_pairs(false) {
            access.record["callContext"] = person.clone();
            assert!(audit_validator(&access.schema).is_valid(&access.record));
            LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT)
                .collect(access)
                .expect("versioned references collect without the current key");
        }
        for field in [
            "principalPseudonym",
            "clientPseudonym",
            "actingForReference",
        ] {
            let mut context = if field == "clientPseudonym" {
                service_call_context()
            } else {
                person.clone()
            };
            for invalid in [
                format!("hmac-sha256:{}", "a".repeat(64)),
                format!("hmac-sha256:v0:{}", "a".repeat(64)),
                format!("hmac-sha256:v17:{}", "A".repeat(64)),
                "hmac-sha256:v17:abcd".to_owned(),
            ] {
                context[field] = invalid.into();
                assert_context_refused(&context);
            }
            context[field] = serde_json::Value::Null;
            assert_context_refused(&context);
        }
    }

    #[tokio::test]
    async fn local_inspection_skips_a_request_batch_of_another_operation() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        let (access, release) = local_request_batch("batch-operation-00000000001");
        log.append_request_batch(access)
            .await
            .expect("batch access appends");
        log.append_request_batch(release)
            .await
            .expect("batch release appends");
        append_local_operation(&log, "local-operation-0000000000000002").await;
        drop(log);

        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("a batch entry does not abort the read"),
        )
        .expect("view serializes");
        assert_eq!(
            value["operation"],
            serde_json::json!("local-operation-0000000000000002")
        );
        assert_eq!(value["unmatchedEarlierOperations"], serde_json::json!(0));
    }

    #[tokio::test]
    async fn local_inspection_names_a_request_batch_as_the_last_operation() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        append_local_operation(&log, "local-operation-0000000000000001").await;
        let (access, release) = local_request_batch("batch-operation-00000000002");
        log.append_request_batch(access)
            .await
            .expect("batch access appends");
        log.append_request_batch(release)
            .await
            .expect("batch release appends");
        drop(log);

        assert!(
            matches!(
                last_local_audit_operation(&path),
                Err(EvidenceAuditError::RequestBatchOperation)
            ),
            "the view never passes an earlier operation off as the last one"
        );
    }

    #[tokio::test]
    async fn local_inspection_refuses_a_request_batch_entry_that_breaks_its_pairing() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        let (access, release) = local_request_batch("batch-operation-00000000001");
        log.append_request_batch(access.clone())
            .await
            .expect("batch access appends");
        log.append_request_batch(release)
            .await
            .expect("batch release appends");
        // An access after the operation's terminal entry is corrupt history.
        log.append_request_batch(access)
            .await
            .expect("late batch access appends");
        append_local_operation(&log, "local-operation-0000000000000002").await;
        drop(log);
        assert!(last_local_audit_operation(&path).is_err());
    }

    /// A two-item request batch as the sequential batch route writes it: one
    /// access entry per item, then one release entry naming both items.
    fn local_two_item_request_batch(operation: &str) -> Vec<EvidenceRequestBatchAuditEvent> {
        let (mut first, mut release) = local_request_batch(operation);
        let mut second = first.clone();
        second.event_id = format!("urn:ulid:{}", ulid::Ulid::generate());
        second.source_id = Some("source-b".to_owned());
        second.adapter_id = Some("adapter-b".to_owned());
        second.item_indices = Some(vec![1]);
        second.item_groups = Some(vec![request_batch_item_group(vec![1], '3')]);
        release.item_groups = Some(vec![
            request_batch_item_group(vec![0], '2'),
            request_batch_item_group(vec![1], '3'),
        ]);
        release.outcomes = Some(vec![
            EvidenceRequestBatchAuditOutcome {
                item_index: 0,
                outcome: EvidenceRequestBatchAuditOutcomeKind::EvidenceNotAvailable,
                evidence_id: None,
            },
            EvidenceRequestBatchAuditOutcome {
                item_index: 1,
                outcome: EvidenceRequestBatchAuditOutcomeKind::EvidenceNotAvailable,
                evidence_id: None,
            },
        ]);
        // Millisecond timestamps, strictly in the order the route writes.
        let start = chrono::Utc::now();
        for (offset, event) in [&mut first, &mut second, &mut release]
            .into_iter()
            .enumerate()
        {
            event.occurred_at = start
                .checked_add_signed(chrono::Duration::milliseconds(
                    i64::try_from(offset).expect("offset"),
                ))
                .expect("timestamp advances")
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        }
        vec![first, second, release]
    }

    #[tokio::test]
    async fn local_inspection_reads_retained_v2_and_refuses_cross_version_bounds_shapes() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let (log, _) = captured_log();

        let mut legacy_access = local_access(&log, "legacy-operation-000000000000001");
        legacy_access.execution_bounds = None;
        let legacy_release = local_release(&legacy_access);
        let mut legacy_batch = local_two_item_request_batch("legacy-batch-operation-00000001");
        for event in &mut legacy_batch {
            event.execution_bounds = None;
        }
        let current_access = local_access(&log, "current-operation-00000000000001");
        let current_release = local_release(&current_access);

        let mut entries = vec![
            raw_authorized_entry(LEGACY_AUDIT_SCHEMA, &legacy_access),
            raw_authorized_entry(LEGACY_AUDIT_SCHEMA, &legacy_release),
        ];
        entries.extend(
            legacy_batch
                .iter()
                .map(|event| raw_request_batch_entry(LEGACY_REQUEST_BATCH_AUDIT_SCHEMA, event)),
        );
        entries.extend([
            raw_authorized_entry(AUDIT_SCHEMA, &current_access),
            raw_authorized_entry(AUDIT_SCHEMA, &current_release),
        ]);
        append_raw_entries(&path, entries).await;

        let view = last_local_audit_operation(&path)
            .expect("retained v2 entries and current v3 entries read together");
        assert_eq!(view.operation, current_access.operation);

        let legacy_with_bounds = directory.path().join("legacy-with-bounds.jsonl");
        append_raw_entries(
            &legacy_with_bounds,
            vec![raw_authorized_entry(LEGACY_AUDIT_SCHEMA, &current_access)],
        )
        .await;
        assert!(last_local_audit_operation(&legacy_with_bounds).is_err());

        let mut current_without_bounds = current_access;
        current_without_bounds.execution_bounds = None;
        let current_without_bounds_path = directory.path().join("current-without-bounds.jsonl");
        append_raw_entries(
            &current_without_bounds_path,
            vec![raw_authorized_entry(AUDIT_SCHEMA, &current_without_bounds)],
        )
        .await;
        assert!(last_local_audit_operation(&current_without_bounds_path).is_err());
    }

    async fn read_after_request_batch(
        batch: Vec<EvidenceRequestBatchAuditEvent>,
    ) -> Result<LocalAuditOperationView, EvidenceAuditError> {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        for event in batch {
            log.append_request_batch(event)
                .await
                .expect("batch entry appends");
        }
        append_local_operation(&log, "local-operation-0000000000000002").await;
        drop(log);
        last_local_audit_operation(&path)
    }

    #[tokio::test]
    async fn local_inspection_accepts_a_coherent_multi_entry_request_batch() {
        let batch = local_two_item_request_batch("batch-operation-00000000001");
        let view = read_after_request_batch(batch)
            .await
            .expect("a coherent batch does not abort the read");
        assert_eq!(view.operation, "local-operation-0000000000000002");
        assert_eq!(view.unmatched_earlier_operations, 0);
    }

    #[tokio::test]
    async fn local_inspection_refuses_a_request_batch_whose_entries_disagree() {
        type Mutation = fn(&mut [EvidenceRequestBatchAuditEvent]);
        let incoherent: [(&str, Mutation); 11] = [
            ("requirement", |batch| {
                batch[2].requirement = "urn:example:requirement:other:v1".to_owned();
            }),
            ("requester", |batch| {
                batch[1].requester_pseudonym = format!("hmac-sha256:v1:{}", "9".repeat(64));
            }),
            ("assurance-profile", |batch| {
                batch[2].assurance_profile = AssuranceProfile::EvidenceGrade;
            }),
            ("bundle-revision", |batch| {
                batch[1].bundle_revision = format!("sha256:{}", "f".repeat(64));
            }),
            ("purpose", |batch| batch[2].purpose = "other".to_owned()),
            ("actor", |batch| {
                batch[1].actor_pseudonym = Some(format!("hmac-sha256:v1:{}", "8".repeat(64)));
            }),
            ("client", |batch| {
                batch[2].client_pseudonym = Some(format!("hmac-sha256:v1:{}", "7".repeat(64)));
            }),
            ("reversed-access-timestamps", |batch| {
                batch[1].occurred_at = "2000-01-01T00:00:00.000Z".to_owned();
            }),
            ("terminal-before-access", |batch| {
                batch[2].occurred_at = "2000-01-01T00:00:00.000Z".to_owned();
            }),
            ("item-subjects", |batch| {
                batch[2].item_groups = Some(vec![
                    request_batch_item_group(vec![0], '2'),
                    request_batch_item_group(vec![1], '4'),
                ]);
            }),
            ("execution-bounds", |batch| {
                batch[1].execution_bounds = Some(EvidenceExecutionBounds {
                    maximum_data_operations: 7,
                    deadline_milliseconds: 42_000,
                    maximum_response_bytes: 262_144,
                });
            }),
        ];
        for (name, mutate) in incoherent {
            let mut batch = local_two_item_request_batch("batch-operation-00000000001");
            mutate(&mut batch);
            let refused = read_after_request_batch(batch).await;
            assert!(
                matches!(
                    &refused,
                    Err(EvidenceAuditError::Audit(AuditError::Io(error)))
                        if error.kind() == ErrorKind::InvalidData
                ),
                "a batch whose {name} disagrees must fail the read: {refused:?}"
            );
        }
    }

    #[tokio::test]
    async fn local_inspection_counts_earlier_operations_left_unmatched() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        // A crashed request leaves its access entry with no terminal entry.
        log.append(local_access(&log, "local-operation-0000000000000001"))
            .await
            .expect("unmatched access appends");
        let (batch_access, _) = local_request_batch("batch-operation-00000000002");
        log.append_request_batch(batch_access)
            .await
            .expect("unmatched batch access appends");
        append_local_operation(&log, "local-operation-0000000000000003").await;
        drop(log);

        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("the last operation still reads"),
        )
        .expect("view serializes");
        assert_eq!(
            value["operation"],
            serde_json::json!("local-operation-0000000000000003")
        );
        assert_eq!(value["unmatchedEarlierOperations"], serde_json::json!(2));
    }

    #[tokio::test]
    async fn local_inspection_skips_a_terminal_whose_access_retention_removed() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        append_local_operation(&log, "local-operation-0000000000000001").await;
        append_local_operation(&log, "local-operation-0000000000000002").await;
        drop(log);
        let written = std::fs::read_to_string(&path).expect("audit file reads");
        let lines: Vec<&str> = written.lines().collect();
        assert_eq!(lines.len(), 4);

        // Retention deleted the older file holding the first access entry.
        std::fs::write(&path, format!("{}\n{}\n{}\n", lines[1], lines[2], lines[3]))
            .expect("oldest retained file");
        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("a cut stream still reads"),
        )
        .expect("view serializes");
        assert_eq!(
            value["operation"],
            serde_json::json!("local-operation-0000000000000002")
        );

        // Only the oldest retained file can begin inside an operation.
        let sealed = path.with_file_name("audit.jsonl.00000001");
        std::fs::write(&sealed, format!("{}\n{}\n", lines[2], lines[3])).expect("sealed file");
        std::fs::set_permissions(&sealed, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .expect("mode");
        std::fs::write(&path, format!("{}\n", lines[1])).expect("active file");
        assert!(last_local_audit_operation(&path).is_err());
    }

    #[tokio::test]
    async fn authorization_refusal_is_a_distinct_minimal_native_event() {
        let (log, captured) = captured_log();
        let operation = "local-refusal-000000000000000001";
        let event = local_authorization_refusal(&log, operation);
        event
            .validate_phase_fields()
            .expect("native refusal validates");

        let value = serde_json::to_value(&event).expect("refusal serializes");
        assert_eq!(
            value
                .as_object()
                .expect("refusal is an object")
                .keys()
                .collect::<Vec<_>>(),
            [
                "actorKind",
                "actorPseudonym",
                "assuranceProfile",
                "bundleRevision",
                "decision",
                "durationMilliseconds",
                "eventId",
                "occurredAt",
                "operation",
                "phase",
                "reason",
                "requesterPseudonym",
                "safeErrorCategory",
            ]
        );
        assert_eq!(value["phase"], serde_json::json!("denial"));
        assert_eq!(value["decision"], serde_json::json!("not-authorized"));
        assert_eq!(
            value["safeErrorCategory"],
            serde_json::json!("not-authorized")
        );
        let rendered = serde_json::to_string(&value).expect("refusal renders");
        for forbidden in [
            "requirement",
            "purpose",
            "authority",
            "subjects",
            "responseProtection",
            "sourceId",
            "adapterId",
            "nonce",
            "requestNonce",
            "raw-refused-requester-token-canary",
            "raw-refused-actor-token-canary",
        ] {
            assert!(!rendered.contains(forbidden), "event disclosed {forbidden}");
        }

        log.append_authorization_refusal(event)
            .await
            .expect("refusal appends");
        let entries = captured.entries();
        assert_eq!(entries.len(), 1, "a refusal is one entry");
        assert_eq!(
            entries[0]["schema"],
            serde_json::json!(AUTHORIZATION_REFUSAL_AUDIT_SCHEMA)
        );
        assert_eq!(entries[0]["phase"], serde_json::json!("response"));
        assert_eq!(entries[0]["correlation"], serde_json::json!(operation));
    }

    #[tokio::test]
    async fn local_inspection_reports_stopped_audit_that_retains_no_operation() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        drop(log);

        assert!(matches!(
            last_local_audit_operation(&path),
            Err(EvidenceAuditError::NoOperation)
        ));
    }

    #[tokio::test]
    async fn local_inspection_returns_a_standalone_refusal_as_the_last_operation() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        append_local_operation(&log, "local-operation-0000000000000001").await;
        let refusal_operation = "local-refusal-000000000000000002";
        log.append_authorization_refusal(local_authorization_refusal(&log, refusal_operation))
            .await
            .expect("refusal appends");
        drop(log);

        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("stopped local audit reads"),
        )
        .expect("view serializes");
        assert_eq!(value["operation"], serde_json::json!(refusal_operation));
        let events = value["events"].as_array().expect("events are an array");
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0]
                .as_object()
                .expect("refusal is an object")
                .keys()
                .collect::<Vec<_>>(),
            [
                "decision",
                "occurredAt",
                "phase",
                "requesterPseudonym",
                "safeErrorCategory",
            ]
        );
        assert_eq!(events[0]["phase"], serde_json::json!("denial"));
        assert_eq!(events[0]["decision"], serde_json::json!("not-authorized"));
        assert_eq!(
            events[0]["safeErrorCategory"],
            serde_json::json!("not-authorized")
        );
        let rendered = serde_json::to_string(&value).expect("view renders");
        for forbidden in [
            "assuranceProfile",
            "actorPseudonym",
            "bundleRevision",
            "durationMilliseconds",
            "requirement",
            "purpose",
            "authority",
            "subjects",
            "responseProtection",
            "sourceId",
            "adapterId",
        ] {
            assert!(!rendered.contains(forbidden), "view disclosed {forbidden}");
        }
    }

    #[tokio::test]
    async fn authorization_refusal_rejects_non_native_fields_and_values() {
        let (log, captured) = captured_log();

        for mutate in [
            |event: &mut EvidenceAuthorizationRefusalAuditEvent| {
                event.phase = AuditPhase::AccessAttempt;
            },
            |event: &mut EvidenceAuthorizationRefusalAuditEvent| {
                event.safe_error_category = "grant-mismatch".to_owned();
            },
        ] {
            let mut invalid =
                local_authorization_refusal(&log, "local-refusal-invalid-000000000001");
            mutate(&mut invalid);
            assert!(matches!(
                invalid.validate_phase_fields(),
                Err(EvidenceAuditError::InvalidEvent)
            ));
            assert!(matches!(
                log.append_authorization_refusal(invalid).await,
                Err(EvidenceAuditError::InvalidEvent)
            ));
        }
        assert!(captured.entries().is_empty());
    }

    #[tokio::test]
    async fn local_inspection_rejects_malformed_and_misfiled_entries() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let (log, _) = captured_log();
        let refusal = local_authorization_refusal(&log, "local-refusal-malformed-00000000001");
        let refusal_record = serde_json::to_value(&refusal).expect("refusal serializes");
        let access = local_access(&log, "local-refusal-malformed-00000000003");
        let access_record = serde_json::to_value(&access).expect("access serializes");
        let mut legacy_denial =
            serde_json::to_value(local_access(&log, "local-refusal-malformed-00000000002"))
                .expect("legacy event serializes");
        let legacy_object = legacy_denial
            .as_object_mut()
            .expect("legacy event is an object");
        legacy_object.insert("phase".to_owned(), serde_json::json!("denial"));
        legacy_object.insert("decision".to_owned(), serde_json::json!("not-authorized"));
        legacy_object.insert(
            "safeErrorCategory".to_owned(),
            serde_json::json!("not-authorized"),
        );

        let with_field = |record: &serde_json::Value, key: &str, value: serde_json::Value| {
            let mut record = record.clone();
            record
                .as_object_mut()
                .expect("record is an object")
                .insert(key.to_owned(), value);
            record
        };
        let mut refusal_without_category = refusal_record.clone();
        refusal_without_category
            .as_object_mut()
            .expect("refusal is an object")
            .remove("safeErrorCategory");
        let mut invalid_access = access.clone();
        invalid_access.decision = AuditDecision::Released;

        let refusal_operation = refusal.operation.clone();
        let access_operation = access.operation.clone();
        let malformed = [
            (
                "refusal-under-authorized-envelope-schema",
                AuditEntry::response(AUDIT_SCHEMA, &refusal_operation, refusal_record.clone()),
            ),
            (
                "authorized-under-refusal-envelope-schema",
                AuditEntry::request(
                    AUTHORIZATION_REFUSAL_AUDIT_SCHEMA,
                    &access_operation,
                    access_record.clone(),
                ),
            ),
            (
                "access-under-response-phase",
                AuditEntry::response(AUDIT_SCHEMA, &access_operation, access_record.clone()),
            ),
            (
                "refusal-under-request-phase",
                AuditEntry::request(
                    AUTHORIZATION_REFUSAL_AUDIT_SCHEMA,
                    &refusal_operation,
                    refusal_record.clone(),
                ),
            ),
            (
                "access-under-another-correlation",
                AuditEntry::request(AUDIT_SCHEMA, "another-operation", access_record.clone()),
            ),
            (
                "record-schema-field",
                AuditEntry::response(
                    AUTHORIZATION_REFUSAL_AUDIT_SCHEMA,
                    &refusal_operation,
                    with_field(
                        &refusal_record,
                        "schema",
                        serde_json::json!(AUTHORIZATION_REFUSAL_AUDIT_SCHEMA),
                    ),
                ),
            ),
            (
                "requirement",
                AuditEntry::response(
                    AUTHORIZATION_REFUSAL_AUDIT_SCHEMA,
                    &refusal_operation,
                    with_field(
                        &refusal_record,
                        "requirement",
                        serde_json::json!("urn:example:requirement:probe:v1"),
                    ),
                ),
            ),
            (
                "response-protection",
                AuditEntry::response(
                    AUTHORIZATION_REFUSAL_AUDIT_SCHEMA,
                    &refusal_operation,
                    with_field(
                        &refusal_record,
                        "responseProtection",
                        serde_json::json!("signed"),
                    ),
                ),
            ),
            (
                "missing-category",
                AuditEntry::response(
                    AUTHORIZATION_REFUSAL_AUDIT_SCHEMA,
                    &refusal_operation,
                    refusal_without_category,
                ),
            ),
            (
                "wrong-decision",
                AuditEntry::response(
                    AUTHORIZATION_REFUSAL_AUDIT_SCHEMA,
                    &refusal_operation,
                    with_field(&refusal_record, "decision", serde_json::json!("no-match")),
                ),
            ),
            (
                "legacy-full-shape",
                AuditEntry::response(
                    AUTHORIZATION_REFUSAL_AUDIT_SCHEMA,
                    "local-refusal-malformed-00000000002",
                    legacy_denial,
                ),
            ),
            (
                "invalid-native-event",
                AuditEntry::request(
                    AUDIT_SCHEMA,
                    &access_operation,
                    serde_json::to_value(invalid_access).expect("invalid event serializes"),
                ),
            ),
            (
                "request-batch-terminal-filed-as-request",
                AuditEntry::request(
                    REQUEST_BATCH_AUDIT_SCHEMA,
                    "operation-request-batch-audit",
                    serde_json::to_value(request_batch_event(
                        EvidenceRequestBatchAuditPhase::TerminalFailure,
                        EvidenceRequestBatchAuditDecision::Aborted,
                    ))
                    .expect("batch event serializes"),
                ),
            ),
            (
                "unknown-schema",
                AuditEntry::request(
                    "registry.evidence.audit/v1",
                    &access_operation,
                    access_record.clone(),
                ),
            ),
        ];

        for (name, entry) in malformed {
            let path = directory.path().join(format!("{name}.jsonl"));
            append_raw_entries(&path, vec![entry]).await;
            assert!(
                last_local_audit_operation(&path).is_err(),
                "misfiled entry {name} must fail closed"
            );
        }
    }

    #[tokio::test]
    async fn local_inspection_never_pairs_an_access_event_with_a_refusal() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("access-then-refusal.jsonl");
        let log = file_log(&path).await;
        let operation = "local-refusal-mixed-operation-0000001";
        log.append(local_access(&log, operation))
            .await
            .expect("access appends");
        log.append_authorization_refusal(local_authorization_refusal(&log, operation))
            .await
            .expect("refusal appends");
        drop(log);

        assert!(
            last_local_audit_operation(&path).is_err(),
            "a refusal is standalone and cannot close an authorized access event"
        );

        let path = directory.path().join("refusal-then-access.jsonl");
        let log = file_log(&path).await;
        log.append_authorization_refusal(local_authorization_refusal(&log, operation))
            .await
            .expect("refusal appends");
        log.append(local_access(&log, operation))
            .await
            .expect("access appends");
        drop(log);
        assert!(
            last_local_audit_operation(&path).is_err(),
            "an authorized operation cannot reuse a completed refusal operation id"
        );

        let path = directory.path().join("duplicate-refusal.jsonl");
        let log = file_log(&path).await;
        log.append_authorization_refusal(local_authorization_refusal(&log, operation))
            .await
            .expect("first refusal appends");
        log.append_authorization_refusal(local_authorization_refusal(&log, operation))
            .await
            .expect("second refusal appends");
        drop(log);
        assert!(
            last_local_audit_operation(&path).is_err(),
            "a completed refusal operation id cannot be reused"
        );
    }

    #[tokio::test]
    async fn local_inspection_uses_physical_last_record_across_heterogeneous_operations() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("authorized-terminal-last.jsonl");
        let log = file_log(&path).await;
        let authorized_operation = "local-interleaved-authorized-000000001";
        let access = local_access(&log, authorized_operation);
        let release = local_release(&access);
        log.append(access).await.expect("access appends");
        log.append_authorization_refusal(local_authorization_refusal(
            &log,
            "local-interleaved-refusal-0000000001",
        ))
        .await
        .expect("interleaved refusal appends");
        log.append(release).await.expect("release appends");
        drop(log);

        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("heterogeneous stopped audit reads"),
        )
        .expect("view serializes");
        assert_eq!(
            value["operation"],
            serde_json::json!(authorized_operation),
            "the physically last authorized terminal wins over an earlier refusal"
        );
        assert_eq!(value["events"].as_array().map(Vec::len), Some(2));

        let path = directory.path().join("refusal-last.jsonl");
        let log = file_log(&path).await;
        append_local_operation(&log, "local-heterogeneous-authorized-000001").await;
        let refusal_operation = "local-heterogeneous-refusal-000000001";
        log.append_authorization_refusal(local_authorization_refusal(&log, refusal_operation))
            .await
            .expect("last refusal appends");
        drop(log);

        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("heterogeneous stopped audit reads"),
        )
        .expect("view serializes");
        assert_eq!(
            value["operation"],
            serde_json::json!(refusal_operation),
            "the physically last refusal wins over an earlier authorized terminal"
        );
        assert_eq!(value["events"].as_array().map(Vec::len), Some(1));
    }

    #[tokio::test]
    async fn local_inspection_returns_one_closed_two_phase_view() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        let operation = "local-operation-0000000000000001";
        append_local_operation(&log, operation).await;
        drop(log);

        let view = last_local_audit_operation(&path).expect("stopped local audit reads");
        let value = serde_json::to_value(view).expect("view serializes");
        assert_eq!(
            value
                .as_object()
                .expect("view is an object")
                .keys()
                .collect::<Vec<_>>(),
            [
                "events",
                "operation",
                "schema",
                "unmatchedEarlierOperations"
            ]
        );
        assert_eq!(value["unmatchedEarlierOperations"], serde_json::json!(0));
        assert_eq!(
            value["schema"],
            serde_json::json!(LOCAL_AUDIT_OPERATION_VIEW_SCHEMA)
        );
        assert_eq!(value["operation"], serde_json::json!(operation));
        let events = value["events"].as_array().expect("events are an array");
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0]
                .as_object()
                .expect("access is an object")
                .keys()
                .collect::<Vec<_>>(),
            [
                "decision",
                "occurredAt",
                "phase",
                "purpose",
                "requesterPseudonym",
                "requirement",
                "responseProtection",
            ]
        );
        assert_eq!(events[0]["phase"], serde_json::json!("access-attempt"));
        assert_eq!(events[0]["decision"], serde_json::json!("authorized"));
        assert_eq!(
            events[1]
                .as_object()
                .expect("release is an object")
                .keys()
                .collect::<Vec<_>>(),
            [
                "decision",
                "disclosedConcepts",
                "evidenceId",
                "occurredAt",
                "phase",
                "purpose",
                "requesterPseudonym",
                "requirement",
                "responseProtection",
            ]
        );
        assert_eq!(events[1]["phase"], serde_json::json!("disclosure-release"));
        assert_eq!(events[1]["decision"], serde_json::json!("released"));

        let rendered = serde_json::to_string(&value).expect("view renders");
        for forbidden in [
            "assuranceProfile",
            "actorPseudonym",
            "grantPseudonym",
            "subjects",
            "lookup",
            "selectorBundlePseudonym",
            "sourceId",
            "adapterId",
            "durationMilliseconds",
            "signingKeyId",
            "bundleRevision",
            "raw-requester-token-canary",
            "raw-grant-token-canary",
            "raw-approver-token-canary",
            "raw-actor-token-canary",
            "person-id-raw-selector-canary",
            "source-private-canary",
            "adapter-private-canary",
        ] {
            assert!(!rendered.contains(forbidden), "view disclosed {forbidden}");
        }
    }

    #[tokio::test]
    async fn local_inspection_returns_every_source_stage_of_a_multi_stage_operation() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let operation = "local-multi-stage-operation-00000001";
        let stages = |log: &EvidenceAuditLog| {
            let search = local_access(log, operation);
            let mut fetch = search.clone();
            fetch.event_id = format!("urn:ulid:{}", ulid::Ulid::generate());
            fetch.occurred_at =
                chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            fetch.source_id = Some("fetch-source-private-canary".to_owned());
            fetch.adapter_id = Some("fetch-adapter-private-canary".to_owned());
            (search, fetch)
        };

        let path = directory.path().join("closed.jsonl");
        let log = file_log(&path).await;
        let (search, fetch) = stages(&log);
        let release = local_release(&fetch);
        for event in [search, fetch, release] {
            log.append(event).await.expect("stage appends");
        }
        drop(log);
        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("multi-stage operation reads"),
        )
        .expect("view serializes");
        assert_eq!(value["operation"], serde_json::json!(operation));
        let phases: Vec<_> = value["events"]
            .as_array()
            .expect("events are an array")
            .iter()
            .map(|event| event["phase"].clone())
            .collect();
        assert_eq!(
            phases,
            [
                serde_json::json!("access-attempt"),
                serde_json::json!("access-attempt"),
                serde_json::json!("disclosure-release"),
            ]
        );

        let path = directory.path().join("pending.jsonl");
        let log = file_log(&path).await;
        let (search, fetch) = stages(&log);
        log.append(search).await.expect("search appends");
        log.append(fetch).await.expect("fetch appends");
        drop(log);
        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("pending multi-stage operation reads"),
        )
        .expect("view serializes");
        assert_eq!(value["events"].as_array().map(Vec::len), Some(2));

        let path = directory.path().join("foreign-stage.jsonl");
        let log = file_log(&path).await;
        let (search, mut fetch) = stages(&log);
        fetch.purpose = "other:purpose".to_owned();
        log.append(search).await.expect("search appends");
        log.append(fetch).await.expect("foreign stage appends");
        drop(log);
        assert!(
            last_local_audit_operation(&path).is_err(),
            "a later stage must share the operation's context"
        );

        let path = directory.path().join("terminal-names-earlier-stage.jsonl");
        let log = file_log(&path).await;
        let (search, fetch) = stages(&log);
        let mut release = local_release(&fetch);
        release.source_id.clone_from(&search.source_id);
        release.adapter_id.clone_from(&search.adapter_id);
        for event in [search, fetch, release] {
            log.append(event).await.expect("stage appends");
        }
        drop(log);
        assert!(
            last_local_audit_operation(&path).is_err(),
            "the terminal entry names the last stage that ran"
        );
    }

    #[tokio::test]
    async fn local_inspection_skips_a_multi_stage_operation_whose_first_stage_retention_removed() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        let cut = "local-multi-stage-operation-00000002";
        let at = |second: u32| format!("2026-09-27T00:00:{second:02}.000Z");
        let mut stages = Vec::new();
        for (index, (source, adapter)) in [
            ("source-a", "adapter-a"),
            ("source-b", "adapter-b"),
            ("source-c", "adapter-b"),
        ]
        .into_iter()
        .enumerate()
        {
            let mut stage = local_access(&log, cut);
            stage.occurred_at = at(u32::try_from(index).expect("small index") * 3);
            stage.source_id = Some(source.to_owned());
            stage.adapter_id = Some(adapter.to_owned());
            stages.push(stage);
        }
        let mut release = local_release(&stages[2]);
        release.occurred_at = at(9);
        release.source_ids = Some(vec![
            "source-a".to_owned(),
            "source-b".to_owned(),
            "source-c".to_owned(),
        ]);
        release.adapter_ids = Some(vec![
            "adapter-a".to_owned(),
            "adapter-b".to_owned(),
            "adapter-b".to_owned(),
        ]);
        let other = "local-operation-0000000000000001";
        let mut other_access = local_access(&log, other);
        other_access.occurred_at = at(1);
        let mut other_release = local_release(&other_access);
        other_release.occurred_at = at(2);
        for event in [
            stages[0].clone(),
            other_access,
            other_release,
            stages[1].clone(),
            stages[2].clone(),
            release.clone(),
        ] {
            log.append(event).await.expect("entry appends");
        }
        drop(log);
        let written = std::fs::read_to_string(&path).expect("audit file reads");
        let lines: Vec<&str> = written.lines().collect();
        assert_eq!(lines.len(), 6);

        // Every stage retained: the operation reads in full.
        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("a complete operation reads"),
        )
        .expect("view serializes");
        assert_eq!(value["operation"], serde_json::json!(cut));
        assert_eq!(value["events"].as_array().map(Vec::len), Some(4));

        // Retention deleted the file holding the first stage. The later stages
        // do not make the operation whole, so it is neither inspectable nor
        // the last operation.
        let retained = lines[1..].join("\n") + "\n";
        std::fs::write(&path, &retained).expect("oldest retained file");
        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("a cut stream still reads"),
        )
        .expect("view serializes");
        assert_eq!(value["operation"], serde_json::json!(other));

        // Only the oldest retained file can begin inside an operation.
        let sealed = path.with_file_name("audit.jsonl.00000001");
        std::fs::write(&sealed, format!("{}\n{}\n", lines[1], lines[2])).expect("sealed file");
        std::fs::set_permissions(&sealed, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .expect("mode");
        std::fs::write(&path, lines[3..].join("\n") + "\n").expect("active file");
        assert!(last_local_audit_operation(&path).is_err());
        std::fs::remove_file(&sealed).expect("sealed file removes");

        // A retained sequence the terminal does not name is corrupt.
        let path = directory.path().join("foreign-stage.jsonl");
        let log = file_log(&path).await;
        let mut foreign = stages[1].clone();
        foreign.source_id = Some("source-d".to_owned());
        for event in [stages[0].clone(), foreign, stages[2].clone(), release] {
            log.append(event).await.expect("entry appends");
        }
        drop(log);
        assert!(
            last_local_audit_operation(&path).is_err(),
            "every retained stage must be one the terminal names"
        );
    }

    #[tokio::test]
    async fn local_inspection_selects_the_last_native_operation() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        append_local_operation(&log, "local-operation-0000000000000001").await;
        append_local_operation(&log, "local-operation-0000000000000002").await;
        drop(log);

        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("stopped local audit reads"),
        )
        .expect("view serializes");
        assert_eq!(
            value["operation"],
            serde_json::json!("local-operation-0000000000000002")
        );
        assert_eq!(value["events"].as_array().map(Vec::len), Some(2));
    }

    #[tokio::test]
    async fn local_inspection_reads_sealed_files_in_sequence_then_the_active_file() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        for index in 0..3u64 {
            let log = file_log(&path).await;
            append_local_operation(&log, &format!("local-operation-{index:016}")).await;
            drop(log);
            seal_active_file(&path, index + 1);
        }
        let log = file_log(&path).await;
        let operation = "local-operation-0000000000000003";
        let access = local_access(&log, operation);
        let release = local_release(&access);
        log.append(access).await.expect("access appends");
        drop(log);
        // The access attempt is sealed and its release lands in the active
        // file, so the view only closes if the files are read in order.
        seal_active_file(&path, 4);
        let log = file_log(&path).await;
        log.append(release).await.expect("release appends");
        drop(log);

        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("sealed and active files read"),
        )
        .expect("view serializes");
        assert_eq!(value["operation"], serde_json::json!(operation));
        assert_eq!(value["events"].as_array().map(Vec::len), Some(2));
    }

    #[tokio::test]
    async fn local_inspection_skips_another_stream_named_like_a_sealed_segment() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        append_local_operation(&log, "local-operation-0000000000000001").await;
        drop(log);
        // A stream configured at a sealed-looking name before such paths were
        // refused has its own lock; it is never this stream's history.
        let other = directory.path().join("audit.jsonl.00000001");
        for file in [
            other.clone(),
            directory.path().join("audit.jsonl.00000001.lock"),
        ] {
            std::fs::write(&file, "not an entry of this stream\n").expect("other stream");
            std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .expect("owner-only");
        }

        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("another stream's file is not read"),
        )
        .expect("view serializes");
        assert_eq!(
            value["operation"],
            serde_json::json!("local-operation-0000000000000001")
        );
    }

    #[tokio::test]
    async fn local_inspection_rejects_tampering_and_a_live_writer() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("live.jsonl");
        let live = file_log(&path).await;
        append_local_operation(&live, "local-operation-0000000000000001").await;
        assert!(
            matches!(
                last_local_audit_operation(&path),
                Err(EvidenceAuditError::Audit(AuditError::SinkLocked { .. }))
            ),
            "a live writer fails rather than yielding a partial view"
        );
        drop(live);
        last_local_audit_operation(&path).expect("the stopped file reads");

        rewrite_line(&path, 0, |line| line.replacen('{', "[", 1));
        assert!(
            last_local_audit_operation(&path).is_err(),
            "a line that is not an entry yields no view"
        );
    }

    /// The duplicate stands in for the copy a child process holds while this
    /// process is still starting it.
    #[tokio::test]
    async fn a_finished_inspection_releases_the_lock_a_starting_child_still_copies() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("inspected.jsonl");
        drop(file_log(&path).await);
        let lock = lock_stopped_audit_file(&AuditSegments::new(&path)).expect("reader lock");
        let copied = lock.0.try_clone().expect("copied descriptor");
        drop(lock);
        // The writer starts again: the finished reader no longer holds it out.
        drop(file_log(&path).await);
        drop(copied);
    }

    #[tokio::test]
    async fn local_inspection_rejects_a_torn_final_line_and_a_missing_active_file() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        append_local_operation(&log, "local-operation-0000000000000001").await;
        drop(log);
        let length = std::fs::metadata(&path).expect("audit metadata").len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_len(length - 8))
            .expect("final line is torn");
        assert!(
            last_local_audit_operation(&path).is_err(),
            "a torn final line yields no view"
        );

        let active_path = directory.path().join("missing-active.jsonl");
        let active = file_log(&active_path).await;
        append_local_operation(&active, "local-operation-0000000000000001").await;
        drop(active);
        std::fs::remove_file(&active_path).expect("active file is removed");
        assert!(
            last_local_audit_operation(&active_path).is_err(),
            "an absent active file yields no view"
        );
    }

    #[tokio::test]
    async fn local_inspection_refuses_a_symbolic_link() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let target = directory.path().join("target.jsonl");
        let log = file_log(&target).await;
        append_local_operation(&log, "local-operation-0000000000000001").await;
        drop(log);
        let link = directory.path().join("audit.jsonl");
        std::os::unix::fs::symlink(&target, &link).expect("active link is created");
        std::fs::copy(
            directory.path().join("target.jsonl.lock"),
            directory.path().join("audit.jsonl.lock"),
        )
        .expect("lock is copied");
        assert!(
            last_local_audit_operation(&link).is_err(),
            "the reader never follows a symbolic link"
        );
    }

    #[tokio::test]
    async fn local_inspection_fails_instead_of_truncating_at_any_bound() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        for index in 0..2 {
            append_local_operation(&log, &format!("local-operation-{index:016}")).await;
        }
        drop(log);
        seal_active_file(&path, 1);
        let log = file_log(&path).await;
        for index in 2..4 {
            append_local_operation(&log, &format!("local-operation-{index:016}")).await;
        }
        drop(log);
        last_local_audit_operation(&path).expect("the default bounds hold");

        let defaults = LocalAuditInspectionBounds::DEFAULT;
        for bounds in [
            LocalAuditInspectionBounds {
                maximum_segments: 1,
                ..defaults
            },
            LocalAuditInspectionBounds {
                maximum_records: 1,
                ..defaults
            },
            LocalAuditInspectionBounds {
                maximum_output_bytes: 1,
                ..defaults
            },
        ] {
            assert!(
                last_local_audit_operation_with_bounds(&path, bounds).is_err(),
                "a bound failure yields no truncated view"
            );
        }
    }

    fn rewrite_line(path: &Path, index: usize, rewrite: impl Fn(&str) -> String) {
        let contents = std::fs::read_to_string(path).expect("audit file reads");
        let mut lines: Vec<String> = contents.lines().map(str::to_owned).collect();
        lines[index] = rewrite(&lines[index]);
        let mut rewritten = lines.join("\n");
        rewritten.push('\n');
        std::fs::write(path, rewritten).expect("audit file rewrites");
    }

    /// Readiness reports on the destination, not on how busy the writer is.
    /// The fingerprint it compares is the one the writer advances on every
    /// append, so a probe that read it outside the writer's lock would see the
    /// service's own traffic as external mutation and flap under load.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn readiness_holds_while_appends_are_in_flight() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = Arc::new(file_log(&path).await);

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut writers = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let log = Arc::clone(&log);
            let stop = Arc::clone(&stop);
            writers.spawn(async move {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    log.append(event(&log)).await.expect("event appends");
                }
            });
        }

        // Probe often enough to land inside a durable write rather than only in
        // the gaps between them, which is the window the race lives in.
        let mut probes = 0usize;
        let mut unready = 0usize;
        for _ in 0..200 {
            if log.ready().await {
                probes += 1;
            } else {
                unready += 1;
            }
            tokio::task::yield_now().await;
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        while let Some(result) = writers.join_next().await {
            result.expect("writer task joins");
        }

        assert_eq!(
            unready, 0,
            "readiness stayed true through {probes} probes but reported unready {unready} times while the service was writing its own audit records"
        );
    }

    /// The point of group commit: appends that arrive while a durable write is
    /// in flight join the next one instead of each paying their own `fsync`.
    #[tokio::test]
    async fn concurrent_appends_share_durable_writes() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = Arc::new(file_log(&path).await);

        const APPENDS: usize = 64;
        let mut appends = tokio::task::JoinSet::new();
        for _ in 0..APPENDS {
            let log = Arc::clone(&log);
            appends.spawn(async move { log.append(event(&log)).await.expect("event appends") });
        }
        while let Some(result) = appends.join_next().await {
            result.expect("append task joins");
        }

        let writes = log.durable_writes();
        assert!(
            writes < APPENDS,
            "concurrent appends must share durable writes, saw {writes} for {APPENDS} records"
        );
        assert_eq!(
            std::fs::read_to_string(&path)
                .expect("audit reads")
                .lines()
                .count(),
            APPENDS,
            "batching must not drop or duplicate a record"
        );
    }

    /// A durable write that fails leaves the writer unable to say what reached
    /// the disk, so it must refuse everything afterwards.
    #[tokio::test]
    async fn a_failed_durable_write_stops_the_writer() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        log.append(event(&log)).await.expect("event appends");
        assert!(log.ready().await);

        // Truncating through a second handle leaves the writer's pinned handle
        // valid but the file no longer the one it fingerprinted.
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("external truncation opens");

        assert!(
            log.append(event(&log)).await.is_err(),
            "an externally modified file fails the write"
        );
        assert!(
            log.append(event(&log)).await.is_err(),
            "the writer stays stopped"
        );
        assert!(
            !log.ready().await,
            "a stopped writer never reports itself ready again"
        );
    }

    /// Callers wait for a batch they did not write, so a batch that fails has
    /// to hand every one of them the failure. Waiting on a durable write that
    /// will never arrive would hang the request that asked for the audit
    /// record, which is a worse outcome than refusing it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stopped_writer_fails_concurrent_waiters_instead_of_hanging_them() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = Arc::new(file_log(&path).await);
        log.append(event(&log)).await.expect("event appends");
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("external truncation opens");
        assert!(
            log.append(event(&log)).await.is_err(),
            "an externally modified file fails the write"
        );

        let mut waiters = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let log = Arc::clone(&log);
            waiters.spawn(async move { log.append(event(&log)).await });
        }
        let outcomes = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let mut outcomes = Vec::new();
            while let Some(result) = waiters.join_next().await {
                outcomes.push(result.expect("append task joins"));
            }
            outcomes
        })
        .await
        .expect("a stopped writer answers every waiter rather than hanging one");

        assert_eq!(outcomes.len(), 32);
        assert!(
            outcomes.iter().all(Result::is_err),
            "every waiter is told the writer stopped"
        );
    }
    #[test]
    fn audit_authority_binding_is_complete_and_coherent_across_phases() {
        let revision = format!("sha256:{}", "a".repeat(64));
        let digest = format!("sha256:{}", "b".repeat(64));
        let mut access = fixture_multi_stage_release();
        access.phase = AuditPhase::AccessAttempt;
        access.decision = AuditDecision::Authorized;
        access.disclosed_concepts = None;
        access.evidence_id = None;
        access.evidence_ids = None;
        access.signing_key_id = None;
        access.source_ids = None;
        access.adapter_ids = None;
        access.execution_bounds = Some(test_execution_bounds());
        access.authority_revision = Some(revision.clone());
        access.effective_grant_digest = Some(digest.clone());
        assert!(access.validate_phase_fields().is_ok());
        let mut terminal = access.clone();
        assert!(same_operation_context(&access, &terminal));
        terminal.authority_revision = Some(format!("sha256:{}", "c".repeat(64)));
        assert!(!same_operation_context(&access, &terminal));
        terminal = access.clone();
        terminal.effective_grant_digest = Some(format!("sha256:{}", "d".repeat(64)));
        assert!(!same_operation_context(&access, &terminal));
        terminal = access.clone();
        terminal.effective_grant_digest = None;
        assert!(terminal.validate_phase_fields().is_err());
        let view = serde_json::to_value(LocalAuditOperationEvent::from(&access)).unwrap();
        assert_eq!(view["authorityRevision"], revision);
        assert_eq!(view["effectiveGrantDigest"], digest);
        let mut batch = local_two_item_request_batch("authority-batch-context");
        for entry in &mut batch {
            entry.authority_revision = Some(revision.clone());
            entry.effective_grant_digest = Some(digest.clone());
        }
        assert!(coherent_request_batch_entries(&batch[0], &batch[1]));
        batch[1].authority_revision = Some(format!("sha256:{}", "c".repeat(64)));
        assert!(!coherent_request_batch_entries(&batch[0], &batch[1]));
    }

    fn public_check_event(
        phase: AuditPhase,
        decision: PublicCheckAuditDecision,
    ) -> EvidencePublicCheckAuditEvent {
        let mut event = EvidencePublicCheckAuditEvent::new(
            AssuranceProfile::Production,
            "operation-public-check-audit".to_owned(),
            phase,
            "urn:example:requirement:certificate-status:v1".to_owned(),
            format!("sha256:{}", "0".repeat(64)),
            format!("sha256:{}", "a".repeat(64)),
            format!("sha256:{}", "b".repeat(64)),
            "certificate-check".to_owned(),
            AuditSubject {
                role: "certificate".to_owned(),
                selector_profile: "certificate-number".to_owned(),
                selector_bundle_pseudonym: Some(format!("hmac-sha256:v1:{}", "c".repeat(64))),
            },
            "certificate-record".to_owned(),
            "synthetic-register".to_owned(),
            decision,
            7,
        );
        match phase {
            AuditPhase::AccessAttempt => event.execution_bounds = Some(test_execution_bounds()),
            AuditPhase::DisclosureRelease => {
                event.disclosed_concepts = Some(vec![
                    "urn:example:concept:certificate-status:v1".to_owned(),
                    "urn:example:concept:certificate-printed:v1".to_owned(),
                ]);
            }
            AuditPhase::Denial | AuditPhase::TransientFailure => {
                event.safe_error_category = Some("evidence-unavailable".to_owned());
            }
        }
        event
    }

    fn public_check_events() -> Vec<EvidencePublicCheckAuditEvent> {
        use PublicCheckAuditDecision as Decision;
        vec![
            public_check_event(AuditPhase::AccessAttempt, Decision::Authorized),
            public_check_event(AuditPhase::DisclosureRelease, Decision::Released),
            public_check_event(AuditPhase::Denial, Decision::NoMatch),
            public_check_event(AuditPhase::Denial, Decision::Ambiguous),
            public_check_event(AuditPhase::Denial, Decision::Unresolved),
            public_check_event(AuditPhase::Denial, Decision::FactMissing),
            public_check_event(AuditPhase::Denial, Decision::CodeMismatch),
            public_check_event(AuditPhase::TransientFailure, Decision::DependencyFailure),
            public_check_event(AuditPhase::TransientFailure, Decision::EvaluationFailure),
        ]
    }

    #[test]
    fn public_check_audit_shapes_are_closed_per_phase() {
        use PublicCheckAuditDecision as Decision;
        for event in public_check_events() {
            assert!(
                event.validate_phase_fields().is_ok(),
                "{:?} {:?} is a native shape",
                event.phase,
                event.decision
            );
            let record = serde_json::to_value(&event).expect("public-check event serializes");
            for absent in [
                "requesterPseudonym",
                "actorKind",
                "actorPseudonym",
                "clientPseudonym",
                "authority",
                "responseProtection",
                "evidenceId",
                "signingKeyId",
            ] {
                assert!(record.get(absent).is_none(), "{absent} is never recorded");
            }
            assert_eq!(record["reason"], "public-check.activated");
        }

        let invalid = |mutate: &dyn Fn(&mut EvidencePublicCheckAuditEvent)| {
            let mut event = public_check_event(AuditPhase::Denial, Decision::CodeMismatch);
            mutate(&mut event);
            event.validate_phase_fields().is_err()
        };
        assert!(invalid(&|event| event.decision = Decision::Released));
        assert!(invalid(
            &|event| event.decision = Decision::DependencyFailure
        ));
        assert!(invalid(&|event| event.safe_error_category = None));
        assert!(invalid(
            &|event| event.execution_bounds = Some(test_execution_bounds())
        ));
        assert!(invalid(&|event| {
            event.disclosed_concepts =
                Some(vec!["urn:example:a".to_owned(), "urn:example:b".to_owned()]);
        }));
        assert!(invalid(
            &|event| event.reason = "authorization.allowed".to_owned()
        ));
        assert!(invalid(
            &|event| event.subjects[0].selector_bundle_pseudonym = None
        ));
        assert!(invalid(&|event| {
            let subject = event.subjects[0].clone();
            event.subjects.push(subject);
        }));
        assert!(invalid(
            &|event| event.authority_revision = "sha256:short".to_owned()
        ));
        assert!(invalid(&|event| event.operation = "short".to_owned()));
        assert!(invalid(&|event| event.source_id = "Not A Name".to_owned()));

        let mut release = public_check_event(AuditPhase::DisclosureRelease, Decision::Released);
        release.disclosed_concepts = Some(vec!["urn:example:concept:only-one".to_owned()]);
        assert!(
            release.validate_phase_fields().is_err(),
            "both concepts are named"
        );
        release.disclosed_concepts = Some(vec![
            "urn:example:concept:same".to_owned(),
            "urn:example:concept:same".to_owned(),
        ]);
        assert!(
            release.validate_phase_fields().is_err(),
            "concepts are distinct"
        );

        let mut access = public_check_event(AuditPhase::AccessAttempt, Decision::Authorized);
        access.execution_bounds = None;
        assert!(
            access.validate_phase_fields().is_err(),
            "access records its bounds"
        );
    }

    #[test]
    fn public_check_audit_contract_schema_accepts_each_shape_and_rejects_mixed_ones() {
        use PublicCheckAuditDecision as Decision;
        let validator = audit_validator(PUBLIC_CHECK_AUDIT_SCHEMA);

        for event in public_check_events() {
            let record = serde_json::to_value(&event).expect("public-check event serializes");
            assert!(
                validator.is_valid(&record),
                "{:?} {:?} matches the published schema",
                event.phase,
                event.decision
            );
        }

        let mut mixed = serde_json::to_value(public_check_event(
            AuditPhase::Denial,
            Decision::CodeMismatch,
        ))
        .expect("public-check event serializes");
        mixed["disclosedConcepts"] = serde_json::json!([
            "urn:example:concept:certificate-status:v1",
            "urn:example:concept:certificate-printed:v1"
        ]);
        assert!(!validator.is_valid(&mixed), "a miss discloses nothing");

        let mut released_miss = serde_json::to_value(public_check_event(
            AuditPhase::DisclosureRelease,
            Decision::Released,
        ))
        .expect("public-check event serializes");
        released_miss["decision"] = serde_json::json!("code-mismatch");
        assert!(!validator.is_valid(&released_miss));

        let mut with_requester = serde_json::to_value(public_check_event(
            AuditPhase::AccessAttempt,
            Decision::Authorized,
        ))
        .expect("public-check event serializes");
        with_requester["requesterPseudonym"] =
            serde_json::json!(format!("hmac-sha256:v1:{}", "d".repeat(64)));
        assert!(
            !validator.is_valid(&with_requester),
            "no caller is recorded"
        );
    }

    #[tokio::test]
    async fn public_check_entries_carry_their_own_schema_phase_and_correlation() {
        use PublicCheckAuditDecision as Decision;
        let (log, captured) = captured_log();
        log.append_public_check(public_check_event(
            AuditPhase::AccessAttempt,
            Decision::Authorized,
        ))
        .await
        .expect("access appends");
        log.append_public_check(public_check_event(
            AuditPhase::Denial,
            Decision::CodeMismatch,
        ))
        .await
        .expect("miss appends");
        let entries = captured.entries();
        assert_eq!(entries.len(), 2);
        for (entry, phase) in entries.iter().zip(["request", "response"]) {
            assert_eq!(entry["schema"], PUBLIC_CHECK_AUDIT_SCHEMA);
            assert_eq!(entry["phase"], phase);
            assert_eq!(entry["correlation"], "operation-public-check-audit");
        }
        assert_eq!(entries[1]["record"]["decision"], "code-mismatch");

        let mut invalid = public_check_event(AuditPhase::Denial, Decision::NoMatch);
        invalid.safe_error_category = None;
        assert!(log.append_public_check(invalid).await.is_err());
        assert_eq!(
            captured.entries().len(),
            2,
            "an invalid record is never written"
        );
    }
    fn local_public_check_event(
        operation: &str,
        phase: AuditPhase,
        decision: PublicCheckAuditDecision,
    ) -> EvidencePublicCheckAuditEvent {
        let mut event = public_check_event(phase, decision);
        event.assurance_profile = AssuranceProfile::Local;
        event.operation = operation.to_owned();
        event
    }

    fn raw_public_check_entry(event: &EvidencePublicCheckAuditEvent) -> AuditEntry {
        let record = serde_json::to_value(event).expect("public-check event serializes");
        if event.phase == AuditPhase::AccessAttempt {
            AuditEntry::request(PUBLIC_CHECK_AUDIT_SCHEMA, &event.operation, record)
        } else {
            AuditEntry::response(PUBLIC_CHECK_AUDIT_SCHEMA, &event.operation, record)
        }
    }

    #[test]
    fn public_check_trace_id_is_optional_and_canonical_only_on_access() {
        use serde_json::json;
        use PublicCheckAuditDecision as Decision;
        let validator = audit_validator(PUBLIC_CHECK_AUDIT_SCHEMA);
        let entry =
            |phase, decision| stored(raw_public_check_entry(&public_check_event(phase, decision)));
        let access = || entry(AuditPhase::AccessAttempt, Decision::Authorized);
        let trace = json!("0123456789abcdef0123456789abcdef");
        let mut traced = access();
        assert!(traced.record.get("traceId").is_none());
        traced.record["traceId"] = trace.clone();
        assert!(validator.is_valid(&traced.record));
        let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
        collector
            .collect(traced)
            .expect("traced public check collects");
        collector
            .collect(entry(AuditPhase::DisclosureRelease, Decision::Released))
            .expect("untraced release pairs");

        for (field, invalid) in [
            ("traceId", json!(null)),
            ("traceId", json!("00000000000000000000000000000000")),
            ("traceId", json!("0123456789ABCDEF0123456789ABCDEF")),
            (
                "traceId",
                json!("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"),
            ),
            ("callContext", service_call_context()),
        ] {
            let mut entry = access();
            entry.record[field] = invalid;
            assert!(!validator.is_valid(&entry.record));
            let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
            assert_invalid_entry(&mut collector, entry);
        }
        for event in public_check_events() {
            if event.phase != AuditPhase::AccessAttempt {
                let mut terminal = stored(raw_public_check_entry(&event));
                terminal.record["traceId"] = trace.clone();
                assert!(!validator.is_valid(&terminal.record));
                let mut collector = LocalAuditCollector::new(LocalAuditInspectionBounds::DEFAULT);
                collector
                    .collect(access())
                    .expect("historical access collects");
                assert_invalid_entry(&mut collector, terminal);
            }
        }
    }

    #[tokio::test]
    async fn local_inspection_reads_a_released_public_check_without_its_subject() {
        use PublicCheckAuditDecision as Decision;
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        let operation = "local-public-check-0000000000000001";
        for (phase, decision) in [
            (AuditPhase::AccessAttempt, Decision::Authorized),
            (AuditPhase::DisclosureRelease, Decision::Released),
        ] {
            log.append_public_check(local_public_check_event(operation, phase, decision))
                .await
                .expect("public-check event appends");
        }
        drop(log);

        let view = last_local_audit_operation(&path).expect("a public check reads");
        let value = serde_json::to_value(view).expect("view serializes");
        assert_eq!(value["operation"], serde_json::json!(operation));
        assert_eq!(value["unmatchedEarlierOperations"], serde_json::json!(0));
        let events = value["events"].as_array().expect("events are an array");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["phase"], "access-attempt");
        assert_eq!(events[0]["decision"], "authorized");
        assert_eq!(events[1]["phase"], "disclosure-release");
        assert_eq!(events[1]["decision"], "released");
        assert_eq!(
            events[1]["disclosedConcepts"],
            serde_json::json!([
                "urn:example:concept:certificate-status:v1",
                "urn:example:concept:certificate-printed:v1"
            ])
        );
        for event in events {
            assert_eq!(
                event["requirement"],
                "urn:example:requirement:certificate-status:v1"
            );
            assert_eq!(event["purpose"], "certificate-check");
            assert_eq!(event["sourceId"], "certificate-record");
            assert_eq!(event["adapterId"], "synthetic-register");
            assert!(event["occurredAt"].is_string());
        }
        // The view never carries the presented subject, even as a pseudonym.
        let rendered = value.to_string();
        for protected in [
            "subjects",
            "selector",
            "hmac-sha256",
            "durationMilliseconds",
        ] {
            assert!(!rendered.contains(protected), "view disclosed {protected}");
        }
    }

    #[tokio::test]
    async fn local_inspection_reads_every_public_check_miss_and_failure() {
        use PublicCheckAuditDecision as Decision;
        let directory = tempfile::tempdir().expect("temporary directory");
        let terminals = [
            (AuditPhase::Denial, Decision::NoMatch, "no-match"),
            (AuditPhase::Denial, Decision::Ambiguous, "ambiguous"),
            (AuditPhase::Denial, Decision::Unresolved, "unresolved"),
            (AuditPhase::Denial, Decision::FactMissing, "fact-missing"),
            (AuditPhase::Denial, Decision::CodeMismatch, "code-mismatch"),
            (
                AuditPhase::TransientFailure,
                Decision::DependencyFailure,
                "dependency-failure",
            ),
            (
                AuditPhase::TransientFailure,
                Decision::EvaluationFailure,
                "evaluation-failure",
            ),
        ];
        for (index, (phase, decision, wire)) in terminals.into_iter().enumerate() {
            let path = directory.path().join(format!("audit-{index}.jsonl"));
            let log = file_log(&path).await;
            let operation = format!("local-public-check-miss-{index:08}");
            for (phase, decision) in [
                (AuditPhase::AccessAttempt, Decision::Authorized),
                (phase, decision),
            ] {
                log.append_public_check(local_public_check_event(&operation, phase, decision))
                    .await
                    .expect("public-check event appends");
            }
            drop(log);
            let value = serde_json::to_value(
                last_local_audit_operation(&path).expect("a public check miss reads"),
            )
            .expect("view serializes");
            let events = value["events"].as_array().expect("events are an array");
            assert_eq!(events.len(), 2, "{wire}");
            assert_eq!(events[1]["decision"], wire);
            assert_eq!(events[1]["safeErrorCategory"], "evidence-unavailable");
            assert!(events[1].get("disclosedConcepts").is_none(), "{wire}");
        }
    }

    #[tokio::test]
    async fn local_inspection_reports_a_public_check_with_no_terminal_entry() {
        use PublicCheckAuditDecision as Decision;
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("audit.jsonl");
        let log = file_log(&path).await;
        let finished = "local-public-check-finished-00000001";
        let open = "local-public-check-open-0000000001";
        for (operation, phase, decision) in [
            (finished, AuditPhase::AccessAttempt, Decision::Authorized),
            (finished, AuditPhase::Denial, Decision::NoMatch),
            (open, AuditPhase::AccessAttempt, Decision::Authorized),
        ] {
            log.append_public_check(local_public_check_event(operation, phase, decision))
                .await
                .expect("public-check event appends");
        }
        drop(log);
        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("an open public check reads"),
        )
        .expect("view serializes");
        assert_eq!(value["operation"], serde_json::json!(open));
        assert_eq!(value["events"].as_array().map(Vec::len), Some(1));
        assert_eq!(value["unmatchedEarlierOperations"], serde_json::json!(0));

        let path = directory.path().join("earlier-open.jsonl");
        let log = file_log(&path).await;
        for (operation, phase, decision) in [
            (open, AuditPhase::AccessAttempt, Decision::Authorized),
            (finished, AuditPhase::AccessAttempt, Decision::Authorized),
            (finished, AuditPhase::Denial, Decision::NoMatch),
        ] {
            log.append_public_check(local_public_check_event(operation, phase, decision))
                .await
                .expect("public-check event appends");
        }
        drop(log);
        let value = serde_json::to_value(
            last_local_audit_operation(&path).expect("an earlier open check is counted"),
        )
        .expect("view serializes");
        assert_eq!(value["operation"], serde_json::json!(finished));
        assert_eq!(value["unmatchedEarlierOperations"], serde_json::json!(1));
    }

    #[tokio::test]
    async fn local_inspection_refuses_incoherent_public_check_history() {
        use PublicCheckAuditDecision as Decision;
        let directory = tempfile::tempdir().expect("temporary directory");
        let operation = "local-public-check-incoherent-0001";
        let access =
            || local_public_check_event(operation, AuditPhase::AccessAttempt, Decision::Authorized);
        let terminal =
            || local_public_check_event(operation, AuditPhase::Denial, Decision::NoMatch);

        let mut cases: Vec<(&str, Vec<EvidencePublicCheckAuditEvent>)> = Vec::new();
        let mut other_purpose = terminal();
        other_purpose.purpose = "other-purpose".to_owned();
        cases.push((
            "a terminal under another purpose",
            vec![access(), other_purpose],
        ));
        let mut other_source = terminal();
        other_source.source_id = "other-source".to_owned();
        cases.push((
            "a terminal naming another source",
            vec![access(), other_source],
        ));
        let mut other_authority = terminal();
        other_authority.authority_revision = format!("sha256:{}", "d".repeat(64));
        cases.push((
            "a terminal under another authority",
            vec![access(), other_authority],
        ));
        let mut other_subject = terminal();
        other_subject.subjects[0].selector_bundle_pseudonym =
            Some(format!("hmac-sha256:v1:{}", "e".repeat(64)));
        cases.push((
            "a terminal about another subject",
            vec![access(), other_subject],
        ));
        let mut earlier = terminal();
        earlier.occurred_at = "2000-01-01T00:00:00.000Z".to_owned();
        cases.push(("a terminal before its access", vec![access(), earlier]));
        cases.push(("two terminals", vec![access(), terminal(), terminal()]));
        cases.push(("two accesses", vec![access(), access()]));
        cases.push(("a terminal without its access", vec![terminal()]));
        let mut production = access();
        production.assurance_profile = AssuranceProfile::Production;
        cases.push(("a production entry in a local history", vec![production]));

        for (index, (label, events)) in cases.into_iter().enumerate() {
            let path = directory.path().join(format!("incoherent-{index}.jsonl"));
            append_raw_entries(&path, events.iter().map(raw_public_check_entry).collect()).await;
            assert!(last_local_audit_operation(&path).is_err(), "{label}");
        }

        let path = directory.path().join("wrong-shape.jsonl");
        let mut without_category = terminal();
        without_category.safe_error_category = None;
        append_raw_entries(
            &path,
            vec![
                raw_public_check_entry(&access()),
                raw_public_check_entry(&without_category),
            ],
        )
        .await;
        assert!(
            last_local_audit_operation(&path).is_err(),
            "an invalid shape"
        );

        let path = directory.path().join("wrong-envelope.jsonl");
        let record = serde_json::to_value(access()).expect("access serializes");
        append_raw_entries(
            &path,
            vec![AuditEntry::response(
                PUBLIC_CHECK_AUDIT_SCHEMA,
                operation,
                record,
            )],
        )
        .await;
        assert!(
            last_local_audit_operation(&path).is_err(),
            "a response-phase access"
        );

        let path = directory.path().join("wrong-correlation.jsonl");
        let record = serde_json::to_value(access()).expect("access serializes");
        append_raw_entries(
            &path,
            vec![AuditEntry::request(
                PUBLIC_CHECK_AUDIT_SCHEMA,
                "another-operation-0000000001",
                record,
            )],
        )
        .await;
        assert!(
            last_local_audit_operation(&path).is_err(),
            "a foreign correlation"
        );

        let path = directory.path().join("shared-operation.jsonl");
        let log = file_log(&path).await;
        let authorized = local_access(&log, operation);
        drop(log);
        append_raw_entries(
            &path,
            vec![
                raw_authorized_entry(AUDIT_SCHEMA, &authorized),
                raw_public_check_entry(&access()),
            ],
        )
        .await;
        assert!(
            last_local_audit_operation(&path).is_err(),
            "one operation identifier belongs to one record family"
        );
    }
}
