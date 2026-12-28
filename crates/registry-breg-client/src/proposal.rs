// SPDX-License-Identifier: Apache-2.0
//! Distinct Proposal resources and exact, caller-controlled transition attempts.

use crate::{
    client::{fixed_operation_segments, validate_record_uuid, ProblemContext},
    metadata::valid_metadata_identifier,
    *,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zeroize::Zeroizing;

mod additions;
mod forms;
mod messages;
pub use forms::{BRegProposalForm, BRegProposalFormEntry};
pub use messages::{
    BRegProposalMessage, BRegProposalMessageOutcome, BRegProposalMessagePage,
    BRegProposalMessageSide, BRegProposalMessageTarget, BRegProposalMessages,
};
mod asks;
pub use asks::{
    BRegProposalAnswerRequest, BRegProposalAsk, BRegProposalAskAnswer, BRegProposalAskState,
    BRegProposalAskWant,
};
mod observation;
mod receipts;
pub use observation::{BRegProposalDisposition, BRegProposalObservation};
pub use receipts::BRegProposalSettlement;
mod response;
mod review_asks;
mod review_document;
pub use additions::{BRegProposalAddition, BRegProposalAdditionSlot};
pub use review_asks::{
    BRegProposalReviewAnswer, BRegProposalReviewAnswerDocument, BRegProposalReviewAnswerDownload,
    BRegProposalReviewAsk,
};

// Mirrors MAX_PROPOSAL_SNAPSHOT_BYTES in registry-breg::proposal_store.
// The client does not depend on the runtime.
const MAXIMUM_PROPOSAL_INPUT_BYTES: usize = 3 * 1024 * 1024;

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegRecoveryHint {
    Refresh,
    Revise,
    Retry,
    Rebase,
    Cancel,
    CorrectInput,
    ReceiptOnly,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegAvailabilityReason {
    PendingReview,
    ReviewRejected,
    ReviewChangesRequested,
    ReviewEnded,
    StaleRevision,
    PackageChanged,
    TargetOutsideParty,
    TransferRefused,
    DependencyOutage,
    InvalidInput,
    AlreadyApplied,
    LimitReached,
    ApplicationPending,
    AttachmentRequired,
    AttachmentNotAllowed,
    AttachmentDocumentType,
    AttachmentPending,
    AskAnswered,
    AskClosed,
    AskDuePassed,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegAvailability {
    pub available: bool,
    pub observed_revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<BRegAvailabilityReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<BRegRecoveryHint>,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegProposalState {
    Draft,
    Submitted,
    Applied,
    Cancelled,
    Rejected,
}

/// Who is expected to act next, derived by BReg from the state, the review
/// outcome and application progress.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegProposalTurn {
    Party,
    Official,
    Nobody,
}

/// The server's current display status, paired with its turn rule.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegProposalStatus {
    Draft,
    AwaitingParty,
    InReview,
    Approved,
    Processing,
    Applied,
    Rejected,
    Cancelled,
}

fn present_proposal_status<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BRegProposalStatus>, D::Error> {
    BRegProposalStatus::deserialize(deserializer).map(Some)
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegProposalDecisionStatus {
    Approved,
    Rejected,
    ChangesRequested,
    Answered,
}

/// The review decision on one submission. The public reason is the only
/// reviewer text BReg serves.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalDecision {
    pub status: BRegProposalDecisionStatus,
    pub decided_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_reason: Option<String>,
}
/// Why the review authority refused to take the current submission. BReg
/// names only these codes and never copies the authority's own text.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BRegProposalHandoffRefusal {
    #[serde(rename = "review.initiator-required")]
    InitiatorRequired,
    #[serde(rename = "review.initiator-excluded")]
    InitiatorExcluded,
    #[serde(rename = "review.policy-mismatch")]
    PolicyMismatch,
    #[serde(rename = "review.refused")]
    Refused,
}
impl BRegProposalHandoffRefusal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InitiatorRequired => "review.initiator-required",
            Self::InitiatorExcluded => "review.initiator-excluded",
            Self::PolicyMismatch => "review.policy-mismatch",
            Self::Refused => "review.refused",
        }
    }
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HandoffRefusalMember {
    code: BRegProposalHandoffRefusal,
}
fn valid_decision(decision: &BRegProposalDecision) -> bool {
    proposal_instant(&decision.decided_at).is_some()
        && decision
            .public_reason
            .as_deref()
            .is_none_or(|reason| registry_review_protocol::check_public_reason(reason).is_ok())
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegProposalApplicationState {
    AwaitingReview,
    Pending,
    Applying,
    Blocked,
    Applied,
    Cancelled,
    Rejected,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegProposalApplicationMode {
    Automatic,
    Manual,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegProposalApplicationReason {
    PackageChanged,
    DependencyOutage,
    EvidenceNotAccepted,
    LeaseExpired,
    ApplicationRefused,
    TargetOutsideParty,
    TransferRefused,
    AttemptsExhausted,
    IdentifierExhausted,
}
/// What a caller does about application progress. Review outcomes are
/// reported by Apply availability, never here.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegApplicationRecoveryHint {
    Revise,
    Retry,
    Rebase,
    Cancel,
    CorrectInput,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalAutomaticRetry {
    pub scheduled: bool,
    pub attempts: u16,
    pub maximum_attempts: u16,
}
/// Local application progress for the enclosing exact frozen submission.
/// It neither follows a successor nor reconciles an unknown mutation command.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalApplicationStatus {
    pub state: BRegProposalApplicationState,
    pub mode: BRegProposalApplicationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<BRegProposalApplicationReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<BRegApplicationRecoveryHint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automatic_retry: Option<BRegProposalAutomaticRetry>,
}

/// Inert server-issued link. Only a client-bound Proposal promotes its use.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalLink {
    method: String,
    path: String,
    access_profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    if_match: Option<String>,
    operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    availability: Option<BRegAvailability>,
}
impl BRegProposalLink {
    pub fn method(&self) -> &str {
        &self.method
    }
    pub fn operation(&self) -> &str {
        &self.operation
    }
    pub fn availability(&self) -> Option<&BRegAvailability> {
        self.availability.as_ref()
    }
    pub(crate) fn path(&self) -> &str {
        &self.path
    }
    pub(crate) fn access_profile(&self) -> &str {
        &self.access_profile
    }
    pub(crate) fn if_match(&self) -> Option<&str> {
        self.if_match.as_deref()
    }
}
impl fmt::Debug for BRegProposalLink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BRegProposalLink(<inert>)")
    }
}

/// Inert slot metadata disclosed on an authorized Proposal representation.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalAttachment {
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    document_types: Vec<BRegAttachmentDocumentType>,
    required: bool,
    maximum_bytes: u64,
    content_types: Vec<String>,
    classification: String,
    links: BTreeMap<String, BRegProposalLink>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<BRegProposalAttachmentValue>,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalAttachmentValue {
    submission_version: u32,
    sha256: String,
    content_type: String,
    /// The document the applicant stated this file is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    document_type: Option<String>,
    byte_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uploaded_at: Option<String>,
    verification_status: String,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalApplication {
    pub application_id: String,
    pub submission_version: u32,
    pub effect_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_at: Option<String>,
    pub result_links: Vec<BRegProposalResultReference>,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalResultReference {
    pub record_type: String,
    pub record_id: String,
    pub revision: u64,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalReviewDocument {
    pub id: String,
    pub action_id: String,
    pub action_revision: String,
    pub submission_version: u32,
    pub revision: u64,
    pub effect_digest: String,
    pub subject: BRegProposalReviewSubject,
    pub context: BRegProposalReviewContext,
    pub reviewable: bool,
    /// Provider correlation for the exact accepted submission, on status reads only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Coarse provider progress, disclosed only by the explicit progress status read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_code: Option<ReviewProgressCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<registry_review_protocol::PolicySelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<BRegProposalReviewResult>,
    /// Handoff of the submission to the Review provider, on status reads only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<BRegProposalReviewHandoff>,
}
/// Where the submission stands with the Review provider. `Accepted` means the
/// provider holds the request, whatever later stage of the review follows;
/// `Withdrawn` means the submission was closed before the provider accepted it.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegProposalReviewHandoffState {
    Pending,
    Accepted,
    Failed,
    Withdrawn,
}
/// Why a handoff failed. `Unspecified` covers a stored cause outside this
/// vocabulary.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegProposalReviewHandoffReason {
    RemoteRefused,
    ProducerIdentityMismatch,
    ReviewAcceptanceChanged,
    ReviewPolicyChanged,
    SubmissionRecoveryExpired,
    OperatorClosed,
    Unspecified,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalReviewHandoff {
    pub state: BRegProposalReviewHandoffState,
    /// Present exactly when the handoff failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<BRegProposalReviewHandoffReason>,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalReviewSubject {
    pub source: String,
    pub subject_type: String,
    pub id: String,
    pub version: String,
    pub digest: String,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalReviewContext {
    pub reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<BRegProposalReviewContextContract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asks: Vec<BRegProposalReviewAsk>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub additional_forms: BTreeMap<String, String>,
    /// The Proposal's message thread, read live: its newest messages and
    /// links on a displayed context, its counts on a batch read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub messages: Option<BRegProposalMessages>,
}
/// Exact local interface exported by the governed producer, independent of a review policy pin.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalReviewContextContract {
    pub id: String,
    pub revision: String,
    pub schema_digest: String,
}

/// Expected frozen source identity for one field-limited service projection.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalTaskContextIdentity {
    pub action_id: String,
    pub subject: BRegProposalReviewSubject,
    pub contract: BRegProposalReviewContextContract,
}

/// Correlation and exact frozen identity for a source-authorized task projection.
/// The task members are correlation data; the selected BReg access profile is authority.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalTaskContextRequest {
    pub expected: BRegProposalTaskContextIdentity,
    pub request_id: uuid::Uuid,
    pub task_id: uuid::Uuid,
    pub task_revision: i64,
    pub policy: registry_review_protocol::PolicyBinding,
    pub purpose: String,
    pub fields: Vec<String>,
}

impl BRegProposalTaskContextRequest {
    pub(crate) fn validate(&self) -> Result<(), BaseRegistryClientError> {
        let unique = self
            .fields
            .iter()
            .collect::<std::collections::BTreeSet<_>>();
        if !identifier(&self.expected.action_id)
            || !canonical_proposal_id(&self.expected.subject.id)
            || self.expected.subject.subject_type != "proposal"
            || self.expected.subject.source.is_empty()
            || self.expected.subject.source.len() > 512
            || self.expected.subject.source.chars().any(char::is_control)
            || self.expected.subject.version.is_empty()
            || self.expected.subject.version.len() > 128
            || self.expected.subject.version.chars().any(char::is_control)
            || !digest(&self.expected.subject.digest)
            || !self
                .expected
                .contract
                .id
                .starts_with("urn:registry:breg:review-context:")
            || self.expected.contract.id.len() > 2048
            || self.expected.contract.id.chars().any(char::is_control)
            || !digest(&self.expected.contract.revision)
            || !digest(&self.expected.contract.schema_digest)
            || self.request_id.is_nil()
            || self.task_id.is_nil()
            || self.task_revision < 1
            || self.policy.check().is_err()
            || self.purpose.is_empty()
            || self.purpose.len() > 128
            || self.purpose.chars().any(char::is_control)
            || self.fields.is_empty()
            || self.fields.len() > 128
            || unique.len() != self.fields.len()
            || self.fields.iter().any(|field| !task_context_field(field))
        {
            return Err(refusal());
        }
        Ok(())
    }
}

fn task_context_field(value: &str) -> bool {
    value.len() <= 64
        && value
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase())
        && value
            .chars()
            .skip(1)
            .all(|character| character.is_ascii_alphanumeric())
}

/// Exact request echo and its deliberately partial source context document.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalTaskContextDocument {
    pub request: BRegProposalTaskContextRequest,
    pub proposal: BRegProposalReviewDocument,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalReviewResult {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_until: Option<String>,
}
/// One retained submission of a Proposal, read by version. A version whose
/// review result and application receipt are no longer retained is refused
/// with `proposal.submission-expired`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalSubmission {
    pub id: String,
    pub action_id: String,
    /// The party the Proposal recorded at Start, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_for: Option<String>,
    pub submission_version: u32,
    pub current: bool,
    pub effect_digest: String,
    pub review: Option<BRegProposalReviewResult>,
    pub application: Option<BRegProposalSubmissionApplication>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<BRegProposalDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handoff_refusal: Option<HandoffRefusalMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit_guards: Option<Vec<BRegProposalSubmitGuard>>,
}
impl BRegProposalSubmission {
    /// The allowlisted code when the review authority refused to take this
    /// submission.
    pub fn handoff_refusal(&self) -> Option<BRegProposalHandoffRefusal> {
        self.handoff_refusal.map(|member| member.code)
    }
}
/// One submit guard result frozen with the exact Proposal submission.
///
/// `kind` and `basis` remain strings so later additive guard vocabularies can
/// be preserved without this client substituting a meaning it does not know.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalSubmitGuard {
    pub id: String,
    pub kind: String,
    pub basis: String,
    pub label: String,
    pub source_label: String,
}
/// Application progress of one submission. An applied submission names its
/// receipt and no mode.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalSubmissionApplication {
    pub state: BRegProposalApplicationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<BRegProposalApplicationMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<BRegProposalApplicationReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<BRegApplicationRecoveryHint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automatic_retry: Option<BRegProposalAutomaticRetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_at: Option<String>,
}
impl fmt::Debug for BRegProposalSubmission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BRegProposalSubmission(<redacted>)")
    }
}
impl BRegProposalAttachment {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }
    /// The documents this slot accepts. Empty when an upload states none.
    pub fn document_types(&self) -> &[BRegAttachmentDocumentType] {
        &self.document_types
    }
    /// The document the applicant stated the disclosed file is.
    pub fn stated_document_type(&self) -> Option<&str> {
        self.value.as_ref()?.document_type.as_deref()
    }
    pub const fn required(&self) -> bool {
        self.required
    }
    pub const fn maximum_bytes(&self) -> u64 {
        self.maximum_bytes
    }
    pub fn content_types(&self) -> &[String] {
        &self.content_types
    }
    pub fn link(&self, operation: &str) -> Option<&BRegProposalLink> {
        self.links.get(operation)
    }
}

/// A visible reference input with an optional currently readable Record title.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalTarget {
    pub input: String,
    pub record_type: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// Positive match against the original owner. The digest identifies a
/// public declaration. No owner identifiers or private hashes are exposed.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
// new-code: allow(closed-client-response): Caller-held Proposals are strict. HTTP replies first project known fields in response::verified_owner.
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VerifiedOwner {
    version: u8,
    digest: String,
    target_revision: u64,
}

/// A Proposal is independently versioned and never decoded as a Record subtype.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposal {
    id: String,
    action_id: String,
    action_revision: String,
    /// The revision the submission was frozen under, present only when the
    /// Proposal answers to another revision under the active package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    submitted_action_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input: Option<serde_json::Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    targets: Option<Vec<BRegProposalTarget>>,
    submission_version: u32,
    revision: u64,
    state: BRegProposalState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blocked_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_submitted_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_owner: Option<VerifiedOwner>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    effect_digest: Option<String>,
    links: BTreeMap<String, BRegProposalLink>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    attachments: BTreeMap<String, BRegProposalAttachment>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    additions: BTreeMap<String, BRegProposalAdditionSlot>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    additional_forms: BTreeMap<String, BRegProposalForm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    form_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    messages: Option<BRegProposalMessages>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    asks: Vec<BRegProposalAsk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    application: Option<BRegProposalApplication>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    application_status: Option<BRegProposalApplicationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    turn: Option<BRegProposalTurn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    party_role: Option<BRegProposalPartyRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acting_for: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_proposal_status"
    )]
    status: Option<BRegProposalStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decision: Option<BRegProposalDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handoff_refusal: Option<HandoffRefusalMember>,
    #[serde(skip)]
    source: Option<String>,
}
/// Which party of a Proposal a party-bound grant admitted the caller as.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegProposalPartyRole {
    /// The caller filed the Proposal.
    Owner,
    /// The Proposal is about the caller, who may not have filed it.
    Subject,
}

impl BRegProposal {
    /// Optional target references requested with the list query.
    pub fn targets(&self) -> Option<&[BRegProposalTarget]> {
        self.targets.as_deref()
    }

    /// The party a party-bound grant admitted the caller as. `None` for an
    /// officer's read and from a server that predates the member.
    #[must_use]
    pub const fn party_role(&self) -> Option<BRegProposalPartyRole> {
        self.party_role
    }

    /// The party named with `Registry-Acting-For` when the Proposal was
    /// started. `None` when Start named no party.
    #[must_use]
    pub fn acting_for(&self) -> Option<Uuid> {
        self.acting_for
            .as_deref()
            .and_then(|party| Uuid::parse_str(party).ok())
    }
    /// Only input fields explicitly disclosed to the selected caller profile.
    pub fn input(&self) -> Option<&serde_json::Map<String, Value>> {
        self.input.as_ref()
    }
    pub fn from_slice(bytes: &[u8]) -> Result<Self, BaseRegistryClientError> {
        if bytes.len() > DEFAULT_MAXIMUM_RESPONSE_BYTES as usize {
            return Err(refusal());
        }
        let value = crate::strict_json::from_slice(bytes).map_err(|_| refusal())?;
        let proposal: Self = serde_json::from_value(value).map_err(|_| refusal())?;
        proposal.validate()?;
        Ok(proposal)
    }
    pub(crate) fn from_response(bytes: &[u8]) -> Result<Self, BaseRegistryClientError> {
        if bytes.len() > DEFAULT_MAXIMUM_RESPONSE_BYTES as usize {
            return Err(refusal());
        }
        let proposal: Self = response::decode(bytes, response::proposal).map_err(|_| refusal())?;
        proposal.validate()?;
        Ok(proposal)
    }
    fn from_current_response(bytes: &[u8]) -> Result<Self, BaseRegistryClientError> {
        let proposal = Self::from_response(bytes)?;
        proposal.require_current_turn()?;
        Ok(proposal)
    }

    fn require_current_turn(&self) -> Result<(), BaseRegistryClientError> {
        self.turn.map(|_| ()).ok_or_else(refusal)
    }

    fn validate(&self) -> Result<(), BaseRegistryClientError> {
        if !canonical_proposal_id(&self.id)
            || self
                .acting_for
                .as_deref()
                .is_some_and(|party| !canonical_proposal_id(party))
            || self.submission_version == 0
            || self.revision == 0
            || self.verified_owner.as_ref().is_some_and(|p| p.version!=1 || !digest(&p.digest)
                || p.target_revision==0 || self.state!=BRegProposalState::Submitted ||
                self.submitted_action_revision.is_some() || self.acting_for.is_some() || self.party_role.is_some()
                || self.first_submitted_at.is_none())
            || self.state == BRegProposalState::Submitted && self.effect_digest.is_none()
            || self.state == BRegProposalState::Draft && self.effect_digest.is_some()
            || self.state == BRegProposalState::Applied
                && self.effect_digest.is_some()
                && self.application.is_none()
            || !identifier(&self.action_id)
            || !digest(&self.action_revision)
            || self
                .submitted_action_revision
                .as_ref()
                .is_some_and(|value| !digest(value) || value == &self.action_revision)
            || self
                .effect_digest
                .as_ref()
                .is_some_and(|value| !digest(value))
            || self
                .blocked_reason
                .as_deref()
                .is_some_and(|reason| !blocked_reason_code(reason))
            || [&self.created_at, &self.first_submitted_at]
                .into_iter()
                .flatten()
                .any(|instant| proposal_instant(instant).is_none())
            || self.state == BRegProposalState::Draft && self.decision.is_some()
            // A refused hand-off belongs to a submission; a later draft has none.
            || self.state == BRegProposalState::Draft && self.handoff_refusal.is_some()
            // Only a rejected review result ends a Proposal in rejected.
            || self.state == BRegProposalState::Rejected
                && self.decision.as_ref().is_some_and(|decision| {
                    decision.status != BRegProposalDecisionStatus::Rejected
                })
            || self.turn.is_some_and(|turn| match self.state {
                BRegProposalState::Draft => turn != BRegProposalTurn::Party,
                BRegProposalState::Submitted => false,
                BRegProposalState::Applied
                | BRegProposalState::Cancelled
                | BRegProposalState::Rejected => turn != BRegProposalTurn::Nobody,
            })
            || self
                .decision
                .as_ref()
                .is_some_and(|decision| !valid_decision(decision))
        {
            return Err(refusal());
        }
        if let Some(status) = self.status {
            use BRegProposalStatus as Status;
            let valid_state = match status {
                Status::Draft => self.state == BRegProposalState::Draft,
                Status::Applied => self.state == BRegProposalState::Applied,
                Status::Rejected => self.state == BRegProposalState::Rejected,
                Status::Cancelled => self.state == BRegProposalState::Cancelled,
                Status::AwaitingParty
                | Status::InReview
                | Status::Approved
                | Status::Processing => self.state == BRegProposalState::Submitted,
            };
            let valid_turn = self.turn.is_none_or(|turn| match status {
                Status::Draft | Status::AwaitingParty => turn == BRegProposalTurn::Party,
                // An unread office message can give the party the turn
                // without changing the underlying command status.
                Status::InReview => {
                    matches!(turn, BRegProposalTurn::Party | BRegProposalTurn::Official)
                }
                Status::Approved | Status::Processing => true,
                Status::Applied | Status::Rejected | Status::Cancelled => {
                    turn == BRegProposalTurn::Nobody
                }
            });
            if !valid_state || !valid_turn {
                return Err(refusal());
            }
        }
        if self.application_status.as_ref().is_some_and(|status| {
            self.effect_digest.is_none()
                || self.submission_version == 0
                || self.state == BRegProposalState::Draft
                || !valid_application_shape(
                    status.state,
                    status.mode,
                    status.reason,
                    status.recovery,
                    status.automatic_retry.as_ref(),
                )
                || match status.state {
                    BRegProposalApplicationState::Applied => {
                        self.state != BRegProposalState::Applied || self.application.is_none()
                    }
                    BRegProposalApplicationState::Cancelled => {
                        self.state != BRegProposalState::Cancelled
                    }
                    BRegProposalApplicationState::Rejected => {
                        self.state != BRegProposalState::Rejected
                    }
                    _ => self.state != BRegProposalState::Submitted,
                }
        }) {
            return Err(refusal());
        }
        if self
            .title
            .as_ref()
            .is_some_and(|title| title.chars().count() > 1024)
        {
            return Err(refusal());
        }
        if self.application.as_ref().is_some_and(|application| {
            self.state != BRegProposalState::Applied
                || self.submission_version == 0
                || !canonical_proposal_id(&application.application_id)
                || application.submission_version != self.submission_version
                || !digest(&application.effect_digest)
                || self
                    .effect_digest
                    .as_ref()
                    .is_none_or(|digest| digest != &application.effect_digest)
                || application.result_links.len() > 16
                || !valid_application_actor(
                    application.applied_by.as_deref(),
                    application.applied_at.as_deref(),
                )
                || application.result_links.iter().any(|reference| {
                    !identifier(&reference.record_type)
                        || crate::client::validate_record_uuid(&reference.record_id).is_err()
                        || reference.revision == 0
                })
        }) {
            return Err(refusal());
        }
        for (operation, link) in &self.links {
            validate_link(link)?;
            let (expected_method, expected_operation) = match operation.as_str() {
                "self" => ("GET", "get"),
                "reviewContext" => ("GET", "get-review-context"),
                "reviewStatus" => ("GET", "get-review-status"),
                "submit" | "edit" | "revise" | "rebase" | "retry" | "cancel" | "apply" => {
                    ("POST", operation.as_str())
                }
                _ => return Err(refusal()),
            };
            let segments = link.path.split('/').skip(1).collect::<Vec<_>>();
            let valid_locator = match segments.as_slice() {
                ["v1", "proposals", id] if operation == "self" => *id == self.id,
                ["v1", "proposals", id, suffix] => {
                    *id == self.id
                        && *suffix
                            == match operation.as_str() {
                                "reviewContext" => "review-context",
                                "reviewStatus" => "review-status",
                                _ => expected_operation,
                            }
                }
                _ => false,
            };
            if !valid_locator
                || link.method != expected_method
                || link.operation != expected_operation
                || link.availability.as_ref().is_some_and(|availability| {
                    !valid_availability(availability, self.revision, self.state)
                })
            {
                return Err(refusal());
            }
        }
        if self.attachments.len() > MAX_BREG_ATTACHMENT_SLOTS {
            return Err(refusal());
        }
        for (id, slot) in &self.attachments {
            if id != &slot.id
                || !identifier(id)
                || slot.maximum_bytes == 0
                || slot.maximum_bytes > MAX_BREG_ATTACHMENT_BYTES
                || slot.content_types.is_empty()
                || slot.content_types.len() > MAX_BREG_ATTACHMENT_CONTENT_TYPES
                || !matches!(
                    slot.classification.as_str(),
                    "public" | "internal" | "restricted"
                )
                || slot
                    .content_types
                    .iter()
                    .any(|media| !crate::attachment::valid_attachment_content_type(media))
                || !crate::attachment::valid_document_types(&slot.document_types)
            {
                return Err(refusal());
            }
            for (operation, link) in &slot.links {
                let method = match operation.as_str() {
                    "download" => "GET",
                    "upload" => "PATCH",
                    "remove" => "DELETE",
                    _ => return Err(refusal()),
                };
                let expected = format!("/v1/proposals/{}/attachments/{id}", self.id);
                let path = if operation == "download" {
                    format!("{expected}?submissionVersion={}", self.submission_version)
                } else {
                    expected
                };
                if link.method != method
                    || link.path != path
                    || &link.operation != operation
                    || !identifier(&link.access_profile)
                    || method != "GET" && !valid_condition(link.if_match.as_deref())
                    || link.availability.as_ref().is_some_and(|availability| {
                        !valid_availability(availability, self.revision, self.state)
                    })
                {
                    return Err(refusal());
                }
            }
            if slot.value.as_ref().is_some_and(|value| {
                value.submission_version != self.submission_version
                    || value.sha256.len() != 64
                    || !value
                        .sha256
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                    || value.byte_size == 0
                    || value.byte_size > MAX_BREG_ATTACHMENT_BYTES
                    || !crate::attachment::valid_attachment_content_type(&value.content_type)
                    || !valid_verification_status(value.verification_status.as_str())
                    // A draft keeps a file whose type a new package retired.
                    || value
                        .document_type
                        .as_deref()
                        .is_some_and(|document_type| !identifier(document_type))
                    || value
                        .uploaded_at
                        .as_deref()
                        .is_none_or(|value| proposal_instant(value).is_none())
            }) {
                return Err(refusal());
            }
        }
        self.validate_additions()?;
        self.validate_forms()?;
        if self
            .messages
            .as_ref()
            .is_some_and(|thread| !messages::valid_thread(thread, &self.id, self.revision))
        {
            return Err(refusal());
        }
        self.validate_asks()?;
        Ok(())
    }
    fn discloses_application_actor(&self) -> bool {
        self.application.as_ref().is_some_and(|application| {
            application.applied_by.is_some() || application.applied_at.is_some()
        })
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn action_id(&self) -> &str {
        &self.action_id
    }
    pub fn action_revision(&self) -> &str {
        &self.action_revision
    }
    /// The revision the submission was frozen under, when it differs from
    /// [`Self::action_revision`].
    pub fn submitted_action_revision(&self) -> Option<&str> {
        self.submitted_action_revision.as_deref()
    }
    pub fn effect_digest(&self) -> Option<&str> {
        self.effect_digest.as_deref()
    }
    /// When the draft was started (RFC 3339 UTC). A stored command receipt
    /// replayed from before the creation time was served carries none.
    pub fn created_at(&self) -> Option<&str> {
        self.created_at.as_deref()
    }
    /// When the Proposal was first submitted (RFC 3339 UTC). Revise and
    /// Rebase keep it. A Proposal never submitted carries none.
    pub fn first_submitted_at(&self) -> Option<&str> {
        self.first_submitted_at.as_deref()
    }
    /// Owner verification rule digest and frozen target revision. Available
    /// only for a matching, direct human filing under an opted-in Get grant.
    pub fn verified_owner(&self) -> Option<(&str, u64)> {
        self.verified_owner
            .as_ref()
            .map(|proof| (proof.digest.as_str(), proof.target_revision))
    }
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }
    pub fn application(&self) -> Option<&BRegProposalApplication> {
        self.application.as_ref()
    }
    pub fn application_status(&self) -> Option<&BRegProposalApplicationStatus> {
        self.application_status.as_ref()
    }
    /// Who is expected to act next. A stored command receipt replayed from
    /// before the turn was served carries none.
    pub const fn turn(&self) -> Option<BRegProposalTurn> {
        self.turn
    }
    pub const fn status(&self) -> Option<BRegProposalStatus> {
        self.status
    }
    /// The current submission's review decision. Reads serve it, and a
    /// command response does when the caller's profile holds Get on the
    /// Proposal.
    pub fn decision(&self) -> Option<&BRegProposalDecision> {
        self.decision.as_ref()
    }
    /// The review authority's allowlisted reason for refusing the current
    /// submission, served on reads while the Proposal is submitted. No command
    /// leaves a refused hand-off submitted, so command responses carry none.
    pub fn handoff_refusal(&self) -> Option<BRegProposalHandoffRefusal> {
        self.handoff_refusal.map(|member| member.code)
    }
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    pub const fn submission_version(&self) -> u32 {
        self.submission_version
    }
    pub const fn state(&self) -> BRegProposalState {
        self.state
    }
    /// Why this open Proposal is blocked. The register may add reasons, so
    /// treat one you do not know as blocked too.
    pub fn blocked_reason(&self) -> Option<&str> {
        self.blocked_reason.as_deref()
    }
    pub fn link(&self, operation: &str) -> Option<&BRegProposalLink> {
        self.links.get(operation)
    }
    pub fn asks(&self) -> &[BRegProposalAsk] {
        &self.asks
    }
    pub fn attachment(&self, id: &str) -> Option<&BRegProposalAttachment> {
        self.attachments.get(id)
    }
    pub(crate) fn bind(mut self, source: String) -> Self {
        self.source = Some(source);
        self
    }
    pub(crate) fn bind_profile(
        self,
        source: String,
        profile: &str,
    ) -> Result<Self, BaseRegistryClientError> {
        self.check_link_profiles(profile)?;
        Ok(self.bind(source))
    }

    fn check_link_profiles(&self, profile: &str) -> Result<(), BaseRegistryClientError> {
        if self
            .links
            .values()
            .chain(
                self.attachments
                    .values()
                    .flat_map(|slot| slot.links.values()),
            )
            .chain(self.addition_links())
            .chain(
                self.additional_forms
                    .values()
                    .flat_map(|form| form.links.values()),
            )
            .chain(
                self.messages
                    .iter()
                    .flat_map(|thread| thread.links.values()),
            )
            .chain(self.asks.iter().flat_map(|ask| ask.links.values()))
            .any(|link| link.access_profile != profile)
        {
            return Err(refusal());
        }
        Ok(())
    }
}
impl fmt::Debug for BRegProposal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BRegProposal(<redacted>)")
    }
}

/// One explicitly bounded collection response. The caller chooses each continuation.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalPage {
    pub items: Vec<BRegProposal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Requested IDs in this page's interval that did not produce an item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_found: Option<Vec<String>>,
}

#[derive(Clone)]
pub struct BRegProposalCollection {
    source: String,
    registry_revision: String,
    path: String,
    profile: String,
}

/// Source-bound UUID lookup authority, promoted only from the metadata Get descriptor.
#[derive(Clone)]
pub struct BRegProposalGetBinding {
    source: String,
    profile: String,
    path: String,
}
/// Purpose-specific authority to read Proposal review documents by UUID.
/// Constructed only from the caller-visible runtime metadata inventory.
#[derive(Clone)]
pub struct BRegProposalReviewBinding {
    source: String,
    profile: String,
    action: String,
    operation: &'static str,
    suffix: &'static str,
}
/// Dedicated source-bound authority for a field-limited task projection.
#[derive(Clone)]
pub struct BRegProposalTaskContextBinding {
    source: String,
    profile: String,
    action: String,
    readable_context_fields: std::collections::BTreeSet<String>,
}
impl BRegProposalTaskContextBinding {
    pub(crate) fn from_metadata(
        actions: &Value,
        source: &str,
        profile: &str,
        action: &str,
    ) -> Result<Self, BaseRegistryClientError> {
        let entry = actions.as_array().and_then(|entries| {
            entries.iter().find(|entry| {
                entry["actionId"].as_str() == Some(action)
                    && entry["accessProfile"].as_str() == Some(profile)
                    && entry["operations"].as_array().is_some_and(|operations| {
                        operations
                            .iter()
                            .any(|value| value.as_str() == Some("get-task-grant-context"))
                    })
            })
        });
        let fields = entry.and_then(|entry| {
            entry["readableContextFields"]
                .as_array()
                .and_then(|fields| {
                    fields
                        .iter()
                        .map(|field| field.as_str().filter(|field| task_context_field(field)))
                        .collect::<Option<std::collections::BTreeSet<_>>>()
                })
        });
        if !identifier(profile)
            || !identifier(action)
            || fields
                .as_ref()
                .is_none_or(std::collections::BTreeSet::is_empty)
        {
            return Err(refusal());
        }
        Ok(Self {
            source: source.to_owned(),
            profile: profile.to_owned(),
            action: action.to_owned(),
            readable_context_fields: fields
                .expect("checked field inventory")
                .into_iter()
                .map(str::to_owned)
                .collect(),
        })
    }

    pub fn readable_context_fields(&self) -> &std::collections::BTreeSet<String> {
        &self.readable_context_fields
    }
}
impl fmt::Debug for BRegProposalTaskContextBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BRegProposalTaskContextBinding(<bound>)")
    }
}
impl BRegProposalReviewBinding {
    pub(crate) fn from_metadata(
        actions: &Value,
        source: &str,
        profile: &str,
        action: &str,
        status: bool,
    ) -> Result<Self, BaseRegistryClientError> {
        let operation = if status {
            "get-review-status"
        } else {
            "get-review-context"
        };
        let suffix = if status {
            "review-status"
        } else {
            "review-context"
        };
        if !identifier(profile)
            || !identifier(action)
            || !actions.as_array().is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry["actionId"].as_str() == Some(action)
                        && entry["accessProfile"].as_str() == Some(profile)
                        && entry["operations"].as_array().is_some_and(|operations| {
                            operations
                                .iter()
                                .any(|value| value.as_str() == Some(operation))
                        })
                })
            })
        {
            return Err(refusal());
        }
        Ok(Self {
            source: source.to_owned(),
            profile: profile.to_owned(),
            action: action.to_owned(),
            operation,
            suffix,
        })
    }
}
impl fmt::Debug for BRegProposalReviewBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BRegProposalReviewBinding(<bound>)")
    }
}
impl BRegProposalGetBinding {
    pub(crate) fn from_metadata(
        value: &Value,
        source: &str,
        profile: &str,
    ) -> Result<Self, BRegMetadataSelectionErrorKind> {
        const PATH: &str = "/v1/proposals/{proposal_id}";
        if value.get("method").and_then(Value::as_str) != Some("GET")
            || value.get("path").and_then(Value::as_str) != Some(PATH)
        {
            return Err(BRegMetadataSelectionErrorKind::ContractMismatch);
        }
        require_proposal_read_profile(value, profile)?;
        Ok(Self {
            source: source.to_owned(),
            profile: profile.to_owned(),
            path: PATH.to_owned(),
        })
    }
}
impl fmt::Debug for BRegProposalGetBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BRegProposalGetBinding(<redacted>)")
    }
}
impl fmt::Debug for BRegProposalCollection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BRegProposalCollection(<bound>)")
    }
}
impl BRegProposalCollection {
    pub(crate) fn from_metadata(
        value: &Value,
        source: &str,
        revision: &str,
        profile: &str,
    ) -> Result<Self, BRegMetadataSelectionErrorKind> {
        let path = value
            .get("path")
            .and_then(Value::as_str)
            .ok_or(BRegMetadataSelectionErrorKind::ContractMismatch)?;
        if value.get("method").and_then(Value::as_str) != Some("GET")
            || !path.starts_with("/v1/")
            || fixed_operation_segments(path).is_err()
        {
            return Err(BRegMetadataSelectionErrorKind::ContractMismatch);
        }
        require_proposal_read_profile(value, profile)?;
        Ok(Self {
            source: source.to_owned(),
            registry_revision: revision.to_owned(),
            path: path.to_owned(),
            profile: profile.to_owned(),
        })
    }
    pub fn registry_revision(&self) -> &str {
        &self.registry_revision
    }
}

fn require_proposal_read_profile(
    descriptor: &Value,
    profile: &str,
) -> Result<(), BRegMetadataSelectionErrorKind> {
    let profiles = descriptor
        .get("accessProfiles")
        .and_then(Value::as_array)
        .ok_or(BRegMetadataSelectionErrorKind::ContractMismatch)?;
    if !identifier(profile)
        || profiles
            .iter()
            .any(|candidate| !candidate.as_str().is_some_and(valid_metadata_identifier))
    {
        return Err(BRegMetadataSelectionErrorKind::ContractMismatch);
    }
    if !profiles
        .iter()
        .any(|candidate| candidate.as_str() == Some(profile))
    {
        return Err(BRegMetadataSelectionErrorKind::ProfileMismatch);
    }
    Ok(())
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct BRegProposalQuery {
    /// Optional set of up to 100 distinct UUIDs, sent as repeated id parameters.
    pub ids: Option<Vec<String>>,
    pub action: Option<String>,
    pub owner_is_caller: bool,
    pub target: Option<String>,
    pub state: Option<BRegProposalState>,
    pub turn: Option<BRegProposalTurn>,
    /// Restrict to manual application whose current application status is pending.
    pub pending_manual_application: bool,
    /// Include currently readable Record titles alongside visible references.
    pub include_targets: bool,
    pub cursor: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedEvidence {
    version: u8,
    source: String,
    proposal_id: String,
    action_id: String,
    action_revision: String,
    submission_version: u32,
    revision: u64,
    state: BRegProposalState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    frozen_effect: Option<String>,
    // A carried submission retains its original receipt binding, but Revise
    // creates the next draft under the active Action revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revised_draft_revision: Option<String>,
    link: BRegProposalLink,
    body: String,
    key: String,
}
/// Original exact transition evidence, containing inputs and key material.
/// Persist it in application-protected state before sending. Parsing grants no authority.
#[derive(Clone)]
pub struct BRegPreparedProposal {
    bytes: Zeroizing<Vec<u8>>,
    executable: bool,
}
impl BRegPreparedProposal {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, BaseRegistryClientError> {
        if bytes.len() > DEFAULT_MAXIMUM_RESPONSE_BYTES as usize {
            return Err(refusal());
        }
        let value = crate::strict_json::from_slice(bytes).map_err(|_| refusal())?;
        let data: PreparedEvidence = serde_json::from_value(value).map_err(|_| refusal())?;
        if data.version != 2
            || data.revision == 0
            || data
                .link
                .availability
                .as_ref()
                .is_some_and(|availability| availability.observed_revision != data.revision)
            || !canonical_proposal_id(&data.proposal_id)
            || !digest(&data.action_revision)
            || data
                .revised_draft_revision
                .as_ref()
                .is_some_and(|revision| {
                    data.link.operation != "revise"
                        || !digest(revision)
                        || revision == &data.action_revision
                })
            || transition_target(&data.link.operation, data.state, data.submission_version)
                .is_none()
        {
            return Err(refusal());
        }
        validate_link(&data.link)?;
        BRegIdempotencyKey::parse(&data.key).map_err(|_| refusal())?;
        let body = crate::strict_json::from_slice(data.body.as_bytes()).map_err(|_| refusal())?;
        receipts::check_saved(&data, &body)?;
        Ok(Self {
            bytes: Zeroizing::new(bytes.to_vec()),
            executable: false,
        })
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn decode(&self) -> Result<PreparedEvidence, BaseRegistryClientError> {
        serde_json::from_slice(&self.bytes).map_err(|_| refusal())
    }
}
impl fmt::Debug for BRegPreparedProposal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BRegPreparedProposal(<redacted>)")
    }
}
impl BaseRegistryClient {
    /// Read only the selected source fields under a dedicated task-context grant.
    pub async fn read_proposal_task_grant_context(
        &self,
        binding: &BRegProposalTaskContextBinding,
        request: &BRegProposalTaskContextRequest,
    ) -> Result<BRegComplete<BRegProposalTaskContextDocument>, BaseRegistryClientError> {
        request.validate()?;
        let requested = request
            .fields
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        if binding.source != self.source_binding()
            || binding.action != request.expected.action_id
            || request.expected.subject.id.is_empty()
            || !requested.is_subset(&binding.readable_context_fields)
        {
            return Err(refusal());
        }
        let link = BRegProposalLink {
            method: "POST".to_owned(),
            path: format!(
                "/v1/proposals/{}/task-grant-context",
                request.expected.subject.id
            ),
            access_profile: binding.profile.clone(),
            operation: "get-task-grant-context".to_owned(),
            if_match: None,
            availability: None,
        };
        let body = serde_json::to_vec(request).map_err(|_| refusal())?;
        let response = self.proposal_exchange(&link, Some(body), None).await?;
        let value =
            crate::strict_json::from_slice(response.value.as_bytes()).map_err(|_| refusal())?;
        let expected = serde_json::to_value(request).map_err(|_| refusal())?;
        if value.get("request") != Some(&expected) {
            return Err(refusal());
        }
        let document: BRegProposalTaskContextDocument =
            response::decode_value(value, response::task_context)
                .map_err(|_| invalid_response(&response.metadata))?;
        let fields = document.proposal.context.fields.as_ref().map(|fields| {
            fields
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
        });
        if document.request != *request
            || document.proposal.id != request.expected.subject.id
            || document.proposal.action_id != request.expected.action_id
            || document.proposal.subject != request.expected.subject
            || document.proposal.context.contract.as_ref() != Some(&request.expected.contract)
            || !document.proposal.policy.as_ref().is_some_and(|policy| {
                policy.id == request.policy.id
                    && policy.version.as_deref() == Some(request.policy.version.as_str())
                    && policy.digest.as_ref() == Some(&request.policy.digest)
            })
            || document.proposal.authority.is_none()
            || fields.as_ref() != Some(&requested)
            || !valid_review_document(&document.proposal, true, false)
            || !document.proposal.context.asks.is_empty()
        {
            return Err(refusal());
        }
        Ok(BRegComplete {
            value: document,
            metadata: response.metadata,
        })
    }

    /// Read the native review endpoint using only its advertised purpose grant.
    /// The caller need not hold the broader Proposal Get permission.
    pub async fn read_proposal_review_by_id(
        &self,
        binding: &BRegProposalReviewBinding,
        id: &str,
    ) -> Result<BRegComplete<BRegProposalReviewDocument>, BaseRegistryClientError> {
        self.read_proposal_review_by_id_with_answers(
            binding,
            id,
            binding.operation == "get-review-context",
        )
        .await
    }

    /// Read governed context for admission without requesting live applicant answers.
    pub async fn read_proposal_review_by_id_without_answers(
        &self,
        binding: &BRegProposalReviewBinding,
        id: &str,
    ) -> Result<BRegComplete<BRegProposalReviewDocument>, BaseRegistryClientError> {
        self.read_proposal_review_by_id_with_answers(binding, id, false)
            .await
    }

    async fn read_proposal_review_by_id_with_answers(
        &self,
        binding: &BRegProposalReviewBinding,
        id: &str,
        include_answers: bool,
    ) -> Result<BRegComplete<BRegProposalReviewDocument>, BaseRegistryClientError> {
        if binding.source != self.source_binding() || !canonical_proposal_id(id) {
            return Err(refusal());
        }
        let link = BRegProposalLink {
            method: "GET".to_owned(),
            path: format!("/v1/proposals/{id}/{}", binding.suffix),
            access_profile: binding.profile.clone(),
            operation: binding.operation.to_owned(),
            if_match: None,
            availability: None,
        };
        let response = if include_answers {
            self.proposal_review_answers_exchange(&link).await?
        } else {
            self.proposal_exchange(&link, None, None).await?
        };
        let is_context = binding.operation == "get-review-context";
        let document: BRegProposalReviewDocument = response::decode(
            response.value.as_bytes(),
            if is_context {
                response::review_context
            } else {
                response::review_status
            },
        )
        .map_err(|_| refusal())?;
        if document.id != id
            || (!include_answers
                && (!document.context.asks.is_empty() || document.context.messages.is_some()))
            || document.action_id != binding.action
            || !valid_review_document(&document, is_context, false)
            || !review_asks::profiles(&document, &binding.profile)
            || !messages::links_match_profile(&document, &binding.profile)
        {
            return Err(refusal());
        }
        Ok(BRegComplete {
            value: document,
            metadata: response.metadata,
        })
    }

    /// Read up to 100 distinct contexts in one exchange under the existing
    /// advertised review-context grant. None is the closed concealment result.
    pub async fn read_proposal_review_context_batch(
        &self,
        binding: &BRegProposalReviewBinding,
        ids: &[&str],
    ) -> Result<BRegComplete<Vec<Option<BRegProposalReviewDocument>>>, BaseRegistryClientError>
    {
        if binding.source != self.source_binding()
            || binding.operation != "get-review-context"
            || ids.is_empty()
            || ids.len() > 100
            || ids.iter().any(|id| !canonical_proposal_id(id))
            || ids.iter().collect::<std::collections::BTreeSet<_>>().len() != ids.len()
        {
            return Err(refusal());
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Batch {
            items: Vec<Item>,
        }
        #[derive(serde::Deserialize)]
        #[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
        enum Item {
            Visible {
                id: String,
                context: Box<BRegProposalReviewDocument>,
            },
            Concealed {
                id: String,
            },
        }
        let response = self
            .proposal_list_exchange(
                "/v1/proposals/review-context",
                &[
                    ("accessProfile".to_owned(), binding.profile.clone()),
                    ("ids".to_owned(), ids.join(",")),
                ],
                ProblemContext::Default,
            )
            .await?;
        let batch: Batch = response::decode(response.value.as_bytes(), response::review_batch)
            .map_err(|_| refusal())?;
        if batch.items.len() != ids.len() {
            return Err(refusal());
        }
        let mut values = Vec::with_capacity(ids.len());
        for (item, expected) in batch.items.into_iter().zip(ids) {
            match item {
                Item::Visible { id, context }
                    if id == *expected
                        && context.id == id
                        && context.action_id == binding.action
                        && valid_review_document(&context, true, false)
                        && context.context.messages.as_ref().is_none_or(|thread| {
                            thread.items.is_none() && thread.links.is_empty()
                        })
                        && review_asks::profiles(&context, &binding.profile) =>
                {
                    values.push(Some(*context))
                }
                Item::Concealed { id } if id == *expected => values.push(None),
                _ => return Err(refusal()),
            }
        }
        Ok(BRegComplete {
            value: values,
            metadata: response.metadata,
        })
    }

    /// Resolve a UUID through an advertised Get capability, without requiring List.
    pub async fn get_proposal(
        &self,
        binding: &BRegProposalGetBinding,
        id: &str,
    ) -> Result<BRegComplete<BRegProposal>, BaseRegistryClientError> {
        if binding.source != self.source_binding() || !canonical_proposal_id(id) {
            return Err(refusal());
        }
        let link = BRegProposalLink {
            method: "GET".to_owned(),
            path: binding.path.replace("{proposal_id}", id),
            access_profile: binding.profile.clone(),
            operation: "get".to_owned(),
            if_match: None,
            availability: None,
        };
        let response = self.proposal_exchange(&link, None, None).await?;
        let invalid = || invalid_response(&response.metadata);
        let proposal = BRegProposal::from_current_response(response.value.as_bytes())
            .map_err(|_| invalid())?;
        if proposal.id != id {
            return Err(invalid());
        }
        Ok(BRegComplete {
            value: proposal
                .bind_profile(self.source_binding(), &binding.profile)
                .map_err(|_| invalid())?,
            metadata: response.metadata,
        })
    }

    pub async fn read_proposal_review_status(
        &self,
        proposal: &BRegProposal,
    ) -> Result<BRegComplete<BRegProposalReviewDocument>, BaseRegistryClientError> {
        self.read_proposal_review(proposal, "reviewStatus", false)
            .await
    }
    /// Read status with the provider's optional coarse progress code.
    ///
    /// This is a distinct opt-in exchange. The client appends the fixed
    /// `include=progress` query only after validating the Proposal's exact
    /// status link, profile and origin.
    pub async fn read_proposal_review_status_with_progress(
        &self,
        proposal: &BRegProposal,
    ) -> Result<BRegComplete<BRegProposalReviewDocument>, BaseRegistryClientError> {
        self.read_proposal_review(proposal, "reviewStatus", true)
            .await
    }
    pub async fn read_proposal_review_context(
        &self,
        proposal: &BRegProposal,
    ) -> Result<BRegComplete<BRegProposalReviewDocument>, BaseRegistryClientError> {
        self.read_proposal_review(proposal, "reviewContext", false)
            .await
    }
    async fn read_proposal_review(
        &self,
        proposal: &BRegProposal,
        operation: &str,
        include_progress: bool,
    ) -> Result<BRegComplete<BRegProposalReviewDocument>, BaseRegistryClientError> {
        if proposal.source.as_deref() != Some(self.source_binding().as_str()) {
            return Err(refusal());
        }
        let link = proposal.links.get(operation).ok_or_else(refusal)?;
        let response = if include_progress {
            if operation != "reviewStatus" {
                return Err(refusal());
            }
            self.proposal_review_progress_exchange(link).await?
        } else if operation == "reviewContext" {
            self.proposal_review_answers_exchange(link).await?
        } else {
            self.proposal_exchange(link, None, None).await?
        };
        let document: BRegProposalReviewDocument = response::decode(
            response.value.as_bytes(),
            if operation == "reviewContext" {
                response::review_context
            } else {
                response::review_status
            },
        )
        .map_err(|_| refusal())?;
        if document.id != proposal.id
            || document.action_id != proposal.action_id
            || document.action_revision != proposal.action_revision
            || document.submission_version != proposal.submission_version
            || document.revision < proposal.revision
            || proposal
                .effect_digest
                .as_deref()
                .is_some_and(|digest| digest != document.effect_digest)
            || !valid_review_document(&document, operation == "reviewContext", include_progress)
            || !review_asks::profiles(&document, &link.access_profile)
            || !messages::links_match_profile(&document, &link.access_profile)
        {
            return Err(refusal());
        }
        Ok(BRegComplete {
            value: document,
            metadata: response.metadata,
        })
    }
    fn proposal_slot<'a>(
        &self,
        proposal: &'a BRegProposal,
        slot: &str,
        operation: &str,
    ) -> Result<(&'a BRegProposalAttachment, &'a BRegProposalLink), BaseRegistryClientError> {
        if proposal.source.as_deref() != Some(self.source_binding().as_str()) {
            return Err(refusal());
        }
        let slot = proposal.attachments.get(slot).ok_or_else(refusal)?;
        let link = slot
            .links
            .get(operation)
            .filter(|link| {
                link.availability
                    .as_ref()
                    .is_none_or(|availability| availability.available)
            })
            .ok_or_else(refusal)?;
        Ok((slot, link))
    }
    pub async fn download_proposal_attachment(
        &self,
        proposal: &BRegProposal,
        slot: &str,
    ) -> Result<BRegComplete<BRegRawDocument>, BaseRegistryClientError> {
        let (slot, link) = self.proposal_slot(proposal, slot, "download")?;
        // Retained bytes may predate a narrower current upload policy.
        let value = slot.value.as_ref().ok_or_else(refusal)?;
        let response = self
            .proposal_attachment_exchange(link, None, None, value.byte_size, None)
            .await?;
        crate::attachment::verify_download(
            response,
            &value.content_type,
            value.byte_size,
            &value.sha256,
        )
    }
    pub async fn upload_proposal_attachment(
        &self,
        proposal: &BRegProposal,
        slot: &str,
        content_type: &str,
        bytes: &[u8],
        key: &BRegIdempotencyKey,
    ) -> Result<BRegComplete<BRegProposal>, BaseRegistryClientError> {
        self.upload_typed_proposal_attachment(proposal, slot, None, content_type, bytes, key)
            .await
    }
    /// Upload a file and state which of the slot's document types it is. A
    /// slot with document types needs one, and a slot without any refuses one.
    pub async fn upload_typed_proposal_attachment(
        &self,
        proposal: &BRegProposal,
        slot: &str,
        document_type: Option<&str>,
        content_type: &str,
        bytes: &[u8],
        key: &BRegIdempotencyKey,
    ) -> Result<BRegComplete<BRegProposal>, BaseRegistryClientError> {
        let (slot, link) = self.proposal_slot(proposal, slot, "upload")?;
        if bytes.is_empty()
            || bytes.len() as u64 > slot.maximum_bytes
            || !slot
                .content_types
                .iter()
                .any(|accepted| accepted == content_type)
            || match document_type {
                Some(stated) => !slot.document_types.iter().any(|item| item.id() == stated),
                None => !slot.document_types.is_empty(),
            }
        {
            return Err(refusal());
        }
        let response = self
            .proposal_attachment_exchange(
                link,
                Some(crate::client::AttachmentUpload {
                    bytes,
                    content_type,
                    document_type,
                }),
                Some(key),
                slot.maximum_bytes,
                None,
            )
            .await?;
        use sha2::{Digest, Sha256};
        let sha256: String = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        self.proposal_attachment_response(
            proposal,
            slot,
            link,
            Some((&sha256, content_type, document_type, bytes.len() as u64)),
            response,
        )
    }
    pub async fn delete_proposal_attachment(
        &self,
        proposal: &BRegProposal,
        slot: &str,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegComplete<BRegProposal>, BaseRegistryClientError> {
        let (slot, link) = self.proposal_slot(proposal, slot, "remove")?;
        let response = self
            .proposal_attachment_exchange(link, None, Some(key), slot.maximum_bytes, None)
            .await?;
        self.proposal_attachment_response(proposal, slot, link, None, response)
    }
    fn proposal_attachment_response(
        &self,
        prior: &BRegProposal,
        slot: &BRegProposalAttachment,
        link: &BRegProposalLink,
        expected_upload: Option<(&str, &str, Option<&str>, u64)>,
        response: BRegComplete<BRegRawDocument>,
    ) -> Result<BRegComplete<BRegProposal>, BaseRegistryClientError> {
        let invalid_receipt = || {
            BaseRegistryClientError::protocol(
                200,
                BRegProtocolFailure::Body,
                Some(response.metadata.trace_id().clone()),
            )
        };
        let current = BRegProposal::from_response(response.value.as_bytes())
            .map_err(|_| invalid_receipt())?;
        if current.discloses_application_actor()
            || current.id != prior.id
            || current.action_id != prior.action_id
            || current.action_revision != prior.action_revision
            || !transition_progress(
                "edit",
                prior.state,
                prior.submission_version,
                prior.revision,
                &current,
            )
            || !current
                .attachments
                .get(&slot.id)
                .is_some_and(|current_slot| {
                    match expected_upload {
                        Some((sha256, content_type, document_type, byte_size)) => {
                            // Get and readableAttachments are independent from write authority.
                            current_slot.value.as_ref().is_none_or(|value| {
                                value.sha256 == sha256
                                    && value.content_type == content_type
                                    && value.document_type.as_deref() == document_type
                                    && value.byte_size == byte_size
                            })
                        }
                        None => current_slot.value.is_none(),
                    }
                })
        {
            return Err(invalid_receipt());
        }
        Ok(BRegComplete {
            value: current
                .bind_profile(self.source_binding(), &link.access_profile)
                .map_err(|_| invalid_receipt())?,
            metadata: response.metadata,
        })
    }
    /// List one bounded, explicitly authorized page. No automatic continuation.
    pub async fn list_proposals(
        &self,
        collection: &BRegProposalCollection,
        query: &BRegProposalQuery,
    ) -> Result<BRegComplete<BRegProposalPage>, BaseRegistryClientError> {
        if collection.source != self.source_binding()
            || query.limit.is_some_and(|limit| !(1..=100).contains(&limit))
            || query
                .action
                .as_ref()
                .is_some_and(|action| !identifier(action))
            || query
                .target
                .as_ref()
                .is_some_and(|target| Uuid::parse_str(target).is_err())
            || query
                .cursor
                .as_ref()
                .is_some_and(|cursor| !valid_cursor(cursor))
        {
            return Err(refusal());
        }
        let requested_ids = if let Some(ids) = &query.ids {
            if !(1..=100).contains(&ids.len()) {
                return Err(refusal());
            }
            let unique = ids
                .iter()
                .map(|id| Uuid::parse_str(id).map_err(|_| refusal()))
                .collect::<Result<BTreeSet<_>, _>>()?;
            if unique.len() != ids.len() {
                return Err(refusal());
            }
            unique
        } else {
            BTreeSet::new()
        };
        let mut pairs = vec![("accessProfile".to_owned(), collection.profile.clone())];
        for id in &requested_ids {
            pairs.push(("id".to_owned(), id.to_string()));
        }
        if let Some(action) = &query.action {
            pairs.push(("action".to_owned(), action.clone()));
        }
        if query.owner_is_caller {
            pairs.push(("owner".to_owned(), "caller".to_owned()));
        }
        if query.pending_manual_application {
            pairs.push(("pendingManualApplication".to_owned(), "true".to_owned()));
        }
        if let Some(target) = &query.target {
            pairs.push(("target".to_owned(), target.clone()));
        }
        if query.include_targets {
            pairs.push(("include".to_owned(), "targets".to_owned()));
        }
        if let Some(state) = query.state {
            pairs.push((
                "state".to_owned(),
                serde_json::to_value(state)
                    .map_err(|_| refusal())?
                    .as_str()
                    .ok_or_else(refusal)?
                    .to_owned(),
            ));
        }
        if let Some(turn) = query.turn {
            pairs.push((
                "turn".to_owned(),
                serde_json::to_value(turn)
                    .map_err(|_| refusal())?
                    .as_str()
                    .ok_or_else(refusal)?
                    .to_owned(),
            ));
        }
        if let Some(cursor) = &query.cursor {
            pairs.push(("cursor".to_owned(), cursor.clone()));
        }
        if let Some(limit) = query.limit {
            pairs.push(("limit".to_owned(), limit.to_string()));
        }
        let response = self
            .proposal_list_exchange(&collection.path, &pairs, ProblemContext::Default)
            .await?;
        let invalid = || invalid_response(&response.metadata);
        let mut page: BRegProposalPage =
            response::decode(response.value.as_bytes(), response::page).map_err(|_| invalid())?;
        let default_limit = if requested_ids.is_empty() {
            50
        } else {
            requested_ids.len()
        };
        if page.items.len() > query.limit.map_or(default_limit, |limit| limit as usize)
            || page.next_cursor.as_ref().is_some_and(|cursor| {
                !valid_cursor(cursor) || query.cursor.as_ref() == Some(cursor)
            })
        {
            return Err(refusal());
        }
        validate_proposal_id_page(&page, &requested_ids, query.cursor.as_deref())
            .map_err(|_| invalid())?;
        for item in &mut page.items {
            item.validate().map_err(|_| invalid())?;
            item.require_current_turn().map_err(|_| invalid())?;
            if let Some(targets) = &item.targets {
                let mut inputs = BTreeSet::new();
                for target in targets {
                    if !query.include_targets
                        || !identifier(&target.input)
                        || !identifier(&target.record_type)
                        || validate_record_uuid(&target.id).is_err()
                        || !inputs.insert(&target.input)
                        || target.title.as_ref().is_some_and(String::is_empty)
                        || item.input.as_ref().is_none_or(|input| {
                            !input
                                .values()
                                .any(|value| value.as_str() == Some(target.id.as_str()))
                        })
                    {
                        return Err(invalid());
                    }
                }
            }
            if item.discloses_application_actor()
                || query
                    .action
                    .as_ref()
                    .is_some_and(|action| action != &item.action_id)
                || query.state.is_some_and(|state| state != item.state)
                || query.turn.is_some_and(|turn| Some(turn) != item.turn)
                || query.pending_manual_application
                    && item.application_status.as_ref().is_none_or(|status| {
                        status.mode != BRegProposalApplicationMode::Manual
                            || status.state != BRegProposalApplicationState::Pending
                    })
            {
                return Err(refusal());
            }
            item.check_link_profiles(&collection.profile)
                .map_err(|_| invalid())?;
            item.source = Some(self.source_binding());
        }
        Ok(BRegComplete {
            value: page,
            metadata: response.metadata,
        })
    }
    /// Validate and bind a promoted transition without I/O or Evidence acquisition.
    ///
    /// The client refuses locally, with the same generic refusal as an absent
    /// link, any operation that is not a legal transition from the Proposal's
    /// observed state. In particular `cancel` is prepared only for a Draft or
    /// Submitted Proposal; a Proposal that is already Applied or Cancelled
    /// yields no prepared attempt, so no request reaches the server. A test that
    /// needs the server's own terminal-state refusal must call the HTTP route
    /// directly.
    pub fn prepare_proposal(
        &self,
        proposal: &BRegProposal,
        operation: &str,
        body: Value,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegPreparedProposal, BaseRegistryClientError> {
        if proposal.source.as_deref() != Some(self.source_binding().as_str())
            || transition_target(operation, proposal.state, proposal.submission_version).is_none()
        {
            return Err(refusal());
        }
        let link = proposal
            .links
            .get(operation)
            .filter(|link| link.method == "POST")
            .ok_or_else(refusal)?;
        if let Some(availability) = link
            .availability
            .as_ref()
            .filter(|availability| !availability.available)
        {
            return Err(unavailable(availability));
        }
        validate_body(operation, &body)?;
        if operation == "apply"
            && (body["submissionVersion"].as_u64() != Some(u64::from(proposal.submission_version))
                || proposal
                    .effect_digest
                    .as_deref()
                    .is_some_and(|digest| body["effectDigest"].as_str() != Some(digest)))
        {
            return Err(refusal());
        }
        self.prepare_proposal_link(proposal, link, body, key)
    }

    fn prepare_proposal_link(
        &self,
        proposal: &BRegProposal,
        link: &BRegProposalLink,
        body: Value,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegPreparedProposal, BaseRegistryClientError> {
        if proposal.source.as_deref() != Some(self.source_binding().as_str()) {
            return Err(refusal());
        }
        if let Some(unavailable_link) = link.availability.as_ref().filter(|a| !a.available) {
            return Err(unavailable(unavailable_link));
        }
        let evidence = PreparedEvidence {
            version: 2,
            source: self.source_binding(),
            proposal_id: proposal.id.clone(),
            action_id: proposal.action_id.clone(),
            action_revision: proposal
                .submitted_action_revision
                .clone()
                .unwrap_or_else(|| proposal.action_revision.clone()),
            submission_version: proposal.submission_version,
            revision: proposal.revision,
            state: proposal.state,
            revised_draft_revision: (link.operation == "revise"
                && proposal.submitted_action_revision.is_some())
            .then(|| proposal.action_revision.clone()),
            frozen_effect: matches!(link.operation.as_str(), "message" | "answer" | "add")
                .then(|| proposal.effect_digest.clone())
                .flatten(),
            link: link.clone(),
            body: serde_json::to_string(&body).map_err(|_| refusal())?,
            key: key.as_str().to_owned(),
        };
        let mut attempt = BRegPreparedProposal::from_slice(
            &serde_json::to_vec(&evidence).map_err(|_| refusal())?,
        )?;
        attempt.executable = true;
        Ok(attempt)
    }
    /// Execute the exact prepared transition; its response is another bound Proposal.
    pub async fn execute_proposal(
        &self,
        attempt: &BRegPreparedProposal,
    ) -> Result<BRegComplete<BRegProposal>, BaseRegistryClientError> {
        let evidence = attempt.decode()?;
        if !attempt.executable || evidence.source != self.source_binding() {
            return Err(refusal());
        }
        let key = BRegIdempotencyKey::parse(&evidence.key).map_err(|_| refusal())?;
        let response = self
            .proposal_exchange(
                &evidence.link,
                Some(evidence.body.as_bytes().to_vec()),
                Some(&key),
            )
            .await?;
        let invalid_receipt = || {
            BaseRegistryClientError::protocol(
                200,
                BRegProtocolFailure::Body,
                Some(response.metadata.trace_id().clone()),
            )
        };
        let proposal = BRegProposal::from_response(response.value.as_bytes())
            .map_err(|_| invalid_receipt())?;
        if proposal.discloses_application_actor() || !transition_successor(&evidence, &proposal) {
            return Err(invalid_receipt());
        }
        Ok(BRegComplete {
            value: proposal
                .bind_profile(self.source_binding(), &evidence.link.access_profile)
                .map_err(|_| invalid_receipt())?,
            metadata: response.metadata,
        })
    }
    /// Explicitly read one server-promoted resource link. No linked resource is followed automatically.
    pub async fn read_proposal(
        &self,
        proposal: &BRegProposal,
    ) -> Result<BRegComplete<BRegProposal>, BaseRegistryClientError> {
        if proposal.source.as_deref() != Some(self.source_binding().as_str()) {
            return Err(refusal());
        }
        let link = proposal.links.get("self").ok_or_else(refusal)?;
        let response = self.proposal_exchange(link, None, None).await?;
        let current = BRegProposal::from_current_response(response.value.as_bytes())
            .map_err(|_| invalid_response(&response.metadata))?;
        if current.id != proposal.id
            || current.action_id != proposal.action_id
            || current.action_revision != proposal.action_revision
            || current.revision < proposal.revision
            || current.submission_version < proposal.submission_version
            // One submission version freezes one set of effects.
            || current.submission_version == proposal.submission_version
                && current
                    .effect_digest
                    .as_ref()
                    .zip(proposal.effect_digest.as_ref())
                    .is_some_and(|(current, held)| current != held)
        {
            return Err(refusal());
        }
        Ok(BRegComplete {
            value: current.bind_profile(self.source_binding(), &link.access_profile)?,
            metadata: response.metadata,
        })
    }
    /// Read one retained submission version of a Proposal under the access
    /// profile of its `self` link.
    pub async fn read_proposal_submission(
        &self,
        proposal: &BRegProposal,
        version: u32,
    ) -> Result<BRegComplete<BRegProposalSubmission>, BaseRegistryClientError> {
        if proposal.source.as_deref() != Some(self.source_binding().as_str()) || version == 0 {
            return Err(refusal());
        }
        let current = proposal.links.get("self").ok_or_else(refusal)?;
        let result = self
            .retained_submission(
                &current.access_profile,
                &proposal.action_id,
                &proposal.id,
                version,
            )
            .await?;
        let submission = &result.value;
        if submission.acting_for != proposal.acting_for
            || version == proposal.submission_version
                && proposal
                    .effect_digest
                    .as_ref()
                    .is_some_and(|digest| digest != &submission.effect_digest)
        {
            return Err(refusal());
        }
        Ok(result)
    }

    /// Read exactly one retained submission using this client's advertised
    /// Get permission, without fetching the current Proposal, a collection
    /// or a related Record. This entry point cannot act for another party.
    pub async fn read_proposal_submission_by_id(
        &self,
        binding: &BRegProposalGetBinding,
        action: &str,
        id: &str,
        version: u32,
    ) -> Result<BRegComplete<BRegProposalSubmission>, BaseRegistryClientError> {
        if binding.source != self.source_binding()
            || !canonical_proposal_id(id)
            || !identifier(action)
            || version == 0
        {
            return Err(refusal());
        }
        let result = self
            .retained_submission(&binding.profile, action, id, version)
            .await?;
        if result.value.acting_for.is_some() {
            return Err(refusal());
        }
        Ok(result)
    }

    async fn retained_submission(
        &self,
        profile: &str,
        action: &str,
        id: &str,
        version: u32,
    ) -> Result<BRegComplete<BRegProposalSubmission>, BaseRegistryClientError> {
        let link = BRegProposalLink {
            method: "GET".to_owned(),
            path: format!("/v1/proposals/{id}/submissions/{version}"),
            access_profile: profile.to_owned(),
            operation: "get".to_owned(),
            if_match: None,
            availability: None,
        };
        let response = self.proposal_exchange(&link, None, None).await?;
        let submission: BRegProposalSubmission =
            response::decode(response.value.as_bytes(), response::retained_submission)
                .map_err(|_| refusal())?;
        if submission.id != id
            || submission.action_id != action
            || submission.submission_version != version
            || !digest(&submission.effect_digest)
            || submission
                .review
                .as_ref()
                .is_some_and(|review| !valid_review_result(review))
            || submission
                .application
                .as_ref()
                .is_some_and(|application| !valid_submission_application(application))
            || submission
                .decision
                .as_ref()
                .is_some_and(|decision| !valid_decision(decision))
            || submission
                .submit_guards
                .as_ref()
                .is_some_and(|guards| !valid_submit_guards(guards))
            // A decision is read from the retained review result, so that
            // result is present and states the decision unless it expired.
            || submission.decision.as_ref().is_some_and(|decision| {
                !submission.review.as_ref().is_some_and(|review| {
                    review.state == "expired"
                        || review.state
                            == match decision.status {
                                BRegProposalDecisionStatus::Approved => "approved",
                                BRegProposalDecisionStatus::Rejected => "rejected",
                                BRegProposalDecisionStatus::ChangesRequested => "changes-requested",
                                BRegProposalDecisionStatus::Answered => "answered",
                            }
                })
            })
        {
            return Err(refusal());
        }
        Ok(BRegComplete {
            value: submission,
            metadata: response.metadata,
        })
    }
    /// Revalidate saved evidence against a current authorized resource, retaining the original bytes.
    pub fn recover_proposal(
        &self,
        current: &BRegProposal,
        attempt: &BRegPreparedProposal,
    ) -> Result<BRegPreparedProposal, BaseRegistryClientError> {
        let evidence = attempt.decode()?;
        let successor = transition_successor(&evidence, current);
        let same_version = evidence.submission_version == current.submission_version;
        let advanced_draft =
            matches!(evidence.link.operation.as_str(), "revise" | "rebase") && successor;
        if current.source.as_deref() != Some(self.source_binding().as_str())
            || evidence.source != self.source_binding()
            || evidence.proposal_id != current.id
            || evidence.action_id != current.action_id
            || current.revision < evidence.revision
            || !answers_to_held_revision(&evidence.action_revision, current) && !advanced_draft
            || !(same_version || advanced_draft)
            || !current
                .links
                .values()
                .chain(
                    current
                        .additional_forms
                        .values()
                        .flat_map(|form| form.links.values()),
                )
                .chain(current.asks.iter().flat_map(|ask| ask.links.values()))
                .chain(
                    current
                        .messages
                        .iter()
                        .flat_map(|thread| thread.links.values()),
                )
                .any(|link| {
                    link.path == evidence.link.path
                        && link.method == evidence.link.method
                        && link.access_profile == evidence.link.access_profile
                        && link.operation == evidence.link.operation
                        && (link == &evidence.link
                            || successor
                                && link
                                    .availability
                                    .as_ref()
                                    .is_some_and(|availability| availability.available)
                            || link.availability.as_ref().is_some_and(|availability| {
                                availability.recovery == Some(BRegRecoveryHint::ReceiptOnly)
                            }))
                })
        {
            return Err(refusal());
        }
        let mut recovered = BRegPreparedProposal::from_slice(attempt.as_bytes())?;
        recovered.executable = true;
        Ok(recovered)
    }
}
// Mutation receipts describe this one transition, including on a same-key replay.
// A current read may have advanced further and is checked separately during recovery.
/// Whether `current` answers to the Action revision a command was prepared
/// under: the same revision, or a submission an activation carried under
/// another revision while its frozen `submittedActionRevision` is the held one.
fn answers_to_held_revision(held: &str, current: &BRegProposal) -> bool {
    current.action_revision == held || current.submitted_action_revision.as_deref() == Some(held)
}
fn transition_successor(evidence: &PreparedEvidence, current: &BRegProposal) -> bool {
    let operation = evidence.link.operation.as_str();
    current.id == evidence.proposal_id
        && current.action_id == evidence.action_id
        && match &evidence.revised_draft_revision {
            Some(active) => current.action_revision == *active,
            None => {
                answers_to_held_revision(&evidence.action_revision, current)
                    || operation == "rebase"
            }
        }
        && transition_progress(
            operation,
            evidence.state,
            evidence.submission_version,
            evidence.revision,
            current,
        )
        && receipts::matches_extra(evidence, current)
        && (operation != "apply"
            || crate::strict_json::from_slice(evidence.body.as_bytes()).is_ok_and(|body| {
                body["effectDigest"].as_str() == current.effect_digest.as_deref()
            }))
}
fn transition_progress(
    operation: &str,
    prior_state: BRegProposalState,
    prior_version: u32,
    prior_revision: u64,
    current: &BRegProposal,
) -> bool {
    transition_target(operation, prior_state, prior_version).is_some_and(|(state, version)| {
        prior_revision.checked_add(1) == Some(current.revision)
            && current.state == state
            && version == current.submission_version
    })
}
fn transition_target(
    operation: &str,
    prior_state: BRegProposalState,
    prior_version: u32,
) -> Option<(BRegProposalState, u32)> {
    use BRegProposalState::{Applied, Cancelled, Draft, Submitted};
    match (operation, prior_state) {
        ("edit", Draft) | ("rebase", Draft) => Some((Draft, prior_version)),
        ("submit", Draft) | ("retry", Submitted) => Some((Submitted, prior_version)),
        ("revise" | "rebase", Submitted) => Some((Draft, prior_version.checked_add(1)?)),
        ("cancel", Draft | Submitted) => Some((Cancelled, prior_version)),
        ("apply", Submitted) => Some((Applied, prior_version)),
        ("add" | "answer" | "message", Submitted) => Some((Submitted, prior_version)),
        ("message", Draft) => Some((Draft, prior_version)),
        _ => None,
    }
}
fn valid_review_document(
    document: &BRegProposalReviewDocument,
    is_context: bool,
    include_progress: bool,
) -> bool {
    if document.context.messages.as_ref().is_some_and(|thread| {
        !is_context || !messages::valid_thread(thread, &document.id, document.revision)
    }) {
        return false;
    }

    canonical_proposal_id(&document.id)
        && identifier(&document.action_id)
        && digest(&document.action_revision)
        && document.submission_version > 0
        && document.revision > 0
        && digest(&document.effect_digest)
        && document.subject.subject_type == "proposal"
        && document.subject.id == document.id
        && document.subject.version == document.submission_version.to_string()
        && document.subject.digest == document.effect_digest
        && !document.subject.source.is_empty()
        && document.subject.source.len() <= 512
        && !document.context.reference.is_empty()
        && document.context.reference.len() <= 2048
        && document.context.additional_forms.len() <= 8
        && document.context.contract.as_ref().is_none_or(|contract| {
            contract.id.starts_with("urn:registry:breg:review-context:")
                && contract.id.len() <= 2048
                && !contract.id.chars().any(char::is_control)
                && digest(&contract.revision)
                && digest(&contract.schema_digest)
        })
        && document.authority.is_some() == document.policy.is_some()
        && document
            .policy
            .as_ref()
            .is_none_or(|policy| policy.check().is_ok())
        && valid_review_projection(document, is_context, include_progress)
        && review_asks::valid(document)
}

fn valid_review_projection(
    document: &BRegProposalReviewDocument,
    is_context: bool,
    include_progress: bool,
) -> bool {
    if is_context {
        document.context.contract.is_some()
            && document.context.fields.is_some()
            && document.result.is_none()
            && document.request_id.is_none()
            && document.handoff.is_none()
            && document.progress_code.is_none()
    } else {
        document.context.fields.is_none()
            && document.context.asks.is_empty()
            && document
                .request_id
                .as_deref()
                .is_none_or(|id| document.policy.is_some() && canonical_proposal_id(id))
            && document.handoff.as_ref().is_none_or(|handoff| {
                document.policy.is_some()
                    && match handoff.state {
                        BRegProposalReviewHandoffState::Accepted => document.request_id.is_some(),
                        BRegProposalReviewHandoffState::Pending
                        | BRegProposalReviewHandoffState::Withdrawn => {
                            document.request_id.is_none()
                        }
                        // A contradicted acceptance keeps the binding it was recorded with.
                        BRegProposalReviewHandoffState::Failed => true,
                    }
                    && (handoff.state == BRegProposalReviewHandoffState::Failed)
                        == handoff.reason.is_some()
            })
            && document.result.is_some() == document.policy.is_some()
            && document.result.as_ref().is_none_or(|result| {
                valid_review_result(result)
                    && (result.state == "pending" || document.request_id.is_some())
            })
            && document.progress_code.as_ref().is_none_or(|_| {
                include_progress
                    && document.reviewable
                    && document.request_id.is_some()
                    && document.handoff.as_ref().is_some_and(|handoff| {
                        handoff.state == BRegProposalReviewHandoffState::Accepted
                    })
                    && document
                        .result
                        .as_ref()
                        .is_some_and(|result| result.state == "pending")
            })
    }
}
/// The rules an application status follows whichever document carries it:
/// a reason comes with a supported recovery hint, only a blocked
/// application has one, and automatic retry progress belongs to automatic
/// mode alone.
fn valid_application_shape(
    state: BRegProposalApplicationState,
    mode: BRegProposalApplicationMode,
    reason: Option<BRegProposalApplicationReason>,
    recovery: Option<BRegApplicationRecoveryHint>,
    automatic_retry: Option<&BRegProposalAutomaticRetry>,
) -> bool {
    use BRegProposalApplicationReason::{
        DependencyOutage, EvidenceNotAccepted, IdentifierExhausted, LeaseExpired, PackageChanged,
        TargetOutsideParty, TransferRefused,
    };
    use BRegProposalApplicationState::{
        Applied, Applying, AwaitingReview, Blocked, Cancelled, Pending, Rejected,
    };
    let open = matches!(state, AwaitingReview | Pending | Applying | Blocked);
    let paired = (reason == Some(BRegProposalApplicationReason::ApplicationRefused)
        && matches!(
            recovery,
            Some(BRegApplicationRecoveryHint::Rebase | BRegApplicationRecoveryHint::Revise)
        ))
        || (reason == Some(EvidenceNotAccepted)
            && recovery == Some(BRegApplicationRecoveryHint::Revise))
        // Nobody can start the Action any more, so nobody can Rebase.
        || (reason == Some(PackageChanged)
            && recovery == Some(BRegApplicationRecoveryHint::Cancel))
        || recovery
            == reason.map(|reason| match reason {
                DependencyOutage | EvidenceNotAccepted | IdentifierExhausted | LeaseExpired => {
                    BRegApplicationRecoveryHint::Retry
                }
                PackageChanged => BRegApplicationRecoveryHint::Rebase,
                TargetOutsideParty | TransferRefused => BRegApplicationRecoveryHint::Cancel,
                _ => BRegApplicationRecoveryHint::CorrectInput,
            });
    if reason == Some(IdentifierExhausted)
        && (mode != BRegProposalApplicationMode::Automatic || state != Blocked)
    {
        return false;
    }
    let reason = reason.is_some();
    paired
        && (recovery != Some(BRegApplicationRecoveryHint::Cancel) || state == Blocked)
        && (state != Blocked || reason)
        && !(state == AwaitingReview && reason)
        && !(matches!(state, Applied | Cancelled | Rejected)
            && (reason || automatic_retry.is_some()))
        && !(mode == BRegProposalApplicationMode::Automatic && open && automatic_retry.is_none())
        && automatic_retry.is_none_or(|retry| {
            mode == BRegProposalApplicationMode::Automatic
                && (1..=1000).contains(&retry.maximum_attempts)
                && retry.attempts <= retry.maximum_attempts
                && !(retry.scheduled
                    && (retry.attempts == retry.maximum_attempts
                        || !matches!(state, Pending | Applying)))
        })
}

/// An applied submission names its receipt and nothing else; any other
/// submission has a mode and no receipt, as an ordinary application status.
fn valid_submission_application(application: &BRegProposalSubmissionApplication) -> bool {
    match (application.state, application.application_id.as_deref()) {
        (BRegProposalApplicationState::Applied, Some(id)) => {
            canonical_proposal_id(id)
                && application.mode.is_none()
                && application.reason.is_none()
                && application.recovery.is_none()
                && application.automatic_retry.is_none()
                && valid_application_actor(
                    application.applied_by.as_deref(),
                    application.applied_at.as_deref(),
                )
        }
        (BRegProposalApplicationState::Applied, None) | (_, Some(_)) => false,
        (state, None) => {
            application.applied_by.is_none()
                && application.applied_at.is_none()
                && application.mode.is_some_and(|mode| {
                    valid_application_shape(
                        state,
                        mode,
                        application.reason,
                        application.recovery,
                        application.automatic_retry.as_ref(),
                    )
                })
        }
    }
}

fn valid_submit_guards(guards: &[BRegProposalSubmitGuard]) -> bool {
    (1..=16).contains(&guards.len())
        && guards
            .iter()
            .all(|guard| local_id(&guard.id) && identifier(&guard.kind) && identifier(&guard.basis))
}

fn local_id(value: &str) -> bool {
    matches!(value.as_bytes().first(), Some(b'a'..=b'z'))
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

fn valid_application_actor(applied_by: Option<&str>, applied_at: Option<&str>) -> bool {
    match (applied_by, applied_at) {
        (None, None) => true,
        (Some(actor), Some(at)) => {
            actor.strip_prefix("hmac-sha256:").is_some_and(|digest| {
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            }) && proposal_instant(at).is_some()
        }
        _ => false,
    }
}

fn valid_review_result(result: &BRegProposalReviewResult) -> bool {
    if result.state == "pending" {
        return result.result_id.is_none()
            && result.completed_at.is_none()
            && result.available_until.is_none();
    }
    // Expiry changes only the public state of retained terminal evidence.
    // As in the shared Review result contract, retention must follow completion;
    // the client does not reinterpret the server's state using its own clock.
    matches!(
        result.state.as_str(),
        "approved"
            | "rejected"
            | "changes-requested"
            | "answered"
            | "cancelled"
            | "superseded"
            | "expired"
    ) && result
        .result_id
        .as_deref()
        .is_some_and(canonical_proposal_id)
        && result
            .completed_at
            .as_deref()
            .and_then(proposal_instant)
            .is_some_and(|completed| {
                result
                    .available_until
                    .as_deref()
                    .and_then(proposal_instant)
                    .is_some_and(|until| until > completed)
            })
}
fn proposal_instant(value: &str) -> Option<OffsetDateTime> {
    (value.len() <= 64)
        .then(|| OffsetDateTime::parse(value, &Rfc3339).ok())
        .flatten()
}
fn canonical_proposal_id(value: &str) -> bool {
    Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
}
/// An available link carries no reason or recovery. On unavailable links,
/// BReg pairs the reason with its recovery, such as rebase for a changed package,
/// or cancel when nobody can start the Action any more.
/// Thread replies may carry availability without a Proposal lifecycle state.
fn valid_availability_pair(availability: &BRegAvailability, revision: u64) -> bool {
    use BRegAvailabilityReason as Reason;
    use BRegRecoveryHint as Recovery;
    availability.observed_revision == revision
        && match (
            availability.available,
            availability.reason,
            availability.recovery,
        ) {
            (true, reason, recovery) => reason.is_none() && recovery.is_none(),
            (false, Some(reason), Some(recovery)) => matches!(
                (reason, recovery),
                (
                    Reason::PendingReview | Reason::ApplicationPending,
                    Recovery::Refresh
                ) | (
                    Reason::ReviewRejected,
                    Recovery::ReceiptOnly | Recovery::Revise
                ) | (
                    Reason::ReviewChangesRequested | Reason::ReviewEnded,
                    Recovery::Revise
                ) | (
                    Reason::StaleRevision | Reason::AlreadyApplied,
                    Recovery::ReceiptOnly
                ) | (
                    Reason::LimitReached
                        | Reason::AskAnswered
                        | Reason::AskClosed
                        | Reason::AskDuePassed,
                    Recovery::ReceiptOnly
                ) | (Reason::PackageChanged, Recovery::Rebase | Recovery::Cancel)
                    | (
                        Reason::TargetOutsideParty | Reason::TransferRefused,
                        Recovery::Cancel
                    )
                    | (Reason::DependencyOutage, Recovery::Retry)
                    | (Reason::StaleRevision, Recovery::Rebase)
                    | (
                        Reason::InvalidInput,
                        Recovery::Revise | Recovery::CorrectInput
                    )
                    | (
                        Reason::AttachmentRequired
                            | Reason::AttachmentNotAllowed
                            | Reason::AttachmentDocumentType,
                        Recovery::CorrectInput
                    )
                    | (Reason::AttachmentPending, Recovery::Refresh)
            ),
            (false, _, _) => false,
        }
}

/// A closed Proposal names its state on every unavailable lifecycle link.
/// An open Proposal never uses a closed-state reason. A rejected review is
/// revised while the Proposal is submitted and read from its receipt once
/// the Proposal is rejected.
fn valid_availability(
    availability: &BRegAvailability,
    revision: u64,
    state: BRegProposalState,
) -> bool {
    use BRegAvailabilityReason as Reason;
    use BRegProposalState as State;
    use BRegRecoveryHint as Recovery;
    valid_availability_pair(availability, revision)
        && (availability.available
            || match (availability.reason, availability.recovery) {
                (Some(Reason::AlreadyApplied), _) => state == State::Applied,
                (
                    Some(
                        Reason::ApplicationPending
                        | Reason::TargetOutsideParty
                        | Reason::TransferRefused
                        | Reason::AskAnswered
                        | Reason::AskClosed
                        | Reason::AskDuePassed,
                    ),
                    _,
                ) => state == State::Submitted,
                (
                    Some(
                        Reason::AttachmentRequired
                        | Reason::AttachmentNotAllowed
                        | Reason::AttachmentDocumentType
                        | Reason::AttachmentPending,
                    ),
                    _,
                ) => state == State::Draft,
                (Some(Reason::ReviewRejected), Some(Recovery::ReceiptOnly)) => {
                    state == State::Rejected
                }
                (Some(Reason::StaleRevision), _) => {
                    !matches!(state, State::Applied | State::Rejected)
                }
                _ => matches!(state, State::Draft | State::Submitted),
            })
}
fn validate_proposal_id_page(
    page: &BRegProposalPage,
    requested: &BTreeSet<Uuid>,
    cursor: Option<&str>,
) -> Result<(), ()> {
    if requested.is_empty() {
        return page.not_found.is_none().then_some(()).ok_or(());
    }
    let missing = page.not_found.as_ref().ok_or(())?;
    let after = cursor.map(Uuid::parse_str).transpose().map_err(|_| ())?;
    let next = page
        .next_cursor
        .as_deref()
        .map(Uuid::parse_str)
        .transpose()
        .map_err(|_| ())?;
    let returned = page
        .items
        .iter()
        .map(|item| Uuid::parse_str(item.id()).map_err(|_| ()))
        .collect::<Result<Vec<_>, _>>()?;
    if !returned.windows(2).all(|pair| pair[0] < pair[1])
        || next.is_some_and(|next| returned.last() != Some(&next))
    {
        return Err(());
    }
    let mut accounted_for = returned.iter().copied().collect::<BTreeSet<_>>();
    for id in missing {
        if !accounted_for.insert(Uuid::parse_str(id).map_err(|_| ())?) {
            return Err(());
        }
    }
    let expected = requested
        .iter()
        .copied()
        .filter(|id| after.is_none_or(|after| *id > after) && next.is_none_or(|next| *id <= next));
    accounted_for
        .into_iter()
        .eq(expected)
        .then_some(())
        .ok_or(())
}

fn valid_cursor(cursor: &str) -> bool {
    !cursor.is_empty()
        && cursor.len() <= 512
        && cursor.bytes().all(|byte| (33..=126).contains(&byte))
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}
fn valid_verification_status(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}
/// The register's blocked reasons are an open vocabulary: any kebab-case code
/// of at most 64 bytes.
fn blocked_reason_code(value: &str) -> bool {
    value.len() <= 64
        && value.starts_with(|first: char| first.is_ascii_lowercase())
        && value.split('-').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}
fn digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}
fn valid_condition(etag: Option<&str>) -> bool {
    etag.is_some_and(|etag| {
        etag.len() >= 3
            && etag.len() <= 256
            && etag.starts_with('"')
            && etag.ends_with('"')
            && !etag[1..etag.len() - 1]
                .bytes()
                .any(|byte| byte <= 32 || byte >= 127 || byte == b'"')
    })
}
fn validate_body(operation: &str, body: &Value) -> Result<(), BaseRegistryClientError> {
    let object = body.as_object().ok_or_else(refusal)?;
    let valid = match operation {
        "submit" | "cancel" | "retry" => object.is_empty(),
        "edit" | "rebase" => object.len() == 1 && object.get("input").is_some_and(Value::is_object),
        "revise" => {
            object.is_empty()
                || object.len() == 1 && object.get("input").is_some_and(Value::is_object)
        }
        "apply" => {
            object.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "submissionVersion" | "effectDigest" | "reason"
                )
            }) && object
                .get("submissionVersion")
                .and_then(Value::as_u64)
                .is_some_and(|version| version > 0 && version <= u64::from(u32::MAX))
                && object
                    .get("effectDigest")
                    .and_then(Value::as_str)
                    .is_some_and(digest)
                && object.get("reason").is_none_or(|value| {
                    value.as_str().is_some_and(|reason| {
                        !reason.contains('\0') && reason.chars().count() <= 4096
                    })
                })
        }
        _ => false,
    };
    if !valid {
        return Err(refusal());
    }
    if let Some(input) = object.get("input").and_then(Value::as_object) {
        // The server maps public API names to internal input identifiers before
        // measuring its snapshot. This promoted link carries no such mapping.
        // Refuse only when canonical values plus the shortest nonempty internal
        // names already exceed the bound; public aliases cannot cause a refusal.
        let mut minimum_bytes = 2usize; // Object braces.
        for (index, value) in input.values().enumerate() {
            let canonical = registry_platform_canonical_json::canonicalize_json(value)
                .map_err(|_| refusal())?;
            minimum_bytes = minimum_bytes
                .checked_add(canonical.len())
                .and_then(|bytes| bytes.checked_add(4 + usize::from(index > 0)))
                .filter(|bytes| *bytes <= MAXIMUM_PROPOSAL_INPUT_BYTES)
                .ok_or_else(refusal)?;
        }
    }
    Ok(())
}
fn validate_link(link: &BRegProposalLink) -> Result<(), BaseRegistryClientError> {
    if !matches!(link.method.as_str(), "GET" | "POST")
        || !link.path.starts_with("/v1/")
        || link.path.len() > 2048
        || link.path.contains(['?', '#', '%', '\\'])
        || link
            .path
            .split('/')
            .skip(1)
            .any(|segment| !identifier(segment) || matches!(segment, "." | ".."))
        || !identifier(&link.access_profile)
        || !identifier(&link.operation)
        || link.method == "POST" && !valid_condition(link.if_match.as_deref())
    {
        return Err(refusal());
    }
    Ok(())
}
/// Refuse a transition whose link BReg marked unavailable, naming the reason
/// and recovery the link carries in their wire spelling. The pairs are the
/// ones `valid_availability` admits, so every decoded link reaches one.
fn unavailable(availability: &BRegAvailability) -> BaseRegistryClientError {
    use BRegAvailabilityReason as Reason;
    use BRegRecoveryHint as Recovery;
    macro_rules! named {
        ($reason:literal, $recovery:literal) => {
            concat!(
                "the Base Registry Engine Proposal link is unavailable: reason ",
                $reason,
                ", recovery ",
                $recovery
            )
        };
    }
    BaseRegistryClientError::invalid_request(match (availability.reason, availability.recovery) {
        (Some(Reason::PendingReview), Some(Recovery::Refresh)) => {
            named!("pending-review", "refresh")
        }
        (Some(Reason::ApplicationPending), Some(Recovery::Refresh)) => {
            named!("application-pending", "refresh")
        }
        (Some(Reason::ReviewRejected), Some(Recovery::ReceiptOnly)) => {
            named!("review-rejected", "receipt-only")
        }
        (Some(Reason::ReviewRejected), Some(Recovery::Revise)) => {
            named!("review-rejected", "revise")
        }
        (Some(Reason::ReviewChangesRequested), Some(Recovery::Revise)) => {
            named!("review-changes-requested", "revise")
        }
        (Some(Reason::ReviewEnded), Some(Recovery::Revise)) => named!("review-ended", "revise"),
        (Some(Reason::StaleRevision), Some(Recovery::ReceiptOnly)) => {
            named!("stale-revision", "receipt-only")
        }
        (Some(Reason::AlreadyApplied), Some(Recovery::ReceiptOnly)) => {
            named!("already-applied", "receipt-only")
        }
        (Some(Reason::LimitReached), Some(Recovery::ReceiptOnly)) => {
            named!("limit-reached", "receipt-only")
        }
        (Some(Reason::PackageChanged), Some(Recovery::Rebase)) => {
            named!("package-changed", "rebase")
        }
        (Some(Reason::PackageChanged), Some(Recovery::Cancel)) => {
            named!("package-changed", "cancel")
        }
        (Some(Reason::TargetOutsideParty), Some(Recovery::Cancel)) => {
            named!("target-outside-party", "cancel")
        }
        (Some(Reason::TransferRefused), Some(Recovery::Cancel)) => {
            named!("transfer-refused", "cancel")
        }
        (Some(Reason::DependencyOutage), Some(Recovery::Retry)) => {
            named!("dependency-outage", "retry")
        }
        (Some(Reason::StaleRevision), Some(Recovery::Rebase)) => named!("stale-revision", "rebase"),
        (Some(Reason::InvalidInput), Some(Recovery::Revise)) => named!("invalid-input", "revise"),
        (Some(Reason::InvalidInput), Some(Recovery::CorrectInput)) => {
            named!("invalid-input", "correct-input")
        }
        (Some(Reason::AttachmentRequired), Some(Recovery::CorrectInput)) => {
            named!("attachment-required", "correct-input")
        }
        (Some(Reason::AttachmentNotAllowed), Some(Recovery::CorrectInput)) => {
            named!("attachment-not-allowed", "correct-input")
        }
        (Some(Reason::AttachmentDocumentType), Some(Recovery::CorrectInput)) => {
            named!("attachment-document-type", "correct-input")
        }
        (Some(Reason::AskAnswered), Some(Recovery::ReceiptOnly)) => {
            named!("ask-answered", "receipt-only")
        }
        (Some(Reason::AskClosed), Some(Recovery::ReceiptOnly)) => {
            named!("ask-closed", "receipt-only")
        }
        (Some(Reason::AskDuePassed), Some(Recovery::ReceiptOnly)) => {
            named!("ask-due-passed", "receipt-only")
        }
        (Some(Reason::AttachmentPending), Some(Recovery::Refresh)) => {
            named!("attachment-pending", "refresh")
        }
        _ => return refusal(),
    })
}
fn invalid_response(metadata: &crate::BRegResponseMetadata) -> BaseRegistryClientError {
    BaseRegistryClientError::protocol(
        200,
        BRegProtocolFailure::Body,
        Some(metadata.trace_id().clone()),
    )
}

fn refusal() -> BaseRegistryClientError {
    BaseRegistryClientError::invalid_request(
        "the Base Registry Engine Proposal contract or attempt is invalid",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    const REVISION: &str =
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ID: &str = "00000000-0000-4000-8000-000000000001";

    #[test]
    fn owner_binding_requires_a_submitted_direct_proposal_and_a_positive_target_revision() {
        let raw = json!({"id":ID,"actionId":"enquire","actionRevision":REVISION,
            "submissionVersion":1,"revision":2,"state":"submitted","turn":"official",
            "effectDigest":REVISION,"links":{},"firstSubmittedAt":"2026-04-04T00:00:00Z",
            "verifiedOwner":{"version":1,"digest":REVISION,"targetRevision":3}});
        let parse =
            |value: &Value| BRegProposal::from_response(&serde_json::to_vec(value).unwrap());
        let parsed = parse(&raw).unwrap();
        assert_eq!(parsed.verified_owner(), Some((REVISION, 3)));
        let mut extended = raw.clone();
        extended["verifiedOwner"]["futureMember"] = json!({"revision": 4});
        assert_eq!(
            parse(&extended).unwrap().verified_owner(),
            Some((REVISION, 3))
        );
        assert!(BRegProposal::from_slice(&serde_json::to_vec(&extended).unwrap()).is_err());
        extended["verifiedOwner"]["targetRevision"] = json!(0);
        assert!(parse(&extended).is_err());
        for (path, bad) in [
            ("/verifiedOwner/version", json!(2)),
            ("/verifiedOwner/targetRevision", json!(0)),
            ("/verifiedOwner/digest", json!("invalid")),
            ("/state", json!("cancelled")),
            ("/firstSubmittedAt", Value::Null),
        ] {
            let mut value = raw.clone();
            *value.pointer_mut(path).unwrap() = bad;
            assert!(parse(&value).is_err());
        }
        let mut value = raw;
        value["actingFor"] = json!(ID);
        assert!(parse(&value).is_err());
    }

    #[test]
    fn http_projections_keep_the_party_a_proposal_recorded() {
        let party = "00000000-0000-4000-8000-0000000000a1";
        let digest = format!("sha256:{}", "b".repeat(64));
        let proposal = json!({"id":ID,"actionId":"apply-for-licence","actionRevision":REVISION,
            "submissionVersion":1,"revision":2,"state":"submitted","turn":"official",
            "effectDigest":digest,"links":{},"actingFor":party});
        let decoded = BRegProposal::from_response(&serde_json::to_vec(&proposal).unwrap()).unwrap();
        assert_eq!(decoded.acting_for().unwrap().to_string(), party);
        let submission = json!({"id":ID,"actionId":"apply-for-licence","actingFor":party,
            "submissionVersion":1,"current":true,"effectDigest":digest,
            "review":null,"application":null});
        let decoded: BRegProposalSubmission = response::decode(
            &serde_json::to_vec(&submission).unwrap(),
            response::retained_submission,
        )
        .unwrap();
        assert_eq!(decoded.acting_for.as_deref(), Some(party));
    }

    #[test]
    fn a_future_server_field_is_dropped_while_the_party_is_kept() {
        let party = "00000000-0000-4000-8000-0000000000a1";
        let digest = format!("sha256:{}", "b".repeat(64));
        let future = json!({"nested":["value"]});
        let proposal = json!({"id":ID,"actionId":"apply-for-licence","actionRevision":REVISION,
            "submissionVersion":1,"revision":2,"state":"submitted","turn":"official",
            "effectDigest":digest,"links":{},"actingFor":party,"futureField":future});
        let decoded = BRegProposal::from_response(&serde_json::to_vec(&proposal).unwrap()).unwrap();
        assert_eq!(decoded.acting_for().unwrap().to_string(), party);
        let submission = json!({"id":ID,"actionId":"apply-for-licence","actingFor":party,
            "submissionVersion":1,"current":true,"effectDigest":digest,
            "review":null,"application":null,"futureField":future});
        let decoded: BRegProposalSubmission = response::decode(
            &serde_json::to_vec(&submission).unwrap(),
            response::retained_submission,
        )
        .unwrap();
        assert_eq!(decoded.acting_for.as_deref(), Some(party));
    }

    #[test]
    fn task_context_request_is_closed_bounded_and_exact() {
        let request: BRegProposalTaskContextRequest = serde_json::from_value(json!({
            "expected":{"actionId":"book-visit","subject":{"source":"invitation-source","subjectType":"proposal","id":ID,"version":"1","digest":REVISION},"contract":{"id":"urn:registry:breg:review-context:invitation-source:book-visit:booking-context","revision":REVISION,"schemaDigest":REVISION}},
            "requestId":"00000000-0000-4000-8000-000000000010",
            "taskId":"00000000-0000-4000-8000-000000000011",
            "taskRevision":3,
            "policy":{"id":"booking-review","version":"1","digest":REVISION},
            "purpose":"task-grant",
            "fields":["applicationId"]
        })).unwrap();
        assert_eq!(request.validate(), Ok(()));
        for nil_field in ["requestId", "taskId"] {
            let mut invalid = serde_json::to_value(&request).unwrap();
            invalid[nil_field] = json!(Uuid::nil());
            let parsed: BRegProposalTaskContextRequest = serde_json::from_value(invalid).unwrap();
            assert!(parsed.validate().is_err());
        }
        for invalid in [
            json!({"expected":{"actionId":"book-visit","subject":{"source":"invitation-source","subjectType":"proposal","id":ID,"version":"1","digest":REVISION},"contract":{"id":"urn:registry:breg:review-context:invitation-source:book-visit:booking-context","revision":REVISION,"schemaDigest":REVISION}},"requestId":"00000000-0000-4000-8000-000000000010","taskId":"00000000-0000-4000-8000-000000000011","taskRevision":0,"policy":{"id":"booking-review","version":"1","digest":REVISION},"purpose":"task-grant","fields":["applicationId"]}),
            json!({"expected":{"actionId":"book-visit","subject":{"source":"invitation-source","subjectType":"proposal","id":ID,"version":"1","digest":REVISION},"contract":{"id":"urn:registry:breg:review-context:invitation-source:book-visit:booking-context","revision":REVISION,"schemaDigest":REVISION}},"requestId":"00000000-0000-4000-8000-000000000010","taskId":"00000000-0000-4000-8000-000000000011","taskRevision":3,"policy":{"id":"booking-review","version":"1","digest":REVISION},"purpose":"task-grant","fields":[]}),
            json!({"expected":{"actionId":"book-visit","subject":{"source":"invitation-source","subjectType":"proposal","id":ID,"version":"1","digest":REVISION},"contract":{"id":"urn:registry:breg:review-context:invitation-source:book-visit:booking-context","revision":REVISION,"schemaDigest":REVISION}},"requestId":"00000000-0000-4000-8000-000000000010","taskId":"00000000-0000-4000-8000-000000000011","taskRevision":3,"policy":{"id":"booking-review","version":"1","digest":REVISION},"purpose":"task-grant","fields":["applicationId","applicationId"]}),
        ] {
            let parsed: BRegProposalTaskContextRequest = serde_json::from_value(invalid).unwrap();
            assert!(parsed.validate().is_err());
        }
        let with_extra = json!({"expected":{"actionId":"book-visit","subject":{"source":"invitation-source","subjectType":"proposal","id":ID,"version":"1","digest":REVISION},"contract":{"id":"urn:registry:breg:review-context:invitation-source:book-visit:booking-context","revision":REVISION,"schemaDigest":REVISION}},"requestId":"00000000-0000-4000-8000-000000000010","taskId":"00000000-0000-4000-8000-000000000011","taskRevision":3,"policy":{"id":"booking-review","version":"1","digest":REVISION},"purpose":"task-grant","fields":["applicationId"],"actor":"substituted"});
        assert!(serde_json::from_value::<BRegProposalTaskContextRequest>(with_extra).is_err());
    }

    #[tokio::test]
    async fn task_context_refuses_invalid_or_cross_source_authority_before_credentials() {
        use async_trait::async_trait;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        #[derive(Debug, Default)]
        struct CountingToken(AtomicUsize);
        #[async_trait]
        impl TokenProvider for CountingToken {
            async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                BearerToken::new("synthetic-task-context-token")
            }
        }

        let token = Arc::new(CountingToken::default());
        let client = BaseRegistryClient::new(
            BaseRegistryClientConfig::new_without_peer_policy(
                "http://127.0.0.1:9/tenant/".parse().unwrap(),
            )
            .with_token_provider(token.clone()),
        )
        .unwrap();
        let binding = BRegProposalTaskContextBinding::from_metadata(
            &json!([{"actionId":"book-visit","accessProfile":"task-context","operations":["get-task-grant-context"],"readableContextFields":["applicationId"]}]),
            &client.source_binding(),
            "task-context",
            "book-visit",
        )
        .unwrap();
        let mut request: BRegProposalTaskContextRequest = serde_json::from_value(json!({
            "expected":{"actionId":"book-visit","subject":{"source":"invitation-source","subjectType":"proposal","id":ID,"version":"1","digest":REVISION},"contract":{"id":"urn:registry:breg:review-context:invitation-source:book-visit:booking-context","revision":REVISION,"schemaDigest":REVISION}},
            "requestId":"00000000-0000-4000-8000-000000000010",
            "taskId":"00000000-0000-4000-8000-000000000011",
            "taskRevision":3,
            "policy":{"id":"booking-review","version":"1","digest":REVISION},
            "purpose":"task-grant",
            "fields":["otherField"]
        })).unwrap();
        assert!(client
            .read_proposal_task_grant_context(&binding, &request)
            .await
            .is_err());
        request.fields = vec!["applicationId".into()];
        request.request_id = Uuid::nil();
        assert!(client
            .read_proposal_task_grant_context(&binding, &request)
            .await
            .is_err());
        request.request_id = Uuid::from_u128(10);
        let foreign = BaseRegistryClient::new(
            BaseRegistryClientConfig::new_without_peer_policy(
                "http://127.0.0.1:9/other/".parse().unwrap(),
            )
            .with_token_provider(token.clone()),
        )
        .unwrap();
        assert!(foreign
            .read_proposal_task_grant_context(&binding, &request)
            .await
            .is_err());
        assert_eq!(token.0.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn task_context_refuses_disclosed_forms_or_messages() {
        let subject = json!({"source":"invitation-source","subjectType":"proposal",
            "id":ID,"version":"1","digest":REVISION});
        let contract = json!({"id":"urn:registry:breg:review-context:invitation-source:book-visit:booking-context",
            "revision":REVISION,"schemaDigest":REVISION});
        let policy = json!({"id":"booking-review","version":"1","digest":REVISION});
        let request: BRegProposalTaskContextRequest = serde_json::from_value(json!({
            "expected":{"actionId":"book-visit","subject":subject,"contract":contract},
            "requestId":"00000000-0000-4000-8000-000000000010",
            "taskId":"00000000-0000-4000-8000-000000000011",
            "taskRevision":3,"policy":policy,"purpose":"task-grant","fields":["applicationId"]
        }))
        .unwrap();
        let reply = json!({"request":request,"proposal":{"id":ID,"actionId":"book-visit",
            "actionRevision":REVISION,"submissionVersion":1,"revision":3,"effectDigest":REVISION,
            "subject":subject,"authority":"review","policy":policy,"reviewable":true,
            "context":{"reference":"opaque","contract":contract,"fields":{"applicationId":ID}}}});
        let (client, responses, server) = proposal_response_client(reply.clone()).await;
        let binding = BRegProposalTaskContextBinding::from_metadata(
            &json!([{"actionId":"book-visit","accessProfile":"task-context",
                "operations":["get-task-grant-context"],"readableContextFields":["applicationId"]}]),
            &client.source_binding(), "task-context", "book-visit",
        ).unwrap();
        client
            .read_proposal_task_grant_context(&binding, &request)
            .await
            .unwrap();
        for (member, value) in [
            ("additionalForms", json!({"extra":"extra"})),
            ("messages", json!({"count":1,"unread":0})),
        ] {
            let mut response = reply.clone();
            response["proposal"]["context"][member] = value;
            *responses.lock().unwrap() = response;
            let error = client
                .read_proposal_task_grant_context(&binding, &request)
                .await
                .err()
                .expect("task context must stay within the task projection");
            assert_eq!(error.status(), Some(200));
            assert!(matches!(
                error,
                BaseRegistryClientError::Protocol {
                    failure: BRegProtocolFailure::Body,
                    ..
                }
            ));
        }
        server.abort();
    }

    #[tokio::test]
    async fn retained_submission_by_id_needs_no_current_get_and_checks_version() {
        let reply = json!({"id":ID,"actionId":"renew","submissionVersion":1,"current":false,
            "effectDigest":REVISION,"review":null,"application":null});
        let (client, returned, server) = proposal_response_client(reply).await;
        let mut grant = BRegProposalGetBinding {
            source: client.source_binding(),
            profile: "reader".into(),
            path: "/v1/proposals/{proposal_id}".into(),
        };
        let result = client
            .read_proposal_submission_by_id(&grant, "renew", ID, 1)
            .await
            .unwrap();
        assert_eq!(result.value.submission_version, 1);
        assert!(result.metadata.response_bytes().unwrap() > 0);
        assert!(client
            .read_proposal_submission_by_id(&grant, "renew", ID, 0)
            .await
            .is_err());
        assert!(client
            .read_proposal_submission_by_id(&grant, "renew", ID, 2)
            .await
            .is_err());
        assert!(client
            .read_proposal_submission_by_id(&grant, "other", ID, 1)
            .await
            .is_err());
        returned.lock().unwrap()["actingFor"] = json!(ID);
        assert!(client
            .read_proposal_submission_by_id(&grant, "renew", ID, 1)
            .await
            .is_err());
        returned
            .lock()
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("actingFor");
        grant.source = "elsewhere".to_owned();
        assert!(client
            .read_proposal_submission_by_id(&grant, "renew", ID, 1)
            .await
            .is_err());
        server.abort();
    }

    async fn proposal_response_client(
        initial: Value,
    ) -> (
        BaseRegistryClient,
        std::sync::Arc<std::sync::Mutex<Value>>,
        tokio::task::JoinHandle<()>,
    ) {
        use axum::{extract::State, routing::any, Json, Router};
        use std::sync::{Arc, Mutex};
        let response = Arc::new(Mutex::new(initial));
        let app = Router::new()
            .fallback(any(
                |State(value): State<Arc<Mutex<Value>>>, uri: axum::http::Uri| async move {
                    let status = if uri.path().starts_with("/v1/actions/")
                        && uri.path().ends_with("/proposals")
                    {
                        axum::http::StatusCode::CREATED
                    } else {
                        axum::http::StatusCode::OK
                    };
                    (
                        status,
                        [
                            (
                                "traceparent",
                                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                            ),
                            ("cache-control", "no-store"),
                            ("vary", "authorization, accept"),
                        ],
                        Json(value.lock().unwrap().clone()),
                    )
                },
            ))
            .with_state(response.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (client(&format!("http://{address}/")), response, server)
    }

    fn transition_document(operation: &str, state: &str, version: u32, revision: u64) -> Value {
        let mut value = document();
        value["state"] = json!(state);
        value["submissionVersion"] = json!(version);
        value["revision"] = json!(revision);
        if state == "draft" {
            value.as_object_mut().unwrap().remove("effectDigest");
        } else if state == "applied" {
            value["application"] = json!({"applicationId":ID,"submissionVersion":version,
                "effectDigest":REVISION,"resultLinks":[]});
        }
        let mut link = value["links"]["apply"].clone();
        link["path"] = json!(format!("/v1/proposals/{ID}/{operation}"));
        link["operation"] = json!(operation);
        link["availability"]["observedRevision"] = json!(revision);
        value["links"] = json!({operation:link});
        value
    }

    #[tokio::test]
    async fn proposal_observation_refuses_another_version_mixed_evidence_and_unresolved_settlement()
    {
        let base = json!({"id":ID,"actionId":"correct-address","actionRevision":REVISION,
            "effectDigest":REVISION,"revision":3,"submissionVersion":1,"disposition":"pending"});
        let (client, reply, server) = proposal_response_client(base.clone()).await;
        let binding = BRegProposalGetBinding {
            source: client.source_binding(),
            profile: "author".into(),
            path: "/v1/proposals/{proposal_id}".into(),
        };
        let watch = || client.observe_proposal_submission(&binding, "correct-address", ID, 1);
        assert_eq!(
            watch().await.unwrap().value.disposition,
            BRegProposalDisposition::Pending
        );
        for (field, wrong) in [
            ("id", json!("invalid")),
            ("actionId", json!("another")),
            ("actionRevision", json!("missing")),
            ("submissionVersion", json!(2)),
            ("effectDigest", json!("changed")),
            ("disposition", json!("open-ask")),
            ("askId", json!(ID)),
            ("disposition", json!("changes-requested")),
            (
                "results",
                json!([{"recordType":"example","recordId":ID,"revision":1}]),
            ),
            ("application", json!({"state":"applied"})),
        ] {
            let mut changed = base.clone();
            changed[field] = wrong;
            *reply.lock().unwrap() = changed;
            assert!(watch().await.is_err(), "{field}");
        }
        let key = BRegIdempotencyKey::parse("root-key").unwrap();
        let held = proposal(&client, document());
        let attempt = client
            .prepare_proposal(
                &held,
                "apply",
                json!({"submissionVersion":1,"effectDigest":REVISION}),
                &key,
            )
            .unwrap();
        for wrong in [
            json!({"settlement":"absent"}),
            json!({"settlement":"prevented","id":ID}),
            document(),
        ] {
            *reply.lock().unwrap() = wrong;
            assert!(client
                .settle_proposal_receipt(&binding, &attempt, &key)
                .await
                .is_err());
        }
        server.abort();
    }

    #[test]
    fn only_a_single_supported_capability_header_enables_each_guarantee() {
        let mut headers = reqwest::header::HeaderMap::new();
        let read = |headers: &reqwest::header::HeaderMap| {
            crate::BRegResponseMetadata::new(
                registry_platform_httpsec::TraceId::parse("0123456789abcdef0123456789abcdef")
                    .unwrap(),
                None,
            )
            .with_action_settlement(headers)
        };
        assert!(!read(&headers).supports_proposal_observation());
        assert!(!read(&headers).supports_proposal_settlement());
        headers.append("registry-proposal-status", "submission-v1".parse().unwrap());
        headers.append("registry-proposal-settlement", "by-key-v1".parse().unwrap());
        assert!(read(&headers).supports_proposal_observation());
        assert!(read(&headers).supports_proposal_settlement());
        headers.append("registry-proposal-status", "submission-v1".parse().unwrap());
        headers.append("registry-proposal-settlement", "by-key-v2".parse().unwrap());
        assert!(!read(&headers).supports_proposal_observation());
        assert!(!read(&headers).supports_proposal_settlement());
    }
    #[test]
    fn prepared_receipt_cannot_redirect_a_saved_command_or_change_the_version() {
        let client = client("https://registry.example/");
        let attempt = client
            .prepare_proposal(
                &proposal(&client, document()),
                "apply",
                json!({"submissionVersion":1,"effectDigest":REVISION}),
                &BRegIdempotencyKey::parse("original-key").unwrap(),
            )
            .unwrap();
        for (field, replacement) in [
            ("/link/path", json!("/v1/records/private")),
            ("/link/method", json!("GET")),
            ("/submission_version", json!(2)),
            ("/link/availability/available", json!(false)),
        ] {
            let mut value: Value = serde_json::from_slice(attempt.as_bytes()).unwrap();
            *value.pointer_mut(field).unwrap() = replacement;
            assert!(
                BRegPreparedProposal::from_slice(&serde_json::to_vec(&value).unwrap()).is_err(),
                "{field}"
            );
        }
    }

    #[tokio::test]
    async fn transition_receipts_refuse_the_unchanged_proposal() {
        let original = transition_document("submit", "draft", 1, 2);
        let (client, _, server) = proposal_response_client(original.clone()).await;
        let prior = proposal(&client, original);
        let attempt = client
            .prepare_proposal(
                &prior,
                "submit",
                json!({}),
                &BRegIdempotencyKey::parse("unchanged-submit").unwrap(),
            )
            .unwrap();
        assert!(client.execute_proposal(&attempt).await.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn proposal_reads_refuse_a_revision_older_than_the_held_proposal() {
        let mut older = document();
        older["revision"] = json!(1);
        older["links"]["apply"]["availability"]["observedRevision"] = json!(1);
        let (client, response, server) = proposal_response_client(older).await;
        let prior = proposal(&client, document());
        assert!(client.read_proposal(&prior).await.is_err());
        for (revision, state, version) in [(2, "submitted", 1), (3, "applied", 1), (5, "draft", 2)]
        {
            let mut current = document();
            current["revision"] = json!(revision);
            current["state"] = json!(state);
            current["turn"] = json!(match state {
                "draft" => "party",
                "applied" => "nobody",
                _ => "official",
            });
            if state == "draft" {
                current.as_object_mut().unwrap().remove("effectDigest");
            } else if state == "applied" {
                current["application"] = json!({"applicationId":ID,"submissionVersion":version,
                    "effectDigest":REVISION,"resultLinks":[]});
            }
            current["submissionVersion"] = json!(version);
            current["links"]["apply"]["availability"]["observedRevision"] = json!(revision);
            *response.lock().unwrap() = current.clone();
            assert_eq!(
                serde_json::to_value(client.read_proposal(&prior).await.unwrap().value).unwrap(),
                current
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn proposal_reads_refuse_submission_version_rollback() {
        let mut held = document();
        held["submissionVersion"] = json!(2);
        held["revision"] = json!(4);
        held["links"]["apply"]["availability"]["observedRevision"] = json!(4);
        let (client, response, server) = proposal_response_client(json!({})).await;
        let held = proposal(&client, held);

        let mut rollback = document();
        rollback["revision"] = json!(5);
        rollback["links"]["apply"]["availability"]["observedRevision"] = json!(5);
        *response.lock().unwrap() = rollback;
        assert!(client.read_proposal(&held).await.is_err());

        for (state, version) in [("submitted", 2), ("draft", 3)] {
            let mut current = document();
            current["revision"] = json!(5);
            current["submissionVersion"] = json!(version);
            current["state"] = json!(state);
            current["turn"] = json!(match state {
                "draft" => "party",
                "applied" => "nobody",
                _ => "official",
            });
            if state == "draft" {
                current.as_object_mut().unwrap().remove("effectDigest");
            }
            current["links"]["apply"]["availability"]["observedRevision"] = json!(5);
            *response.lock().unwrap() = current.clone();
            assert_eq!(
                serde_json::to_value(client.read_proposal(&held).await.unwrap().value).unwrap(),
                current,
                "{state}:{version}"
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn transition_receipts_require_exact_progress_and_allow_exact_replay() {
        let (client, response, server) = proposal_response_client(json!({})).await;
        for (operation, before, after, version, body) in [
            ("edit", "draft", "draft", 1, json!({"input":{}})),
            ("submit", "draft", "submitted", 1, json!({})),
            ("revise", "submitted", "draft", 2, json!({})),
            ("rebase", "draft", "draft", 1, json!({"input":{}})),
            ("rebase", "submitted", "draft", 2, json!({"input":{}})),
            ("retry", "submitted", "submitted", 1, json!({})),
            ("cancel", "draft", "cancelled", 1, json!({})),
            ("cancel", "submitted", "cancelled", 1, json!({})),
            (
                "apply",
                "submitted",
                "applied",
                1,
                json!({"submissionVersion":1,"effectDigest":REVISION}),
            ),
        ] {
            // Availability is optional. The held Proposal supplies the original revision/state.
            let mut original = transition_document(operation, before, 1, 2);
            original["links"][operation]
                .as_object_mut()
                .unwrap()
                .remove("availability");
            let prior = proposal(&client, original.clone());
            let prepared = client
                .prepare_proposal(
                    &prior,
                    operation,
                    body,
                    &BRegIdempotencyKey::parse("exact-transition").unwrap(),
                )
                .unwrap();
            let restored = BRegPreparedProposal::from_slice(prepared.as_bytes()).unwrap();
            let attempt = client.recover_proposal(&prior, &restored).unwrap();
            assert_eq!(attempt.as_bytes(), prepared.as_bytes());
            let receipt = transition_document(operation, after, version, 3);
            *response.lock().unwrap() = receipt.clone();
            for _ in 0..2 {
                let value = client.execute_proposal(&attempt).await.unwrap().value;
                assert_eq!(
                    serde_json::to_value(value).unwrap(),
                    receipt,
                    "{operation}:{before}"
                );
            }
            for (field, value) in [
                ("revision", json!(2)),
                ("revision", json!(4)),
                ("submissionVersion", json!(if version == 1 { 2 } else { 1 })),
                (
                    "state",
                    json!(if after == "draft" {
                        "submitted"
                    } else {
                        "draft"
                    }),
                ),
            ] {
                let mut invalid = receipt.clone();
                invalid[field] = value;
                invalid["links"][operation]["availability"]["observedRevision"] =
                    invalid["revision"].clone();
                *response.lock().unwrap() = invalid;
                assert!(
                    client.execute_proposal(&attempt).await.is_err(),
                    "{operation}:{before}:{field}"
                );
            }
            if operation == "apply" {
                for effect in [Value::Null, json!(format!("sha256:{}", "b".repeat(64)))] {
                    let mut invalid = receipt.clone();
                    invalid["effectDigest"] = effect;
                    *response.lock().unwrap() = invalid;
                    assert!(client.execute_proposal(&attempt).await.is_err());
                }
            }
            let mut rollback = original;
            rollback["revision"] = json!(1);
            rollback["links"][operation]["availability"] = json!({"available":false,"observedRevision":1,
                "reason":"stale-revision","recovery":"receipt-only"});
            assert!(client
                .recover_proposal(&proposal(&client, rollback), &restored)
                .is_err());
        }
        server.abort();
    }

    #[tokio::test]
    async fn receipt_recovery_after_later_reads_replays_the_original_successor() {
        let original = transition_document("submit", "draft", 1, 2);
        let (client, response, server) = proposal_response_client(json!({})).await;
        let prior = proposal(&client, original);
        let attempt = client
            .prepare_proposal(
                &prior,
                "submit",
                json!({}),
                &BRegIdempotencyKey::parse("lost-submit-response").unwrap(),
            )
            .unwrap();
        let saved = BRegPreparedProposal::from_slice(attempt.as_bytes()).unwrap();
        let mut later = transition_document("submit", "applied", 1, 4);
        later["links"]["submit"]["availability"] = json!({"available":false,"observedRevision":4,
            "reason":"already-applied","recovery":"receipt-only"});
        let recovered = client
            .recover_proposal(&proposal(&client, later.clone()), &saved)
            .unwrap();
        assert_eq!(recovered.as_bytes(), saved.as_bytes());
        let receipt = transition_document("submit", "submitted", 1, 3);
        *response.lock().unwrap() = receipt.clone();
        assert_eq!(
            serde_json::to_value(client.execute_proposal(&recovered).await.unwrap().value).unwrap(),
            receipt
        );
        *response.lock().unwrap() = later;
        assert!(client.execute_proposal(&recovered).await.is_err());
        server.abort();
    }

    #[test]
    fn prepared_proposals_require_the_original_state_and_revision() {
        let client = client("https://registry.example/");
        let prior = proposal(&client, transition_document("submit", "draft", 1, 2));
        let attempt = client
            .prepare_proposal(
                &prior,
                "submit",
                json!({}),
                &BRegIdempotencyKey::parse("bound-transition").unwrap(),
            )
            .unwrap();
        let evidence: Value = serde_json::from_slice(attempt.as_bytes()).unwrap();
        assert_eq!(evidence["version"], json!(2));
        assert_eq!(evidence["state"], json!("draft"));
        assert_eq!(evidence["revision"], json!(2));
        for field in ["state", "revision"] {
            let mut invalid = evidence.clone();
            invalid.as_object_mut().unwrap().remove(field);
            assert!(
                BRegPreparedProposal::from_slice(&serde_json::to_vec(&invalid).unwrap()).is_err()
            );
        }
        for (field, value) in [
            ("version", json!(1)),
            ("revision", json!(0)),
            ("revision", json!(3)),
        ] {
            let mut invalid = evidence.clone();
            invalid[field] = value;
            assert!(
                BRegPreparedProposal::from_slice(&serde_json::to_vec(&invalid).unwrap()).is_err()
            );
        }
        for id in [
            "123E4567-E89B-42D3-A456-426614174000",
            "123e4567e89b42d3a456426614174000",
            "00000000-0000-0000-0000-000000000000",
        ] {
            let mut invalid = evidence.clone();
            invalid["proposal_id"] = json!(id);
            assert!(
                BRegPreparedProposal::from_slice(&serde_json::to_vec(&invalid).unwrap()).is_err(),
                "prepared Proposal identifier {id}"
            );
        }
    }

    #[tokio::test]
    async fn transition_receipts_refuse_revision_and_submission_overflow() {
        let (client, response, server) = proposal_response_client(json!({})).await;
        for (operation, state, version, revision, body) in [
            ("submit", "draft", 1, u64::MAX, json!({})),
            ("revise", "submitted", u32::MAX, 2, json!({})),
            ("rebase", "submitted", u32::MAX, 2, json!({"input":{}})),
        ] {
            let prior = proposal(
                &client,
                transition_document(operation, state, version, revision),
            );
            let attempt = client.prepare_proposal(
                &prior,
                operation,
                body,
                &BRegIdempotencyKey::parse("overflow-transition").unwrap(),
            );
            // An impossible successor submission is now refused during preparation.
            // Revision overflow remains a receipt-validation boundary.
            if version == u32::MAX {
                assert!(attempt.is_err(), "{operation}");
                continue;
            }
            let attempt = attempt.unwrap();
            *response.lock().unwrap() = transition_document(
                operation,
                if operation == "submit" {
                    "submitted"
                } else {
                    "draft"
                },
                version,
                if revision == u64::MAX { 1 } else { 3 },
            );
            assert!(
                client.execute_proposal(&attempt).await.is_err(),
                "{operation}"
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn transition_responses_refuse_changed_action_revisions_without_rebase() {
        let (client, response, server) = proposal_response_client(json!({})).await;
        for (operation, before, after, body) in [
            ("edit", "draft", "draft", json!({"input":{}})),
            ("submit", "draft", "submitted", json!({})),
            ("revise", "submitted", "draft", json!({})),
            ("cancel", "submitted", "cancelled", json!({})),
            ("retry", "submitted", "submitted", json!({})),
            (
                "apply",
                "submitted",
                "applied",
                json!({"submissionVersion":1,"effectDigest":REVISION}),
            ),
        ] {
            let prior_json = transition_document(operation, before, 1, 2);
            let prior = proposal(&client, prior_json.clone());
            let attempt = client
                .prepare_proposal(
                    &prior,
                    operation,
                    body,
                    &BRegIdempotencyKey::parse("transition-binding").unwrap(),
                )
                .unwrap();
            let current = transition_document(
                operation,
                after,
                if operation == "revise" { 2 } else { 1 },
                3,
            );
            *response.lock().unwrap() = current.clone();
            assert!(
                client.execute_proposal(&attempt).await.is_ok(),
                "{operation}"
            );
            let mut changed = current;
            changed["actionRevision"] = json!(format!("sha256:{}", "b".repeat(64)));
            *response.lock().unwrap() = changed.clone();
            assert!(
                client.execute_proposal(&attempt).await.is_err(),
                "{operation} accepted a changed Action revision"
            );
            // A carried submission answers to the active revision and names
            // the held one as the revision it was submitted under.
            changed["submittedActionRevision"] = prior_json["actionRevision"].clone();
            *response.lock().unwrap() = changed.clone();
            assert!(
                client.execute_proposal(&attempt).await.is_ok(),
                "{operation} refused a carried submission"
            );
            changed["submittedActionRevision"] = json!(format!("sha256:{}", "c".repeat(64)));
            *response.lock().unwrap() = changed;
            assert!(
                client.execute_proposal(&attempt).await.is_err(),
                "{operation} accepted another submitted revision"
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn revise_of_a_carried_submission_requires_the_active_draft_revision() {
        let (client, response, server) = proposal_response_client(json!({})).await;
        let mut prior = transition_document("revise", "submitted", 1, 2);
        let original = prior["actionRevision"].clone();
        let active = json!(format!("sha256:{}", "b".repeat(64)));
        prior["submittedActionRevision"] = original.clone();
        prior["actionRevision"] = active.clone();
        let attempt = client
            .prepare_proposal(
                &proposal(&client, prior),
                "revise",
                json!({}),
                &BRegIdempotencyKey::parse("carried-revise").unwrap(),
            )
            .unwrap();
        let saved = BRegPreparedProposal::from_slice(attempt.as_bytes()).unwrap();
        assert_eq!(saved.decode().unwrap().action_revision, original);
        let mut draft = transition_document("revise", "draft", 2, 3);
        *response.lock().unwrap() = draft.clone();
        assert!(client.execute_proposal(&attempt).await.is_err());
        draft["actionRevision"] = active;
        *response.lock().unwrap() = draft;
        let result = client.execute_proposal(&attempt).await.unwrap();
        assert_eq!(result.value.state(), BRegProposalState::Draft);
        server.abort();
    }

    #[tokio::test]
    async fn recovery_accepts_a_carried_submission_only_under_the_held_revision() {
        let (client, _response, server) = proposal_response_client(json!({})).await;
        let prior_json = transition_document("cancel", "submitted", 1, 2);
        let prior = proposal(&client, prior_json.clone());
        let attempt = client
            .prepare_proposal(
                &prior,
                "cancel",
                json!({}),
                &BRegIdempotencyKey::parse("carried-recovery").unwrap(),
            )
            .unwrap();
        let mut carried = prior_json.clone();
        carried["actionRevision"] = json!(format!("sha256:{}", "b".repeat(64)));
        assert!(client
            .recover_proposal(&proposal(&client, carried.clone()), &attempt)
            .is_err());
        carried["submittedActionRevision"] = prior_json["actionRevision"].clone();
        assert!(client
            .recover_proposal(&proposal(&client, carried.clone()), &attempt)
            .is_ok());
        carried["submittedActionRevision"] = json!(format!("sha256:{}", "c".repeat(64)));
        assert!(client
            .recover_proposal(&proposal(&client, carried), &attempt)
            .is_err());
        server.abort();
    }

    #[tokio::test]
    async fn rebase_receipts_recover_changed_action_revisions_for_draft_and_submitted_work() {
        let (client, response, server) = proposal_response_client(json!({})).await;
        for (state, before, after) in [("draft", 1, 1), ("draft", 2, 2), ("submitted", 1, 2)] {
            let prior = proposal(&client, transition_document("rebase", state, before, 2));
            let attempt = client
                .prepare_proposal(
                    &prior,
                    "rebase",
                    json!({"input":{}}),
                    &BRegIdempotencyKey::parse("rebase-binding").unwrap(),
                )
                .unwrap();
            let mut current = transition_document("rebase", "draft", after, 3);
            current["actionRevision"] = json!(format!("sha256:{}", "b".repeat(64)));
            *response.lock().unwrap() = current.clone();
            let rebased = client.execute_proposal(&attempt).await.unwrap().value;
            assert_eq!(
                client
                    .recover_proposal(&rebased, &attempt)
                    .unwrap()
                    .as_bytes(),
                attempt.as_bytes()
            );
            for (field, value) in [
                ("revision", json!(4)),
                ("submissionVersion", json!(after + 2)),
                ("state", json!("submitted")),
            ] {
                let mut unrelated = current.clone();
                unrelated[field] = value;
                if field == "state" {
                    unrelated["effectDigest"] = json!(REVISION);
                }
                if field == "revision" {
                    unrelated["links"]["rebase"]["availability"]["observedRevision"] = json!(4);
                }
                *response.lock().unwrap() = unrelated.clone();
                assert!(
                    client.execute_proposal(&attempt).await.is_err(),
                    "execute:{state}:{field}"
                );
                assert!(
                    client
                        .recover_proposal(&proposal(&client, unrelated), &attempt)
                        .is_err(),
                    "{state}:{field}"
                );
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn proposal_start_refuses_later_states_but_accepts_exact_draft_replay() {
        let fixture: Value =
            serde_json::from_slice(include_bytes!("../tests/fixtures/attachments.json")).unwrap();
        let original = fixture["proposal"].clone();
        let (client, response, server) = proposal_response_client(original.clone()).await;
        let action =
            crate::BRegMetadata::from_slice(&serde_json::to_vec(&fixture["metadata"]).unwrap())
                .unwrap()
                .bind_source(client.source_binding())
                .select_action("correct", "writer")
                .unwrap();
        let request =
            crate::BRegActionInvocationRequest::new(&action, serde_json::Map::new(), None).unwrap();
        let key = BRegIdempotencyKey::parse("exact-start-replay").unwrap();
        for _ in 0..2 {
            let started = client
                .start_proposal(&action, &request, &key)
                .await
                .unwrap();
            assert_eq!(started.value.state(), BRegProposalState::Draft);
            assert_eq!(serde_json::to_value(started.value).unwrap(), original);
        }
        for state in ["submitted", "applied", "cancelled"] {
            let mut later = original.clone();
            later["state"] = json!(state);
            if state == "applied" {
                later["effectDigest"] = json!(REVISION);
                later["application"] = json!({"applicationId":ID,
                    "submissionVersion":2,"effectDigest":REVISION,"resultLinks":[]});
            }
            *response.lock().unwrap() = later;
            assert!(
                client
                    .start_proposal(&action, &request, &key)
                    .await
                    .is_err(),
                "Start accepted {state} work"
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn attachment_receipts_refuse_the_unchanged_proposal() {
        let fixture: Value =
            serde_json::from_slice(include_bytes!("../tests/fixtures/attachments.json")).unwrap();
        let original = fixture["proposal"].clone();
        let (client, _, server) = proposal_response_client(original.clone()).await;
        let prior = proposal(&client, original);
        let key = BRegIdempotencyKey::parse("unchanged-attachment").unwrap();
        let upload = client
            .upload_proposal_attachment(&prior, "supporting-file", "application/pdf", b"%PDF", &key)
            .await;
        let remove = client
            .delete_proposal_attachment(&prior, "supporting-file", &key)
            .await;
        assert_eq!([upload.is_err(), remove.is_err()], [true, true]);
        server.abort();
    }

    #[tokio::test]
    async fn attachment_mutation_responses_preserve_the_action_revision() {
        let fixture: Value =
            serde_json::from_slice(include_bytes!("../tests/fixtures/attachments.json")).unwrap();
        let original = fixture["proposal"].clone();
        let mut current = original.clone();
        current["revision"] = json!(4);
        use sha2::{Digest, Sha256};
        current["attachments"]["supporting-file"]["value"]["sha256"] =
            json!(Sha256::digest(b"%PDF")
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>());
        current["attachments"]["supporting-file"]["value"]["byteSize"] = json!(4);
        let (client, response, server) = proposal_response_client(current.clone()).await;
        let prior = proposal(&client, original);
        let key = BRegIdempotencyKey::parse("attachment-binding").unwrap();
        assert!(client
            .upload_proposal_attachment(&prior, "supporting-file", "application/pdf", b"%PDF", &key)
            .await
            .is_ok());
        let mut removed = current.clone();
        removed["attachments"]["supporting-file"]
            .as_object_mut()
            .unwrap()
            .remove("value");
        *response.lock().unwrap() = removed;
        assert!(client
            .delete_proposal_attachment(&prior, "supporting-file", &key)
            .await
            .is_ok());
        for (field, value) in [
            (
                "actionRevision",
                json!(format!("sha256:{}", "b".repeat(64))),
            ),
            ("revision", json!(3)),
            ("revision", json!(5)),
            ("state", json!("submitted")),
            ("submissionVersion", json!(3)),
        ] {
            let mut changed = current.clone();
            changed[field] = value;
            // Keep this response independently valid so receipt correlation makes the refusal.
            if field == "submissionVersion" {
                changed["attachments"]["supporting-file"]["value"]["submissionVersion"] =
                    changed["submissionVersion"].clone();
            }
            *response.lock().unwrap() = changed.clone();
            assert!(
                client
                    .upload_proposal_attachment(
                        &prior,
                        "supporting-file",
                        "application/pdf",
                        b"%PDF",
                        &key
                    )
                    .await
                    .is_err(),
                "upload:{field}"
            );
            changed["attachments"]["supporting-file"]
                .as_object_mut()
                .unwrap()
                .remove("value");
            *response.lock().unwrap() = changed;
            assert!(
                client
                    .delete_proposal_attachment(&prior, "supporting-file", &key)
                    .await
                    .is_err(),
                "remove:{field}"
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn proposal_list_refuses_unusable_response_cursors() {
        let (client, response, server) = proposal_response_client(json!({"items":[]})).await;
        let collection = BRegProposalCollection::from_metadata(
            &json!({"method":"GET","path":"/v1/proposals","accessProfiles":["author"]}),
            &client.source_binding(),
            REVISION,
            "author",
        )
        .unwrap();
        for cursor in [
            "".to_owned(),
            " ".to_owned(),
            "cursor\nvalue".to_owned(),
            "cursor\tvalue".to_owned(),
            "é".to_owned(),
            "x".repeat(513),
        ] {
            *response.lock().unwrap() = json!({"items":[document()],"nextCursor":cursor});
            assert!(
                client
                    .list_proposals(&collection, &BRegProposalQuery::default())
                    .await
                    .is_err(),
                "accepted unusable cursor"
            );
        }
        for cursor in [ID.to_owned(), "x".repeat(512)] {
            let mut item = document();
            item["turn"] = json!("official");
            *response.lock().unwrap() = json!({"items":[item],"nextCursor":cursor});
            let page = client
                .list_proposals(&collection, &BRegProposalQuery::default())
                .await
                .unwrap()
                .value;
            *response.lock().unwrap() = json!({"items":[]});
            assert!(client
                .list_proposals(
                    &collection,
                    &BRegProposalQuery {
                        cursor: page.next_cursor,
                        ..Default::default()
                    }
                )
                .await
                .is_ok());
        }
        *response.lock().unwrap() = json!({"items":[],"nextCursor":ID});
        let page = client
            .list_proposals(&collection, &BRegProposalQuery::default())
            .await
            .unwrap()
            .value;
        assert!(page.items.is_empty());
        assert_eq!(page.next_cursor.as_deref(), Some(ID));
        *response.lock().unwrap() = json!({"items":[]});
        let terminal = client
            .list_proposals(&collection, &BRegProposalQuery::default())
            .await
            .unwrap()
            .value;
        assert!(terminal.items.is_empty());
        assert!(terminal.next_cursor.is_none());
        server.abort();
    }

    #[tokio::test]
    async fn application_actor_is_rejected_from_list_and_lifecycle_receipts() {
        let mut applied = transition_document("apply", "applied", 1, 3);
        applied["application"]["appliedBy"] = json!(format!("hmac-sha256:{}", "b".repeat(64)));
        applied["application"]["appliedAt"] = json!("2026-10-16T01:02:03Z");
        let (client, response, server) =
            proposal_response_client(json!({"items":[applied.clone()]})).await;
        let collection = BRegProposalCollection::from_metadata(
            &json!({"method":"GET","path":"/v1/proposals","accessProfiles":["author"]}),
            &client.source_binding(),
            REVISION,
            "author",
        )
        .unwrap();
        assert!(client
            .list_proposals(&collection, &BRegProposalQuery::default())
            .await
            .is_err());

        let prior = proposal(&client, transition_document("apply", "submitted", 1, 2));
        let attempt = client
            .prepare_proposal(
                &prior,
                "apply",
                json!({"submissionVersion":1,"effectDigest":REVISION}),
                &BRegIdempotencyKey::parse("actor-lifecycle").unwrap(),
            )
            .unwrap();
        *response.lock().unwrap() = applied;
        assert!(client.execute_proposal(&attempt).await.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn promoted_review_status_refuses_display_fields_like_uuid_status_reads() {
        let valid = json!({"id":ID,"actionId":"correct-address","actionRevision":REVISION,
            "submissionVersion":1,"revision":2,"effectDigest":REVISION,
            "subject":{"source":"directory","subjectType":"proposal","id":ID,"version":"1","digest":REVISION},
            "context":{"reference":"breg:directory:correct-address:proposal:1"},"reviewable":true});
        let (client, response, server) = proposal_response_client(valid.clone()).await;
        let mut prior = document();
        prior["links"]["reviewStatus"] = json!({"method":"GET","path":format!("/v1/proposals/{ID}/review-status"),"accessProfile":"author","operation":"get-review-status"});
        let prior = proposal(&client, prior);
        let binding=BRegProposalReviewBinding::from_metadata(
            &json!([{"actionId":"correct-address","accessProfile":"author","operations":["get-review-status"]}]),
            &client.source_binding(),"author","correct-address",true).unwrap();
        assert!(client.read_proposal_review_status(&prior).await.is_ok());
        let mut older = valid.clone();
        older["revision"] = json!(1);
        *response.lock().unwrap() = older;
        assert!(client.read_proposal_review_status(&prior).await.is_err());
        *response.lock().unwrap() = valid.clone();
        assert!(client
            .read_proposal_review_by_id(&binding, ID)
            .await
            .is_ok());
        for fields in [json!({}), json!({"private":"source value"})] {
            let mut changed = valid.clone();
            changed["context"]["fields"] = fields;
            *response.lock().unwrap() = changed;
            assert!(client
                .read_proposal_review_by_id(&binding, ID)
                .await
                .is_err());
            assert!(
                client.read_proposal_review_status(&prior).await.is_err(),
                "promoted status accepted display fields"
            );
        }
        server.abort();
    }
    #[tokio::test]
    async fn review_status_preserves_only_valid_accepted_request_correlation() {
        let valid = json!({"id":ID,"actionId":"correct-address","actionRevision":REVISION,
            "submissionVersion":1,"revision":2,"effectDigest":REVISION,
            "subject":{"source":"directory","subjectType":"proposal","id":ID,"version":"1","digest":REVISION},
            "context":{"reference":"breg:directory:correct-address:proposal:1"},"reviewable":true,
            "authority":"review","policy":{"id":"address-review"},"result":{"state":"pending"},"requestId":ID});
        let (client, response, server) = proposal_response_client(valid.clone()).await;
        let mut prior = document();
        prior["links"]["reviewStatus"] = json!({"method":"GET","path":format!("/v1/proposals/{ID}/review-status"),"accessProfile":"author","operation":"get-review-status"});
        let prior = proposal(&client, prior);
        let binding = BRegProposalReviewBinding::from_metadata(
            &json!([{"actionId":"correct-address","accessProfile":"author","operations":["get-review-status"]}]),
            &client.source_binding(), "author", "correct-address", true).unwrap();
        assert_eq!(
            client
                .read_proposal_review_status(&prior)
                .await
                .unwrap()
                .value
                .request_id
                .as_deref(),
            Some(ID)
        );
        assert_eq!(
            client
                .read_proposal_review_by_id(&binding, ID)
                .await
                .unwrap()
                .value
                .request_id
                .as_deref(),
            Some(ID)
        );
        let mut pending = valid.clone();
        pending.as_object_mut().unwrap().remove("requestId");
        *response.lock().unwrap() = pending;
        assert!(client
            .read_proposal_review_status(&prior)
            .await
            .unwrap()
            .value
            .request_id
            .is_none());
        for request_id in [
            json!(""),
            json!("not-a-request"),
            json!("00000000-0000-0000-0000-000000000000"),
            json!("00000000-0000-4000-8000-00000000000A"),
            json!(42),
        ] {
            let mut invalid = valid.clone();
            invalid["requestId"] = request_id;
            *response.lock().unwrap() = invalid;
            assert!(client.read_proposal_review_status(&prior).await.is_err());
            assert!(client
                .read_proposal_review_by_id(&binding, ID)
                .await
                .is_err());
        }
        let mut no_review = valid;
        for field in ["authority", "policy", "result"] {
            no_review.as_object_mut().unwrap().remove(field);
        }
        *response.lock().unwrap() = no_review;
        assert!(client.read_proposal_review_status(&prior).await.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn review_progress_requires_the_explicit_status_read_and_pending_accepted_handoff() {
        use axum::{
            extract::{OriginalUri, State},
            routing::any,
            Json, Router,
        };
        use std::sync::{Arc, Mutex};

        struct ReviewFixture {
            response: Value,
            requests: Vec<String>,
        }

        let valid = json!({"id":ID,"actionId":"correct-address","actionRevision":REVISION,
            "submissionVersion":1,"revision":2,"effectDigest":REVISION,
            "subject":{"source":"directory","subjectType":"proposal","id":ID,"version":"1","digest":REVISION},
            "context":{"reference":"breg:directory:correct-address:proposal:1"},"reviewable":true,
            "authority":"review","policy":{"id":"address-review"},"result":{"state":"pending"},
            "requestId":ID,"handoff":{"state":"accepted"},"progressCode":"awaiting-assignment"});
        let fixture = Arc::new(Mutex::new(ReviewFixture {
            response: valid.clone(),
            requests: Vec::new(),
        }));
        let app = Router::new()
            .fallback(any(
                |OriginalUri(uri): OriginalUri,
                 State(fixture): State<Arc<Mutex<ReviewFixture>>>| async move {
                    let mut fixture = fixture.lock().unwrap();
                    fixture.requests.push(uri.to_string());
                    (
                        [
                            (
                                "traceparent",
                                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                            ),
                            ("cache-control", "no-store"),
                            ("vary", "authorization, accept"),
                        ],
                        Json(fixture.response.clone()),
                    )
                },
            ))
            .with_state(fixture.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = client(&format!("http://{address}/"));
        let mut prior = document();
        prior["links"]["reviewStatus"] = json!({"method":"GET","path":format!("/v1/proposals/{ID}/review-status"),"accessProfile":"author","operation":"get-review-status"});
        prior["links"]["reviewContext"] = json!({"method":"GET","path":format!("/v1/proposals/{ID}/review-context"),"accessProfile":"author","operation":"get-review-context"});
        let prior = proposal(&client, prior);

        assert!(client.read_proposal_review_status(&prior).await.is_err());
        let plain_status_path = format!("/v1/proposals/{ID}/review-status?accessProfile=author");
        assert_eq!(
            fixture.lock().unwrap().requests.last().cloned(),
            Some(plain_status_path)
        );
        let observed = client
            .read_proposal_review_status_with_progress(&prior)
            .await
            .unwrap();
        assert_eq!(
            observed
                .value
                .progress_code
                .as_ref()
                .map(|code| code.as_str()),
            Some("awaiting-assignment")
        );
        let progress_status_path =
            format!("/v1/proposals/{ID}/review-status?accessProfile=author&include=progress");
        assert_eq!(
            fixture.lock().unwrap().requests.last().cloned(),
            Some(progress_status_path)
        );
        assert!(client.read_proposal_review_context(&prior).await.is_err());

        let mut absent = valid.clone();
        absent.as_object_mut().unwrap().remove("progressCode");
        fixture.lock().unwrap().response = absent;
        assert!(client
            .read_proposal_review_status_with_progress(&prior)
            .await
            .unwrap()
            .value
            .progress_code
            .is_none());

        let mut invalid = Vec::new();
        for (field, value) in [
            ("reviewable", json!(false)),
            (
                "handoff",
                json!({"state":"failed","reason":"remote-refused"}),
            ),
            (
                "result",
                json!({"state":"approved","resultId":ID,
                    "completedAt":"2026-09-19T00:01:00.000001Z",
                    "availableUntil":"2026-09-20T00:01:00.000001Z"}),
            ),
            ("progressCode", json!("Invalid Progress")),
        ] {
            let mut document = valid.clone();
            document[field] = value;
            invalid.push(document);
        }
        let mut missing_request = valid;
        missing_request.as_object_mut().unwrap().remove("requestId");
        invalid.push(missing_request);
        for document in invalid {
            fixture.lock().unwrap().response = document;
            assert!(client
                .read_proposal_review_status_with_progress(&prior)
                .await
                .is_err());
        }
        server.abort();
    }

    #[tokio::test]
    async fn review_status_accepts_only_a_coherent_handoff() {
        let valid = json!({"id":ID,"actionId":"correct-address","actionRevision":REVISION,
            "submissionVersion":1,"revision":2,"effectDigest":REVISION,
            "subject":{"source":"directory","subjectType":"proposal","id":ID,"version":"1","digest":REVISION},
            "context":{"reference":"breg:directory:correct-address:proposal:1"},"reviewable":true,
            "authority":"review","policy":{"id":"address-review"},"result":{"state":"pending"},
            "handoff":{"state":"pending"}});
        let (client, response, server) = proposal_response_client(valid.clone()).await;
        let mut prior = document();
        prior["links"]["reviewStatus"] = json!({"method":"GET","path":format!("/v1/proposals/{ID}/review-status"),"accessProfile":"author","operation":"get-review-status"});
        let prior = proposal(&client, prior);
        let read = |value: Value| {
            let (client, prior, response) = (&client, &prior, &response);
            async move {
                *response.lock().unwrap() = value;
                client
                    .read_proposal_review_status(prior)
                    .await
                    .map(|complete| complete.value.handoff)
            }
        };
        assert_eq!(
            read(valid.clone()).await.unwrap(),
            Some(BRegProposalReviewHandoff {
                state: BRegProposalReviewHandoffState::Pending,
                reason: None
            })
        );
        let mut withdrawn = valid.clone();
        withdrawn["handoff"] = json!({"state":"withdrawn"});
        assert_eq!(
            read(withdrawn).await.unwrap().unwrap().state,
            BRegProposalReviewHandoffState::Withdrawn
        );
        let mut failed = valid.clone();
        failed["handoff"] = json!({"state":"failed","reason":"remote-refused"});
        assert_eq!(
            read(failed.clone()).await.unwrap().unwrap().reason,
            Some(BRegProposalReviewHandoffReason::RemoteRefused)
        );
        let mut accepted = valid.clone();
        accepted["handoff"] = json!({"state":"accepted"});
        accepted["requestId"] = json!(ID);
        assert_eq!(
            read(accepted.clone()).await.unwrap().unwrap().state,
            BRegProposalReviewHandoffState::Accepted
        );
        // A failure after a recorded acceptance keeps the binding it was recorded with.
        failed["requestId"] = json!(ID);
        assert!(read(failed).await.is_ok());
        // A server that does not report a handoff stays readable.
        let mut absent = valid.clone();
        absent.as_object_mut().unwrap().remove("handoff");
        assert_eq!(read(absent).await.unwrap(), None);

        let mut extended = valid.clone();
        extended["handoff"]["extra"] = json!(true);
        assert_eq!(
            read(extended).await.unwrap(),
            read(valid.clone()).await.unwrap()
        );

        let mut cases = Vec::new();
        for handoff in [
            json!({"state":"accepted"}),
            json!({"state":"failed"}),
            json!({"state":"pending","reason":"remote-refused"}),
            json!({"state":"failed","reason":"synthetic-internal-code"}),
            json!({"state":"settled"}),
            json!({}),
            json!("pending"),
        ] {
            let mut invalid = valid.clone();
            invalid["handoff"] = handoff;
            cases.push(invalid);
        }
        let mut pending_with_request = valid.clone();
        pending_with_request["requestId"] = json!(ID);
        cases.push(pending_with_request);
        let mut no_policy = valid.clone();
        for field in ["authority", "policy", "result"] {
            no_policy.as_object_mut().unwrap().remove(field);
        }
        cases.push(no_policy);
        for invalid in cases {
            assert!(
                read(invalid.clone()).await.is_err(),
                "accepted handoff {}",
                invalid["handoff"]
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn review_context_exchange_requires_a_closed_producer_contract_binding() {
        use axum::{extract::State, routing::get, Json, Router};
        use std::sync::{Arc, Mutex};

        let valid = json!({"id":ID,"actionId":"correct-address","actionRevision":REVISION,
            "submissionVersion":1,"revision":2,"effectDigest":REVISION,
            "subject":{"source":"directory","subjectType":"proposal","id":ID,"version":"1","digest":REVISION},
            "context":{"reference":"breg:directory:correct-address:proposal:1",
                "contract":{"id":"urn:registry:breg:review-context:directory:correct-address:review-address",
                    "revision":REVISION,"schemaDigest":REVISION},"fields":{"proposedAddress":"Allowed"}},
            "reviewable":true});
        let response = Arc::new(Mutex::new(valid.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                &format!("/v1/proposals/{ID}/review-context"),
                get(|State(value): State<Arc<Mutex<Value>>>| async move {
                    (
                        [
                            (
                                "traceparent",
                                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                            ),
                            ("cache-control", "no-store"),
                            ("vary", "authorization, accept"),
                        ],
                        Json(value.lock().unwrap().clone()),
                    )
                }),
            )
            .with_state(response.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = client(&format!("http://{address}/"));
        let mut promoted = document();
        promoted["links"]["reviewContext"] = json!({"method":"GET",
            "path":format!("/v1/proposals/{ID}/review-context"),"accessProfile":"author","operation":"get-review-context"});
        let promoted = proposal(&client, promoted);
        let accepted = client
            .read_proposal_review_context(&promoted)
            .await
            .unwrap();
        assert_eq!(
            accepted.value.context.contract.unwrap().schema_digest,
            REVISION
        );
        let actions = json!([{"actionId":"correct-address","accessProfile":"author","operations":["get-review-context"]}]);
        let purpose = BRegProposalReviewBinding::from_metadata(
            &actions,
            &client.source_binding(),
            "author",
            "correct-address",
            false,
        )
        .unwrap();
        assert_eq!(
            client
                .read_proposal_review_by_id(&purpose, ID)
                .await
                .unwrap()
                .value
                .context
                .contract
                .unwrap()
                .schema_digest,
            REVISION
        );
        let mut refused = Vec::new();
        let mut status_correlation = valid.clone();
        status_correlation["requestId"] = json!(ID);
        refused.push(status_correlation);
        let mut status_handoff = valid.clone();
        status_handoff["handoff"] = json!({"state":"pending"});
        refused.push(status_handoff);
        for field in ["id", "revision", "schemaDigest"] {
            let mut changed = valid.clone();
            changed["context"]["contract"][field] = json!("unbound-contract-canary");
            refused.push(changed);
        }
        for field in ["contract", "fields"] {
            let mut changed = valid.clone();
            changed["context"].as_object_mut().unwrap().remove(field);
            refused.push(changed);
        }
        for field in ["id", "revision", "schemaDigest"] {
            let mut changed = valid.clone();
            changed["context"]["contract"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            refused.push(changed);
        }
        for (field, malformed) in [
            ("contract", Value::Null),
            ("contract", json!([])),
            ("fields", Value::Null),
            ("fields", json!([])),
        ] {
            let mut changed = valid.clone();
            changed["context"][field] = malformed;
            refused.push(changed);
        }
        let mut widened_contract = valid.clone();
        widened_contract["context"]["contract"]["authority"] = json!("private-canary");
        refused.push(widened_contract);
        let mut missing_reference = valid.clone();
        missing_reference["context"]
            .as_object_mut()
            .unwrap()
            .remove("reference");
        refused.push(missing_reference);
        let mut old_local_id = valid.clone();
        old_local_id["context"]["id"] = json!("review-address");
        refused.push(old_local_id);
        for changed in refused {
            *response.lock().unwrap() = changed;
            assert!(client
                .read_proposal_review_context(&promoted)
                .await
                .is_err());
            assert!(client
                .read_proposal_review_by_id(&purpose, ID)
                .await
                .is_err());
        }
        server.abort();
    }

    fn application_status_document(state: &str, mode: &str) -> Value {
        let mut value = document();
        value["effectDigest"] = json!(REVISION);
        value["state"] = json!(match state {
            "applied" => "applied",
            "cancelled" => "cancelled",
            _ => "submitted",
        });
        let mut status = json!({"state":state,"mode":mode});
        if mode == "automatic"
            && matches!(
                state,
                "awaiting-review" | "pending" | "applying" | "blocked"
            )
        {
            status["automaticRetry"] = json!({"scheduled":state == "pending", "attempts":if state == "pending" { 0 } else { 1 }, "maximumAttempts":3});
        }
        if state == "blocked" {
            status["reason"] = json!("dependency-outage");
            status["recovery"] = json!("retry");
        }
        if state == "applied" {
            value["application"] = json!({"applicationId":ID,"submissionVersion":1,"effectDigest":REVISION,"resultLinks":[]});
        }
        value["applicationStatus"] = status;
        value
    }

    #[test]
    fn first_submission_time_is_exposed_and_must_be_a_valid_instant() {
        let mut value = document();
        let read = |value: &Value| BRegProposal::from_slice(&serde_json::to_vec(value).unwrap());
        assert_eq!(read(&value).unwrap().first_submitted_at(), None);
        value["firstSubmittedAt"] = json!("2026-10-16T01:02:03.123456Z");
        assert_eq!(
            read(&value).unwrap().first_submitted_at(),
            Some("2026-10-16T01:02:03.123456Z")
        );
        for invalid in [json!("yesterday"), json!(""), json!(17)] {
            value["firstSubmittedAt"] = invalid;
            assert!(read(&value).is_err());
        }
    }

    #[test]
    fn creation_time_is_exposed_and_must_be_a_valid_instant() {
        let mut value = document();
        assert_eq!(
            BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap())
                .unwrap()
                .created_at(),
            None,
            "a receipt replayed from before the creation time was served carries none"
        );
        value["createdAt"] = json!("2026-10-16T01:02:03.123456Z");
        let decoded = BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(decoded.created_at(), Some("2026-10-16T01:02:03.123456Z"));
        for invalid in [json!("yesterday"), json!(""), json!(17)] {
            value["createdAt"] = invalid;
            assert!(BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
        }
    }

    #[test]
    fn apply_availability_names_each_review_outcome_with_revise() {
        for (reason, expected) in [
            ("review-rejected", BRegAvailabilityReason::ReviewRejected),
            (
                "review-changes-requested",
                BRegAvailabilityReason::ReviewChangesRequested,
            ),
            ("review-ended", BRegAvailabilityReason::ReviewEnded),
        ] {
            let decoded: BRegAvailability = serde_json::from_value(json!({
                "available":false,"observedRevision":3,"reason":reason,"recovery":"revise"
            }))
            .unwrap();
            assert_eq!(decoded.reason, Some(expected));
            assert_eq!(decoded.recovery, Some(BRegRecoveryHint::Revise));
        }
    }

    #[test]
    fn application_status_preserves_current_progress_and_retained_evidence_absence() {
        for (state, mode) in [
            ("awaiting-review", "automatic"),
            ("awaiting-review", "manual"),
            ("pending", "automatic"),
            ("applying", "automatic"),
            ("blocked", "automatic"),
            ("pending", "manual"),
            ("applied", "automatic"),
            ("cancelled", "manual"),
        ] {
            let value = application_status_document(state, mode);
            let decoded = BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
            assert_eq!(
                serde_json::to_value(decoded.application_status().unwrap()).unwrap(),
                value["applicationStatus"],
                "{state}/{mode}"
            );
        }
        // A scheduled job has performed zero attempts initially. An exhausted
        // blocked job remains inspectable, but may not claim another attempt.
        let mut exhausted = application_status_document("blocked", "automatic");
        exhausted["applicationStatus"]["reason"] = json!("attempts-exhausted");
        exhausted["applicationStatus"]["recovery"] = json!("correct-input");
        exhausted["applicationStatus"]["automaticRetry"]["attempts"] = json!(3);
        assert!(BRegProposal::from_slice(&serde_json::to_vec(&exhausted).unwrap()).is_ok());
        for state in ["applied", "cancelled"] {
            let mut erased = application_status_document(state, "automatic");
            for field in ["applicationStatus", "application", "effectDigest"] {
                erased.as_object_mut().unwrap().remove(field);
            }
            let decoded = BRegProposal::from_slice(&serde_json::to_vec(&erased).unwrap()).unwrap();
            assert!(decoded.application_status().is_none(), "{state}");
        }
    }

    #[test]
    fn party_scope_refusals_are_blocked_with_cancel_recovery() {
        for reason in ["target-outside-party", "transfer-refused"] {
            let mut value = application_status_document("blocked", "manual");
            value["applicationStatus"]["reason"] = json!(reason);
            value["applicationStatus"]["recovery"] = json!("cancel");
            value["links"]["apply"]["availability"] = json!({
                "available": false, "observedRevision": 2, "reason": reason, "recovery": "cancel"
            });
            let decoded = BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
            let link = &decoded.links["apply"];
            let error = unavailable(link.availability().unwrap());
            assert!(error
                .to_string()
                .contains(&format!("reason {reason}, recovery cancel")));
            value["applicationStatus"]["state"] = json!("pending");
            assert!(BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
        }
    }

    /// The register can name a block this client has never heard of, and a
    /// caller must still learn that the Proposal is blocked.
    #[test]
    fn a_blocked_reason_is_read_when_well_formed_and_refused_otherwise() {
        let served = |reason: Value| {
            let mut value = application_status_document("awaiting-review", "manual");
            value["blockedReason"] = reason;
            BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap())
        };
        let longest = "a".repeat(64);
        for reason in [
            "package-changed",
            "review-ended",
            "a-reason-from-a-later-release",
            "step-2",
            &longest,
        ] {
            assert_eq!(
                served(json!(reason)).unwrap().blocked_reason(),
                Some(reason)
            );
        }
        let too_long = "a".repeat(65);
        for reason in [
            "",
            "-",
            "2-step",
            "Package-Changed",
            "package_changed",
            "package changed",
            "package--changed",
            "package-changed-",
            "package-changed\n",
            "bloqu\u{e9}",
            &too_long,
        ] {
            assert!(served(json!(reason)).is_err(), "{reason:?}");
        }
        assert!(served(json!(1)).is_err());
    }

    #[test]
    fn package_change_names_rebase_or_cancel_in_closed_recovery_vocabularies() {
        let mut value = application_status_document("blocked", "manual");
        value["blockedReason"] = json!("package-changed");
        value["applicationStatus"]["reason"] = json!("package-changed");
        value["applicationStatus"]["recovery"] = json!("rebase");
        value["links"]["apply"]["availability"] = json!({
            "available":false,
            "observedRevision":2,
            "reason":"package-changed",
            "recovery":"rebase"
        });
        let decoded = BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap())
            .expect("the canonical package block is a typed rebase recovery");
        assert_eq!(
            serde_json::to_value(decoded.application_status().unwrap()).unwrap(),
            value["applicationStatus"]
        );

        let mut closed = value.clone();
        closed["applicationStatus"]["recovery"] = json!("cancel");
        closed["links"]["apply"]["availability"]["recovery"] = json!("cancel");
        let decoded = BRegProposal::from_slice(&serde_json::to_vec(&closed).unwrap())
            .expect("a package block on an Action nobody can start is a typed cancel recovery");
        assert_eq!(
            serde_json::to_value(decoded.application_status().unwrap()).unwrap(),
            closed["applicationStatus"]
        );

        for (reason, recovery) in [
            ("contract-changed", "rebase"),
            ("package-changed", "correct-input"),
            ("package-changed", "refresh"),
        ] {
            let mut stale = value.clone();
            stale["applicationStatus"]["reason"] = json!(reason);
            stale["applicationStatus"]["recovery"] = json!(recovery);
            stale["links"]["apply"]["availability"]["reason"] = json!(reason);
            stale["links"]["apply"]["availability"]["recovery"] = json!(recovery);
            assert!(
                BRegProposal::from_slice(&serde_json::to_vec(&stale).unwrap()).is_err(),
                "{reason}/{recovery}"
            );
        }
    }

    #[test]
    fn application_status_rejects_unbound_inconsistent_and_unbounded_retry_claims() {
        type CorruptDocument = fn(&mut Value);
        let cases: &[(&str, CorruptDocument)] = &[
            ("missing frozen digest", |v| {
                v.as_object_mut().unwrap().remove("effectDigest");
            }),
            ("malformed frozen digest", |v| {
                v["effectDigest"] = json!("sha256:UPPERCASE");
            }),
            ("missing submission version", |v| {
                v.as_object_mut().unwrap().remove("submissionVersion");
            }),
            ("zero submission version", |v| {
                v["submissionVersion"] = json!(0);
            }),
            ("overflowing submission version", |v| {
                v["submissionVersion"] = json!(4_294_967_296_u64);
            }),
            ("receipt version differs from frozen version", |v| {
                *v = application_status_document("applied", "automatic");
                v["application"]["submissionVersion"] = json!(2);
            }),
            ("receipt digest differs from frozen digest", |v| {
                *v = application_status_document("applied", "automatic");
                v["application"]["effectDigest"] = json!(format!("sha256:{}", "b".repeat(64)));
            }),
            (
                "submitted pending status cannot retain an application receipt",
                |v| {
                    v["application"] = json!({"applicationId":ID,"submissionVersion":1,"effectDigest":REVISION,"resultLinks":[]});
                },
            ),
            ("recovery without a reason is not a status", |v| {
                v["applicationStatus"]["recovery"] = json!("retry");
            }),
            (
                "cancelled proposal cannot retain an application receipt",
                |v| {
                    *v = application_status_document("applied", "automatic");
                    v["state"] = json!("cancelled");
                    v.as_object_mut().unwrap().remove("applicationStatus");
                },
            ),
            ("retained receipt requires top-level frozen digest", |v| {
                *v = application_status_document("applied", "automatic");
                v.as_object_mut().unwrap().remove("applicationStatus");
                v.as_object_mut().unwrap().remove("effectDigest");
            }),
            ("retained receipt requires positive frozen version", |v| {
                *v = application_status_document("applied", "automatic");
                v.as_object_mut().unwrap().remove("applicationStatus");
                v["submissionVersion"] = json!(0);
                v["application"]["submissionVersion"] = json!(0);
            }),
            ("draft has no frozen application", |v| {
                v["state"] = json!("draft");
            }),
            ("pending status on applied proposal", |v| {
                v["state"] = json!("applied");
            }),
            ("applied status on submitted proposal", |v| {
                *v = application_status_document("applied", "automatic");
                v["state"] = json!("submitted");
            }),
            ("applied status without receipt", |v| {
                *v = application_status_document("applied", "automatic");
                v.as_object_mut().unwrap().remove("application");
            }),
            ("cancelled status on submitted proposal", |v| {
                *v = application_status_document("cancelled", "automatic");
                v["state"] = json!("submitted");
            }),
            ("blocked status missing reason", |v| {
                *v = application_status_document("blocked", "automatic");
                v["applicationStatus"]
                    .as_object_mut()
                    .unwrap()
                    .remove("reason");
            }),
            ("blocked status missing recovery", |v| {
                *v = application_status_document("blocked", "automatic");
                v["applicationStatus"]
                    .as_object_mut()
                    .unwrap()
                    .remove("recovery");
            }),
            ("automatic status missing retry bounds", |v| {
                v["applicationStatus"]
                    .as_object_mut()
                    .unwrap()
                    .remove("automaticRetry");
            }),
            ("manual status cannot promise automatic retry", |v| {
                v["applicationStatus"]["mode"] = json!("manual");
            }),
            ("zero maximum attempts", |v| {
                v["applicationStatus"]["automaticRetry"]["maximumAttempts"] = json!(0);
            }),
            ("maximum attempts exceeds governed ceiling", |v| {
                v["applicationStatus"]["automaticRetry"]["maximumAttempts"] = json!(1001);
            }),
            ("overflowing attempts", |v| {
                v["applicationStatus"]["automaticRetry"]["attempts"] = json!(65_536);
            }),
            ("negative attempts", |v| {
                v["applicationStatus"]["automaticRetry"]["attempts"] = json!(-1);
            }),
            ("attempts exceed maximum", |v| {
                v["applicationStatus"]["automaticRetry"]["attempts"] = json!(4);
            }),
            ("exhausted job cannot be scheduled", |v| {
                v["applicationStatus"]["automaticRetry"]["attempts"] = json!(3);
            }),
            ("blocked job cannot be scheduled", |v| {
                *v = application_status_document("blocked", "automatic");
                v["applicationStatus"]["automaticRetry"]["scheduled"] = json!(true);
            }),
            ("terminal job cannot be scheduled", |v| {
                *v = application_status_document("applied", "automatic");
                v["applicationStatus"]["automaticRetry"] =
                    json!({"scheduled":true,"attempts":1,"maximumAttempts":3});
            }),
            ("unknown status member", |v| {
                v["applicationStatus"]["workerId"] = json!("private-canary");
            }),
            ("unknown retry member", |v| {
                v["applicationStatus"]["automaticRetry"]["nextAttemptAt"] = json!("private-canary");
            }),
            ("unknown status state", |v| {
                v["applicationStatus"]["state"] = json!("ready");
            }),
            ("awaiting review is not an application refusal", |v| {
                *v = application_status_document("awaiting-review", "automatic");
                v["applicationStatus"]["reason"] = json!("application-refused");
                v["applicationStatus"]["recovery"] = json!("correct-input");
            }),
            ("awaiting review needs a submitted proposal", |v| {
                *v = application_status_document("awaiting-review", "manual");
                v["state"] = json!("draft");
            }),
            ("application status has no terminal recovery", |v| {
                *v = application_status_document("blocked", "automatic");
                v["applicationStatus"]["recovery"] = json!("terminal");
            }),
            ("application status has no revise recovery", |v| {
                *v = application_status_document("blocked", "automatic");
                v["applicationStatus"]["recovery"] = json!("revise");
            }),
            ("application status has no refresh recovery", |v| {
                *v = application_status_document("blocked", "automatic");
                v["applicationStatus"]["recovery"] = json!("refresh");
            }),
            ("application status has no receipt-only recovery", |v| {
                *v = application_status_document("blocked", "automatic");
                v["applicationStatus"]["recovery"] = json!("receipt-only");
            }),
        ];
        for (label, mutate) in cases {
            let mut value = application_status_document("pending", "automatic");
            mutate(&mut value);
            assert!(
                BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap()).is_err(),
                "{label}"
            );
        }
    }

    #[test]
    fn purpose_bindings_require_the_exact_advertised_action_and_profile() {
        let actions = json!([
            {"actionId":"correct-address","accessProfile":"reviewer","operations":["get-review-context"]},
            {"actionId":"correct-address","accessProfile":"status","operations":["get-review-status"]},
        ]);
        let source = "https://registry.example/";
        assert!(BRegProposalReviewBinding::from_metadata(
            &actions,
            source,
            "reviewer",
            "correct-address",
            false
        )
        .is_ok());
        assert!(BRegProposalReviewBinding::from_metadata(
            &actions,
            source,
            "status",
            "correct-address",
            true
        )
        .is_ok());
        assert!(BRegProposalReviewBinding::from_metadata(
            &actions,
            source,
            "status",
            "correct-address",
            false
        )
        .is_err());
        assert!(BRegProposalReviewBinding::from_metadata(
            &actions,
            source,
            "reviewer",
            "correct-address",
            true
        )
        .is_err());
        assert!(BRegProposalReviewBinding::from_metadata(
            &actions,
            source,
            "reviewer",
            "other-action",
            false
        )
        .is_err());
    }
    #[tokio::test]
    async fn direct_review_read_refuses_foreign_binding_and_noncanonical_id_before_io() {
        let source = client("https://registry.example/");
        let actions = json!([{"actionId":"correct-address","accessProfile":"reviewer","operations":["get-review-context"]}]);
        let binding = BRegProposalReviewBinding::from_metadata(
            &actions,
            &source.source_binding(),
            "reviewer",
            "correct-address",
            false,
        )
        .unwrap();
        assert!(client("https://other.example/")
            .read_proposal_review_by_id(&binding, ID)
            .await
            .is_err());
        assert!(source
            .read_proposal_review_by_id(&binding, "../other")
            .await
            .is_err());
        for id in [
            "123E4567-E89B-42D3-A456-426614174000",
            "123e4567e89b42d3a456426614174000",
            "00000000-0000-0000-0000-000000000000",
        ] {
            assert!(source
                .read_proposal_review_by_id(&binding, id)
                .await
                .is_err());
        }
    }
    #[test]
    fn application_receipts_accept_only_the_authorized_actor_pair() {
        let mut value = document();
        value["state"] = json!("applied");
        value["effectDigest"] = json!(REVISION);
        value["application"] = json!({"applicationId":ID,"submissionVersion":1,"effectDigest":REVISION,"resultLinks":[]});
        assert!(BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap()).is_ok());
        value["application"]["appliedBy"] = json!(format!("hmac-sha256:{}", "a".repeat(64)));
        value["application"]["appliedAt"] = json!("2026-10-16T01:02:03.000004Z");
        assert!(BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap()).is_ok());
        for field in ["appliedBy", "appliedAt"] {
            let mut partial = value.clone();
            partial["application"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(BRegProposal::from_slice(&serde_json::to_vec(&partial).unwrap()).is_err());
        }
        for field in ["reason", "reasonPresent"] {
            let mut widened = value.clone();
            widened["application"][field] = json!("private-canary");
            assert!(BRegProposal::from_slice(&serde_json::to_vec(&widened).unwrap()).is_err());
        }
    }
    fn client(origin: &str) -> BaseRegistryClient {
        BaseRegistryClient::new(BaseRegistryClientConfig::new_without_peer_policy(
            origin.parse().unwrap(),
        ))
        .unwrap()
    }
    #[test]
    fn asks_are_known_proposal_members_and_terminal_reasons_are_closed() {
        let mut value = document();
        value["asks"] = json!([{"id":"00000000-0000-4000-8000-000000000007","text":"Why?","wants":[{"kind":"answer"}],"askedAt":"2026-11-27T00:00:00Z","state":"open","links":{}}]);
        assert!(BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap()).is_ok());
        for reason in ["ask-answered", "ask-closed", "ask-due-passed"] {
            let available: Result<BRegAvailability, _> = serde_json::from_value(
                json!({"available":false,"observedRevision":2,"reason":reason,"recovery":"receipt-only"}),
            );
            assert!(available.is_ok(), "known ask reason {reason}");
            assert!(valid_availability(
                &available.unwrap(),
                2,
                BRegProposalState::Submitted
            ));
        }
    }
    fn document() -> Value {
        json!({"id":ID,"actionId":"correct-address","actionRevision":REVISION,
        "submissionVersion":1,"revision":2,"state":"submitted","effectDigest":REVISION,"links":{
            "self":{"method":"GET","path":format!("/v1/proposals/{ID}"),"accessProfile":"author","operation":"get"},
            "apply":{"method":"POST","path":format!("/v1/proposals/{ID}/apply"),"accessProfile":"author","operation":"apply","ifMatch":"\"original-condition\"",
                "availability":{"available":true,"observedRevision":2}}
        }})
    }
    fn proposal(client: &BaseRegistryClient, value: Value) -> BRegProposal {
        BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .bind(client.source_binding())
    }
    #[test]
    fn inspection_is_inert_and_transitions_are_bound_to_the_client_origin() {
        let client = client("https://registry.example/base/");
        let bytes = serde_json::to_vec(&document()).unwrap();
        let inert = BRegProposal::from_slice(&bytes).unwrap();
        let key = BRegIdempotencyKey::parse("original-key").unwrap();
        assert!(client
            .prepare_proposal(&inert, "apply", json!({}), &key)
            .is_err());
        let bound = proposal(&client, document());
        let attempt = client
            .prepare_proposal(
                &bound,
                "apply",
                json!({"submissionVersion":1,"effectDigest":REVISION}),
                &key,
            )
            .unwrap();
        assert!(!format!("{attempt:?}").contains("original-key"));
        let other = super::tests::client("https://other.example/");
        assert!(other
            .prepare_proposal(&bound, "apply", json!({}), &key)
            .is_err());
        let restored = BRegPreparedProposal::from_slice(attempt.as_bytes()).unwrap();
        assert!(!restored.executable);
        assert!(
            client
                .recover_proposal(&bound, &restored)
                .unwrap()
                .executable
        );
        assert_eq!(restored.as_bytes(), attempt.as_bytes());
    }
    #[test]
    fn unavailable_transition_refusal_names_the_link_reason_and_recovery() {
        let client = client("https://registry.example/");
        let mut pending = document();
        pending["links"]["apply"]["availability"] = json!({"available":false,
            "observedRevision":2,"reason":"pending-review","recovery":"refresh"});
        let error = client
            .prepare_proposal(
                &proposal(&client, pending),
                "apply",
                json!({"submissionVersion":1,"effectDigest":REVISION}),
                &BRegIdempotencyKey::parse("early-apply").unwrap(),
            )
            .unwrap_err();
        assert_eq!(error.kind(), "invalid-request");
        let message = error.to_string();
        assert!(message.contains("pending-review"), "{message}");
        assert!(message.contains("refresh"), "{message}");
    }
    #[test]
    fn committed_recovery_retains_original_condition_body_key_and_contract() {
        let client = client("https://registry.example/");
        let original = proposal(&client, document());
        let attempt = client
            .prepare_proposal(
                &original,
                "apply",
                json!({"submissionVersion":1,"effectDigest":REVISION}),
                &BRegIdempotencyKey::parse("original-key").unwrap(),
            )
            .unwrap();
        let mut terminal = document();
        terminal["state"] = json!("applied");
        terminal["application"] = json!({"applicationId":ID,"submissionVersion":1,
            "effectDigest":REVISION,"resultLinks":[]});
        terminal["revision"] = json!(3);
        terminal["links"]["apply"]["ifMatch"] = json!("\"current-condition\"");
        terminal["links"]["apply"]["availability"] = json!({"available":false,"observedRevision":3,"reason":"already-applied","recovery":"receipt-only"});
        let terminal = proposal(&client, terminal);
        assert!(client
            .prepare_proposal(
                &terminal,
                "apply",
                json!({}),
                &BRegIdempotencyKey::parse("new-key").unwrap()
            )
            .is_err());
        let recovered = client.recover_proposal(&terminal, &attempt).unwrap();
        assert_eq!(recovered.as_bytes(), attempt.as_bytes());
        let mut changed = document();
        changed["actionRevision"] =
            json!("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assert!(client
            .recover_proposal(&proposal(&client, changed), &attempt)
            .is_err());
        let mut revoked = document();
        revoked["links"].as_object_mut().unwrap().remove("apply");
        assert!(client
            .recover_proposal(&proposal(&client, revoked), &attempt)
            .is_err());
    }
    #[test]
    fn revised_and_rebased_receipts_require_the_exact_next_draft_version() {
        let client = client("https://registry.example/");
        for operation in ["revise", "rebase"] {
            let mut original = document();
            let mut link = original["links"]["apply"].clone();
            link["path"] = json!(format!("/v1/proposals/{ID}/{operation}"));
            link["operation"] = json!(operation);
            original["links"] = json!({operation:link});
            let attempt = client
                .prepare_proposal(
                    &proposal(&client, original.clone()),
                    operation,
                    if operation == "rebase" {
                        json!({"input":{"address":"Updated"}})
                    } else {
                        json!({})
                    },
                    &BRegIdempotencyKey::parse("retained-transition").unwrap(),
                )
                .unwrap();
            let mut current = original;
            current["state"] = json!("draft");
            current.as_object_mut().unwrap().remove("effectDigest");
            current["submissionVersion"] = json!(2);
            current["revision"] = json!(3);
            current["links"][operation]["ifMatch"] = json!("\"new-condition\"");
            current["links"][operation]["availability"] = if operation == "revise" {
                json!({"available":false,"observedRevision":3,"reason":"stale-revision","recovery":"receipt-only"})
            } else {
                json!({"available":true,"observedRevision":3})
            };
            if operation == "rebase" {
                current["actionRevision"] = json!(
                    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                );
            }
            assert_eq!(
                client
                    .recover_proposal(&proposal(&client, current.clone()), &attempt)
                    .unwrap()
                    .as_bytes(),
                attempt.as_bytes()
            );
            for (key, value) in [
                ("submissionVersion", json!(3)),
                ("revision", json!(4)),
                ("state", json!("submitted")),
            ] {
                let mut unrelated = current.clone();
                unrelated[key] = value;
                if key == "state" {
                    unrelated["effectDigest"] = json!(REVISION);
                }
                if key == "revision" {
                    unrelated["links"][operation]["availability"]["observedRevision"] = json!(4);
                }
                assert!(
                    client
                        .recover_proposal(&proposal(&client, unrelated), &attempt)
                        .is_err(),
                    "{operation}:{key}"
                );
            }
            if operation == "revise" {
                current["actionRevision"] = json!(
                    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                );
                assert!(client
                    .recover_proposal(&proposal(&client, current), &attempt)
                    .is_err());
            }
        }
    }

    #[tokio::test]
    async fn proposal_get_accepts_both_sides_of_the_thread_and_enforces_message_bounds() {
        let mut value = document();
        value["turn"] = json!("official");
        value["messages"] = json!({
            "count": 1001, "unread": 1000, "lastSentAt": "2026-12-01T10:00:00Z",
            "items": [{"id": ID, "from": "official", "mine": false,
                "sentAt": "2026-12-01T10:00:00Z", "text": "Received"}],
            "links": {"list": {"method": "GET", "path": format!("/v1/proposals/{ID}/messages"),
                "accessProfile": "author", "operation": "message",
                "availability": {"available": true, "observedRevision": 2}}}
        });
        let (client, response, server) = proposal_response_client(value.clone()).await;
        let binding = BRegProposalGetBinding::from_metadata(
            &json!({"method":"GET","path":"/v1/proposals/{proposal_id}","accessProfiles":["author"]}),
            &client.source_binding(),
            "author",
        )
        .unwrap();
        for count in [1001, 2000] {
            value["messages"]["count"] = json!(count);
            *response.lock().unwrap() = value.clone();
            let proposal = client.get_proposal(&binding, ID).await.unwrap().value;
            let messages = proposal.messages().unwrap();
            assert_eq!((messages.count, messages.unread), (count, 1000));
        }
        for (count, unread) in [(2001, 1000), (2000, 1001), (12, 13)] {
            value["messages"]["count"] = json!(count);
            value["messages"]["unread"] = json!(unread);
            *response.lock().unwrap() = value.clone();
            assert!(
                matches!(
                    client.get_proposal(&binding, ID).await,
                    Err(BaseRegistryClientError::Protocol {
                        failure: BRegProtocolFailure::Body,
                        ..
                    })
                ),
                "count={count}, unread={unread}"
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn proposal_uuid_lookup_refuses_foreign_bindings_and_noncanonical_ids_before_io() {
        let source = client("https://registry.example/tenant/");
        let descriptor = json!({"method":"GET","path":"/v1/proposals/{proposal_id}","accessProfiles":["reviewer"]});
        let binding = BRegProposalGetBinding::from_metadata(
            &descriptor,
            &source.source_binding(),
            "reviewer",
        )
        .unwrap();
        assert!(client("https://other.example/")
            .get_proposal(&binding, ID)
            .await
            .is_err());
        for id in [
            "../secret",
            "00000000-0000-4000-8000-00000000000A",
            "123e4567e89b42d3a456426614174000",
            "00000000-0000-0000-0000-000000000000",
            "invalid",
        ] {
            assert!(source.get_proposal(&binding, id).await.is_err());
        }
        let mut disclosed = document();
        disclosed["input"] = json!({"addressLine":"Allowed"});
        assert_eq!(proposal(&source, disclosed).input().unwrap().len(), 1);
    }
    #[test]
    fn link_confinement_duplicate_members_and_revision_bound_availability_are_checked() {
        for path in [
            "https://other.example/",
            "/v1/proposals/../secret",
            "/v1/proposals/%2e%2e",
            "/v1/proposals/a?accessProfile=admin",
        ] {
            let mut invalid = document();
            invalid["links"]["apply"]["path"] = json!(path);
            assert!(BRegProposal::from_slice(&serde_json::to_vec(&invalid).unwrap()).is_err());
        }
        let mut invalid = document();
        invalid["links"]["apply"]["availability"]["observedRevision"] = json!(1);
        assert!(BRegProposal::from_slice(&serde_json::to_vec(&invalid).unwrap()).is_err());
        assert!(BRegProposal::from_slice(br#"{"id":"a","id":"b"}"#).is_err());
        let mut start_only = document();
        start_only["links"] = json!({});
        assert!(BRegProposal::from_slice(&serde_json::to_vec(&start_only).unwrap()).is_ok());
    }
    #[test]
    fn a_get_grant_does_not_promote_collection_authority() {
        assert!(BRegProposalCollection::from_metadata(
            &json!({"method":"GET","path":"/v1/proposals","accessProfiles":["list-author"]}),
            "https://registry.example/",
            REVISION,
            "get-author"
        )
        .is_err());
        assert!(BRegProposalCollection::from_metadata(
            &json!({"method":"GET","path":"/v1/proposals","accessProfiles":["list-author"]}),
            "https://registry.example/",
            REVISION,
            "list-author"
        )
        .is_ok());
    }
    #[tokio::test]
    async fn proposal_list_refuses_items_outside_requested_state() {
        use axum::{extract::State, routing::get, Json, Router};
        use std::sync::{Arc, Mutex};

        let response = Arc::new(Mutex::new(json!({"items":[]})));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/v1/proposals",
                get(|State(value): State<Arc<Mutex<Value>>>| async move {
                    (
                        [
                            (
                                "traceparent",
                                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                            ),
                            ("cache-control", "no-store"),
                            ("vary", "authorization, accept"),
                        ],
                        Json(value.lock().unwrap().clone()),
                    )
                }),
            )
            .with_state(response.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = client(&format!("http://{address}/"));
        let collection = BRegProposalCollection::from_metadata(
            &json!({"method":"GET","path":"/v1/proposals","accessProfiles":["author"]}),
            &client.source_binding(),
            REVISION,
            "author",
        )
        .unwrap();
        let states = [
            BRegProposalState::Draft,
            BRegProposalState::Submitted,
            BRegProposalState::Applied,
            BRegProposalState::Cancelled,
        ];
        for returned in states {
            let mut item = document();
            item["state"] = serde_json::to_value(returned).unwrap();
            item["turn"] = json!(match returned {
                BRegProposalState::Draft => "party",
                BRegProposalState::Submitted => "official",
                _ => "nobody",
            });
            if returned == BRegProposalState::Draft {
                item.as_object_mut().unwrap().remove("effectDigest");
            } else if returned == BRegProposalState::Applied {
                item["application"] = json!({"applicationId":ID,"submissionVersion":1,
                    "effectDigest":REVISION,"resultLinks":[]});
            }
            *response.lock().unwrap() = json!({"items":[item]});
            for requested in states {
                let query = BRegProposalQuery {
                    state: Some(requested),
                    ..Default::default()
                };
                let result = client.list_proposals(&collection, &query).await;
                assert_eq!(
                    result.is_ok(),
                    requested == returned,
                    "requested {requested:?}, returned {returned:?}"
                );
            }
            assert!(client
                .list_proposals(&collection, &BRegProposalQuery::default())
                .await
                .is_ok());
        }
        *response.lock().unwrap() = json!({"items":[]});
        assert!(client
            .list_proposals(
                &collection,
                &BRegProposalQuery {
                    state: Some(BRegProposalState::Submitted),
                    ..Default::default()
                }
            )
            .await
            .is_ok());
        server.abort();
    }
    #[test]
    fn promoted_links_bind_method_operation_resource_and_selected_profile() {
        for (field, value) in [
            ("method", "GET"),
            ("operation", "cancel"),
            (
                "path",
                "/v1/proposals/00000000-0000-4000-8000-000000000002/apply",
            ),
            ("ifMatch", "\"bad\"quote\""),
        ] {
            let mut invalid = document();
            invalid["links"]["apply"][field] = json!(value);
            assert!(
                BRegProposal::from_slice(&serde_json::to_vec(&invalid).unwrap()).is_err(),
                "{field}"
            );
        }
        let parsed = BRegProposal::from_slice(&serde_json::to_vec(&document()).unwrap()).unwrap();
        assert!(parsed
            .clone()
            .bind_profile("https://registry.example/base/".to_owned(), "other-profile")
            .is_err());
        assert!(parsed
            .bind_profile("https://registry.example/base/".to_owned(), "author")
            .is_ok());
    }
    #[test]
    fn lifecycle_bodies_are_closed_before_transport() {
        for (operation, body) in [
            ("submit", json!({"input":{}})),
            ("edit", json!({})),
            (
                "apply",
                json!({"proposalVersion":1,"effectDigest":REVISION}),
            ),
            (
                "apply",
                json!({"submissionVersion":0,"effectDigest":REVISION}),
            ),
            ("revise", json!({"rebase":true})),
        ] {
            assert!(validate_body(operation, &body).is_err());
        }
        assert!(validate_body(
            "apply",
            &json!({"submissionVersion":1,"effectDigest":REVISION})
        )
        .is_ok());
        assert!(validate_body("rebase", &json!({"input":{"address":"Example"}})).is_ok());
    }

    #[tokio::test]
    async fn proposal_list_refuses_mismatched_ask_link_access_profile() {
        use axum::{extract::State, routing::get, Json, Router};
        use std::sync::{Arc, Mutex};

        let ask_id = "00000000-0000-4000-8000-000000000099";
        let make_item = |profile: &str| {
            let mut item = document();
            item["turn"] = json!("party");
            item["asks"] = json!([{
                "id": ask_id,
                "text": "Provide proof",
                "wants": [{"kind": "answer"}],
                "askedAt": "2026-11-27T10:00:00Z",
                "state": "open",
                "links": {
                    "answer": {
                        "method": "POST",
                        "path": format!("/v1/proposals/{ID}/asks/{ask_id}/answer"),
                        "accessProfile": profile,
                        "operation": "answer",
                        "ifMatch": "\"etag-1\"",
                        "availability": {"available": true, "observedRevision": 2}
                    }
                }
            }]);
            item
        };
        let response = Arc::new(Mutex::new(json!({"items": [make_item("author")]})));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/v1/proposals",
                get(|State(value): State<Arc<Mutex<Value>>>| async move {
                    (
                        [
                            (
                                "traceparent",
                                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                            ),
                            ("cache-control", "no-store"),
                            ("vary", "authorization, accept"),
                        ],
                        Json(value.lock().unwrap().clone()),
                    )
                }),
            )
            .with_state(response.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = client(&format!("http://{address}/"));
        let collection = BRegProposalCollection::from_metadata(
            &json!({"method":"GET","path":"/v1/proposals","accessProfiles":["author"]}),
            &client.source_binding(),
            REVISION,
            "author",
        )
        .unwrap();
        assert!(
            client
                .list_proposals(&collection, &BRegProposalQuery::default())
                .await
                .is_ok(),
            "matching ask link accessProfile must succeed"
        );
        *response.lock().unwrap() = json!({"items": [make_item("other-profile")]});
        let result = client
            .list_proposals(&collection, &BRegProposalQuery::default())
            .await;
        assert!(
            result.is_err(),
            "list_proposals must reject an ask link whose accessProfile differs from the collection profile"
        );
        server.abort();
    }

    #[tokio::test]
    async fn unavailable_names_application_pending_and_limit_reached_and_addition_preserves_reason()
    {
        let app_pending = unavailable(&BRegAvailability {
            available: false,
            observed_revision: 2,
            reason: Some(BRegAvailabilityReason::ApplicationPending),
            recovery: Some(BRegRecoveryHint::Refresh),
        });
        assert!(
            app_pending
                .to_string()
                .contains("reason application-pending, recovery refresh"),
            "unexpected error: {app_pending}"
        );
        let limit_reached = unavailable(&BRegAvailability {
            available: false,
            observed_revision: 2,
            reason: Some(BRegAvailabilityReason::LimitReached),
            recovery: Some(BRegRecoveryHint::ReceiptOnly),
        });
        assert!(
            limit_reached
                .to_string()
                .contains("reason limit-reached, recovery receipt-only"),
            "unexpected error: {limit_reached}"
        );

        let mut doc = document();
        doc["additions"] = json!({
            "other": {
                "id": "other",
                "maximumBytes": 1024,
                "maximumCount": 1,
                "contentTypes": ["text/plain"],
                "classification": "internal",
                "items": [],
                "links": {
                    "add": {
                        "method": "POST",
                        "path": format!("/v1/proposals/{ID}/additions/other"),
                        "accessProfile": "author",
                        "operation": "add",
                        "ifMatch": "\"etag-1\"",
                        "availability": {
                            "available": false,
                            "observedRevision": 2,
                            "reason": "limit-reached",
                            "recovery": "receipt-only"
                        }
                    }
                }
            }
        });
        let client = client("https://registry.example/");
        let proposal = BRegProposal::from_slice(&serde_json::to_vec(&doc).unwrap())
            .unwrap()
            .bind_profile(client.source_binding(), "author")
            .unwrap();
        let key = BRegIdempotencyKey::parse("addition-unavailable").unwrap();
        let error = client
            .add_proposal_addition(&proposal, "other", "text/plain", b"hello", &key)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("reason limit-reached, recovery receipt-only"),
            "add_proposal_addition must report the served availability reason: {error}"
        );
    }
}
