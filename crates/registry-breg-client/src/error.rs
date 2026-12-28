use registry_platform_httpsec::TraceId;
use registry_platform_httputil::client::TokenError;
use thiserror::Error;

use crate::{BRegMetadataError, BRegMetadataErrorKind};

pub use registry_platform_httputil::client::TransportKind;

/// One bounded machine-readable Problem detail code.
///
/// Immediate actions use package-declared refusal codes. Statistical release
/// refusals and withdrawals use closed engine vocabularies validated by the
/// decoder. The value is service-supplied text, so callers read it through
/// `as_str` rather than rendering it in an error message.
#[derive(Clone, PartialEq, Eq)]
pub struct BRegRefusalCode(String);

impl BRegRefusalCode {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        (!value.is_empty() && value.chars().count() <= 128 && !value.chars().any(char::is_control))
            .then(|| Self(value.to_owned()))
    }

    /// Borrow the declared refusal code.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

pub(crate) fn valid_guard_reason(reason: &str) -> bool {
    matches!(reason.as_bytes().first(), Some(b'a'..=b'z'))
        && reason.len() <= 64
        && reason
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

impl std::fmt::Debug for BRegRefusalCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("BRegRefusalCode(<undisclosed>)")
    }
}

/// One validated location named by a Base Registry Engine Problem.
///
/// The service supplies this value from a closed product grammar. The client
/// validates that grammar and the shared 256-character bound before retaining
/// the location. Read it explicitly through [`Self::as_str`]; it is not
/// rendered into an error message or debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct BRegProblemFieldPath(String);

impl BRegProblemFieldPath {
    pub(crate) fn from_validated(value: &str) -> Self {
        Self(value.to_owned())
    }

    /// Borrow the validated problem location.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for BRegProblemFieldPath {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("BRegProblemFieldPath(<undisclosed>)")
    }
}

/// A bounded, declared row-local constraint named by a mutation conflict.
///
/// These identifiers are available only through explicit access. Default
/// error formatting does not render them. The server omits this entire
/// extension when any referenced field is not readable by the caller.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
#[serde(
    tag = "constraintKind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum BRegConstraintViolation {
    Compare {
        record_type: String,
        constraint_id: String,
        left: String,
        right: String,
    },
    IntRange {
        record_type: String,
        constraint_id: String,
        field: String,
    },
    Vocabulary {
        record_type: String,
        constraint_id: String,
        field: String,
    },
}

impl BRegConstraintViolation {
    #[must_use]
    pub fn record_type(&self) -> &str {
        match self {
            Self::Compare { record_type, .. }
            | Self::IntRange { record_type, .. }
            | Self::Vocabulary { record_type, .. } => record_type,
        }
    }

    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Compare { constraint_id, .. }
            | Self::IntRange { constraint_id, .. }
            | Self::Vocabulary { constraint_id, .. } => constraint_id,
        }
    }

    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Compare { .. } => "compare",
            Self::IntRange { .. } => "int-range",
            Self::Vocabulary { .. } => "vocabulary",
        }
    }
}

impl std::fmt::Debug for BRegConstraintViolation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("BRegConstraintViolation(<undisclosed>)")
    }
}

/// Constraint locator carried inside a disclosed `422 field.rule-failed` problem.
///
/// Identifiers are available only through explicit access. Default error
/// formatting does not render them.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BRegFieldRuleConstraint {
    pub record_type: String,
    pub constraint_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub left: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub right: Option<String>,
}

impl std::fmt::Debug for BRegFieldRuleConstraint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("BRegFieldRuleConstraint(<undisclosed>)")
    }
}

/// One closed Base Registry Engine Problem code accepted by the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BRegProblemCode {
    AccessProfileAmbiguous,
    ActingForNotHeld,
    ActingForTargetOutsideParty,
    ActingForTransferRefused,
    ActionEvidenceFailed,
    ActionGuardFailed,
    ActionHandlerFailed,
    ActionReceiptAbsent,
    ActionRefused,
    AttachmentContentType,
    AttachmentDigestMismatch,
    AttachmentSlotWriteOnce,
    AttachmentLimitReached,
    AttachmentRequired,
    AttachmentNotAllowed,
    AttachmentDocumentType,
    AttachmentVerificationPending,
    AttachmentVerificationRejected,
    AttachmentTooLarge,
    AuthenticationRefused,
    CallContextInvalid,
    CallContextRequired,
    ExternalViewIncomplete,
    FieldRuleFailed,
    HierarchyCycle,
    HierarchyMoveTooLarge,
    HierarchyTooDeep,
    IdempotencyConflict,
    IdempotencyExpired,
    IdempotencyKeyInvalid,
    IngestionChunkMismatch,
    IngestionProfileMismatch,
    IngestionReceiptErased,
    IngestionRunBlocked,
    IngestionRunNotOpen,
    LookupUnresolved,
    MembershipValidityOverlap,
    MutationConflict,
    MutationProposalRequired,
    DevelopmentTaskAssertion,
    PreconditionFailed,
    PreconditionRequired,
    ProfileNotAuthorized,
    ProposalEvaluationContractRetired,
    ProposalFormLimitReached,
    ProposalFormUndeclared,
    ProposalMessageLimitReached,
    ProposalRejected,
    ProposalReviewResultMismatch,
    ProposalStartAuthorityRefused,
    ProposalSubjectChanged,
    ProposalSubjectNotCaller,
    ProposalSubmissionExpired,
    QueryCursorInvalid,
    QueryFilterRequired,
    QueryInvalid,
    RequestAccessReasonRequired,
    RequestActingForInvalid,
    RequestActingForNotApplicable,
    RequestActingForStatementNotAccepted,
    RequestActingForStatementRequired,
    RequestInvalid,
    RequestTimeout,
    ResourceNotFound,
    RuntimeFieldEncryptionUnavailable,
    RuntimeNotReady,
    ServiceUnavailable,
    SourceUnavailable,
    StatisticalDatasetDomainViolation,
    StatisticalDatasetReleaseRefused,
    StatisticalDatasetVersionConflict,
    StatisticalDatasetVersionWithdrawn,
    StatisticsTableNotPublished,
    UnsupportedMediaType,
    WriteOutsideBoundary,
}

impl BRegProblemCode {
    pub const ALL: [Self; 75] = [
        Self::AccessProfileAmbiguous,
        Self::ActingForNotHeld,
        Self::ActingForTargetOutsideParty,
        Self::ActingForTransferRefused,
        Self::ActionEvidenceFailed,
        Self::ActionGuardFailed,
        Self::ActionHandlerFailed,
        Self::ActionReceiptAbsent,
        Self::ActionRefused,
        Self::AttachmentContentType,
        Self::AttachmentDigestMismatch,
        Self::AttachmentSlotWriteOnce,
        Self::AttachmentLimitReached,
        Self::AttachmentRequired,
        Self::AttachmentNotAllowed,
        Self::AttachmentDocumentType,
        Self::AttachmentVerificationPending,
        Self::AttachmentVerificationRejected,
        Self::AttachmentTooLarge,
        Self::AuthenticationRefused,
        Self::CallContextInvalid,
        Self::CallContextRequired,
        Self::ExternalViewIncomplete,
        Self::FieldRuleFailed,
        Self::HierarchyCycle,
        Self::HierarchyMoveTooLarge,
        Self::HierarchyTooDeep,
        Self::IdempotencyConflict,
        Self::IdempotencyExpired,
        Self::IdempotencyKeyInvalid,
        Self::IngestionChunkMismatch,
        Self::IngestionProfileMismatch,
        Self::IngestionReceiptErased,
        Self::IngestionRunBlocked,
        Self::IngestionRunNotOpen,
        Self::LookupUnresolved,
        Self::MembershipValidityOverlap,
        Self::MutationConflict,
        Self::MutationProposalRequired,
        Self::DevelopmentTaskAssertion,
        Self::PreconditionFailed,
        Self::PreconditionRequired,
        Self::ProfileNotAuthorized,
        Self::ProposalEvaluationContractRetired,
        Self::ProposalFormLimitReached,
        Self::ProposalFormUndeclared,
        Self::ProposalMessageLimitReached,
        Self::ProposalRejected,
        Self::ProposalReviewResultMismatch,
        Self::ProposalStartAuthorityRefused,
        Self::ProposalSubjectChanged,
        Self::ProposalSubjectNotCaller,
        Self::ProposalSubmissionExpired,
        Self::QueryCursorInvalid,
        Self::QueryFilterRequired,
        Self::QueryInvalid,
        Self::RequestAccessReasonRequired,
        Self::RequestActingForInvalid,
        Self::RequestActingForNotApplicable,
        Self::RequestActingForStatementNotAccepted,
        Self::RequestActingForStatementRequired,
        Self::RequestInvalid,
        Self::RequestTimeout,
        Self::ResourceNotFound,
        Self::RuntimeFieldEncryptionUnavailable,
        Self::RuntimeNotReady,
        Self::ServiceUnavailable,
        Self::SourceUnavailable,
        Self::StatisticalDatasetDomainViolation,
        Self::StatisticalDatasetReleaseRefused,
        Self::StatisticalDatasetVersionConflict,
        Self::StatisticalDatasetVersionWithdrawn,
        Self::StatisticsTableNotPublished,
        Self::UnsupportedMediaType,
        Self::WriteOutsideBoundary,
    ];

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::AccessProfileAmbiguous => "access-profile.ambiguous",
            Self::ActingForNotHeld => "acting-for.not-held",
            Self::ActingForTargetOutsideParty => "acting-for.target-outside-party",
            Self::ActingForTransferRefused => "acting-for.transfer-refused",
            Self::ActionEvidenceFailed => "action.evidence-failed",
            Self::ActionGuardFailed => "action.guard-failed",
            Self::ActionHandlerFailed => "action.handler-failed",
            Self::ActionReceiptAbsent => "action.receipt-absent",
            Self::ActionRefused => "action.refused",
            Self::AttachmentContentType => "attachment.content-type",
            Self::AttachmentDigestMismatch => "attachment.digest-mismatch",
            Self::AttachmentSlotWriteOnce => "attachment.slot-write-once",
            Self::AttachmentLimitReached => "attachment.limit-reached",
            Self::AttachmentRequired => "attachment.required",
            Self::AttachmentNotAllowed => "attachment.not-allowed",
            Self::AttachmentDocumentType => "attachment.document-type",
            Self::AttachmentVerificationPending => "attachment.verification-pending",
            Self::AttachmentVerificationRejected => "attachment.verification-rejected",
            Self::AttachmentTooLarge => "attachment.too-large",
            Self::AuthenticationRefused => "authentication.refused",
            Self::CallContextInvalid => "call-context.invalid",
            Self::CallContextRequired => "call-context.required",
            Self::ExternalViewIncomplete => "external-view.incomplete",
            Self::FieldRuleFailed => "field.rule-failed",
            Self::HierarchyCycle => "hierarchy.cycle",
            Self::HierarchyMoveTooLarge => "hierarchy.move-too-large",
            Self::HierarchyTooDeep => "hierarchy.too-deep",
            Self::IdempotencyConflict => "idempotency.key-reused",
            Self::IdempotencyExpired => "idempotency.expired",
            Self::IdempotencyKeyInvalid => "idempotency.key-invalid",
            Self::IngestionChunkMismatch => "ingestion.chunk-mismatch",
            Self::IngestionProfileMismatch => "ingestion.profile-mismatch",
            Self::IngestionReceiptErased => "ingestion.receipt-erased",
            Self::IngestionRunBlocked => "ingestion.run-blocked",
            Self::IngestionRunNotOpen => "ingestion.run-not-open",
            Self::LookupUnresolved => "lookup.unresolved",
            Self::MembershipValidityOverlap => "membership.validity-overlap",
            Self::MutationConflict => "mutation.conflict",
            Self::MutationProposalRequired => "mutation.proposal-required",
            Self::DevelopmentTaskAssertion => "platform.task-grant.development-assertion",
            Self::PreconditionFailed => "precondition.failed",
            Self::PreconditionRequired => "precondition.required",
            Self::ProfileNotAuthorized => "profile.not-authorized",
            Self::ProposalEvaluationContractRetired => "proposal.evaluation-contract-retired",
            Self::ProposalFormLimitReached => "proposal.form-limit-reached",
            Self::ProposalFormUndeclared => "proposal.form-undeclared",
            Self::ProposalMessageLimitReached => "proposal.message-limit-reached",
            Self::ProposalRejected => "proposal.rejected",
            Self::ProposalReviewResultMismatch => "proposal.review-result-mismatch",
            Self::ProposalSubjectChanged => "proposal.subject-changed",
            Self::ProposalSubjectNotCaller => "proposal.subject-not-caller",
            Self::ProposalStartAuthorityRefused => "proposal.start-authority-refused",
            Self::ProposalSubmissionExpired => "proposal.submission-expired",
            Self::QueryCursorInvalid => "query.cursor-invalid",
            Self::QueryFilterRequired => "query.filter-required",
            Self::QueryInvalid => "query.invalid",
            Self::RequestAccessReasonRequired => "request.access-reason-required",
            Self::RequestActingForInvalid => "request.acting-for-invalid",
            Self::RequestActingForNotApplicable => "request.acting-for-not-applicable",
            Self::RequestActingForStatementNotAccepted => {
                "request.acting-for-statement-not-accepted"
            }
            Self::RequestActingForStatementRequired => "request.acting-for-statement-required",
            Self::RequestInvalid => "request.invalid",
            Self::RequestTimeout => "request.timeout",
            Self::ResourceNotFound => "resource.not-found",
            Self::RuntimeFieldEncryptionUnavailable => "runtime.field-encryption.unavailable",
            Self::RuntimeNotReady => "runtime.not-ready",
            Self::ServiceUnavailable => "service.unavailable",
            Self::SourceUnavailable => "source.unavailable",
            Self::StatisticalDatasetDomainViolation => "statistical-dataset.domain-violation",
            Self::StatisticalDatasetReleaseRefused => "statistical-dataset.release-refused",
            Self::StatisticalDatasetVersionConflict => "statistical-dataset.version-conflict",
            Self::StatisticalDatasetVersionWithdrawn => "statistical-dataset.version-withdrawn",
            Self::StatisticsTableNotPublished => "statistics.table-not-published",
            Self::UnsupportedMediaType => "unsupported.media-type",
            Self::WriteOutsideBoundary => "write.outside-boundary",
        }
    }

    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::AccessProfileAmbiguous
            | Self::CallContextInvalid
            | Self::CallContextRequired
            | Self::IdempotencyKeyInvalid
            | Self::QueryCursorInvalid
            | Self::QueryFilterRequired
            | Self::QueryInvalid
            | Self::RequestAccessReasonRequired
            | Self::RequestActingForInvalid
            | Self::RequestActingForNotApplicable
            | Self::RequestActingForStatementNotAccepted
            | Self::RequestActingForStatementRequired
            | Self::RequestInvalid => 400,
            Self::ActionEvidenceFailed => 503,
            Self::ActionHandlerFailed => 500,
            Self::AuthenticationRefused | Self::DevelopmentTaskAssertion => 401,
            Self::LookupUnresolved
            | Self::ResourceNotFound
            | Self::ProposalFormUndeclared
            | Self::StatisticsTableNotPublished => 404,
            Self::ActingForNotHeld
            | Self::IngestionProfileMismatch
            | Self::ProfileNotAuthorized
            | Self::ProposalSubjectNotCaller
            | Self::WriteOutsideBoundary => 403,
            Self::AttachmentSlotWriteOnce
            | Self::AttachmentLimitReached
            | Self::AttachmentVerificationPending
            | Self::HierarchyCycle
            | Self::HierarchyMoveTooLarge
            | Self::HierarchyTooDeep
            | Self::IdempotencyConflict
            | Self::IngestionChunkMismatch
            | Self::IngestionRunBlocked
            | Self::IngestionRunNotOpen
            | Self::MembershipValidityOverlap
            | Self::ActionReceiptAbsent
            | Self::MutationConflict
            | Self::MutationProposalRequired
            | Self::ProposalFormLimitReached
            | Self::ProposalMessageLimitReached
            | Self::ActingForTransferRefused
            | Self::ProposalRejected
            | Self::ProposalSubjectChanged
            | Self::ProposalStartAuthorityRefused
            | Self::ActingForTargetOutsideParty
            | Self::StatisticalDatasetVersionConflict => 409,
            Self::IdempotencyExpired
            | Self::IngestionReceiptErased
            | Self::ProposalEvaluationContractRetired
            | Self::ProposalSubmissionExpired
            | Self::StatisticalDatasetVersionWithdrawn => 410,
            Self::ActionGuardFailed
            | Self::PreconditionFailed
            | Self::ProposalReviewResultMismatch => 412,
            Self::AttachmentTooLarge => 413,
            Self::AttachmentContentType | Self::UnsupportedMediaType => 415,
            Self::ActionRefused
            | Self::AttachmentDigestMismatch
            | Self::AttachmentRequired
            | Self::AttachmentNotAllowed
            | Self::AttachmentDocumentType
            | Self::AttachmentVerificationRejected
            | Self::FieldRuleFailed
            | Self::StatisticalDatasetReleaseRefused => 422,
            Self::PreconditionRequired => 428,
            Self::StatisticalDatasetDomainViolation => 500,
            Self::ExternalViewIncomplete
            | Self::RuntimeFieldEncryptionUnavailable
            | Self::RuntimeNotReady
            | Self::ServiceUnavailable
            | Self::SourceUnavailable => 503,
            Self::RequestTimeout => 504,
        }
    }

    /// Whether the engine returns this 5xx code only with the attempt rolled
    /// back, for a failure a resend meets again unless the registry's package
    /// or records change: a handler that could not produce an accepted
    /// result, or a statistic outside its declared dimension domain.
    const fn fails_before_commit(self) -> bool {
        matches!(
            self,
            Self::ActionHandlerFailed | Self::StatisticalDatasetDomainViolation
        )
    }

    #[cfg(test)]
    pub(crate) const fn title(self) -> &'static str {
        if matches!(self, Self::DevelopmentTaskAssertion) {
            return "Development task assertion";
        }
        match self.status() {
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            410 => "Gone",
            412 => "Precondition Failed",
            413 => "Content Too Large",
            415 => "Unsupported Media Type",
            422 => "Unprocessable Entity",
            428 => "Precondition Required",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            _ => "Request failed",
        }
    }

    /// The catalogue's stable description of this code. Response prose stays
    /// untrusted and is never retained or used to classify the problem.
    #[must_use]
    pub const fn detail(self) -> &'static str {
        match self {
            Self::AccessProfileAmbiguous => {
                "Multiple access profiles admit this request on this route; select one with accessProfile."
            }
            Self::ActingForNotHeld => {
                "The caller holds no active, in-window membership for the named party."
            }
            Self::ActionEvidenceFailed => "The declared Evidence dependency could not be accepted.",
            Self::ActionGuardFailed => "The action guard was not satisfied.",
            Self::ActionHandlerFailed => "The action handler could not produce an accepted result.",
            // The published sentence for the code. A refusal carries its
            // package-declared label on the wire instead.
            Self::ActionReceiptAbsent => "No receipt is currently held for the specified action request.",
            Self::ActionRefused => "The action was refused by a declared business rule.",
            Self::AttachmentContentType => {
                "The file media type is not one the attachment slot accepts."
            }
            Self::AttachmentDigestMismatch => {
                "The file content does not match its declared SHA-256 digest."
            }
            Self::AttachmentSlotWriteOnce => {
                "The record attachment slot already holds a file and is write-once."
            }
            Self::AttachmentTooLarge => "The file is larger than the attachment slot accepts.",
            Self::AttachmentLimitReached => {
                "The supporting document slot has reached its file limit."
            }
            Self::AttachmentRequired => "The required attachment slot is empty.",
            Self::AttachmentNotAllowed => "The attachment slot does not accept a file for the answers given. Remove the file before submitting.",
            Self::AttachmentDocumentType => "The file does not state a document type that its attachment slot accepts. Upload it with one of the slot's document types, or with none when the slot declares none.",
            Self::AttachmentVerificationPending => {
                "The attachment is awaiting verification. Refresh the Proposal before submitting."
            }
            Self::AttachmentVerificationRejected => {
                "The attachment was rejected by verification. Replace or remove the file before submitting."
            }
            Self::AuthenticationRefused => {
                "The bearer token or delivery signature was not accepted."
            }
            Self::CallContextInvalid => "The call context could not be verified for this request.",
            Self::CallContextRequired => {
                "The mandate check requires a verified call context naming the party."
            }
            Self::ExternalViewIncomplete => {
                "The external view's indexed coverage is incomplete for this request."
            }
            Self::FieldRuleFailed => "A field rule was not satisfied.",
            Self::HierarchyCycle => "The write would create a cycle in the hierarchy.",
            Self::HierarchyMoveTooLarge => {
                "The write would rewrite more closure rows than the limit allows."
            }
            Self::HierarchyTooDeep => "The write would exceed the maximum hierarchy depth.",
            Self::IdempotencyConflict => "The idempotency key is bound to another request.",
            Self::IdempotencyExpired => {
                "The held response of the idempotency key expired; the key stays spent."
            }
            Self::IdempotencyKeyInvalid => {
                "Supply one Idempotency-Key header of 1 to 256 visible ASCII bytes."
            }
            Self::IngestionChunkMismatch => "The chunk does not match the expected next chunk.",
            Self::IngestionProfileMismatch => {
                "The selected access profile does not match the run's bound profile."
            }
            Self::IngestionReceiptErased => "The stored receipt of the chunk was erased.",
            Self::IngestionRunBlocked => "The ingestion run is blocked and refuses further chunks.",
            Self::IngestionRunNotOpen => "The ingestion run is not open for this transition.",
            Self::LookupUnresolved => "The lookup did not resolve exactly one record.",
            Self::MembershipValidityOverlap => "Another active membership row for this key and principal overlaps this validity window. Give the new row a from timestamp after the earlier row ends, or end or deactivate the earlier row first.",
            Self::MutationConflict => "The mutation conflicts with current state.",
            Self::MutationProposalRequired => "This change needs a Proposal. The Record type does not accept it as a direct write. The actions member lists the Actions you may start instead.",
            Self::DevelopmentTaskAssertion => {
                "A production registry refuses task assertions issued in development."
            }
            Self::PreconditionFailed => "The mutation precondition failed.",
            Self::ProposalReviewResultMismatch => {
                "The current review result does not match the retained approval."
            }
            Self::ProposalFormLimitReached => {
                "The submission has reached the entry limit for this form."
            }
            Self::ProposalFormUndeclared => "The Action does not declare this additional form.",
            Self::ProposalMessageLimitReached => "This Proposal's message thread is full.",
            Self::ActingForTransferRefused => {
                "A change acting for a party cannot move that party's records to another party. Make the move as its own change, acting for neither party."
            }
            Self::ProposalSubjectChanged => {
                "The person this Proposal is about changed since it was first submitted. Cancel it and file a new Proposal."
            }
            Self::ProposalStartAuthorityRefused => {
                "This draft's input names a record your access profile cannot use for this Action, or one that does not exist. Edit the draft to name another, or cancel it."
            }
            Self::ProposalSubjectNotCaller => {
                "This Proposal names someone other than you as the person it is about, and your access profile files only for yourself."
            }
            Self::PreconditionRequired => "The mutation precondition is required.",
            Self::ProfileNotAuthorized => "No access profile admits this caller for this request.",
            Self::ProposalEvaluationContractRetired => {
                "This submission was made before an upgrade that changed how guards are checked, so it can no longer be applied. Rebase and submit it again, or cancel it."
            }
            Self::ProposalRejected => {
                "The review rejected this Proposal, and a rejection is final. A review result of changes-requested is what lets a Proposal be revised for another attempt."
            }
            Self::ProposalSubmissionExpired => {
                "The review result and application receipt of the submission are no longer retained."
            }
            Self::ActingForTargetOutsideParty => "A change acting for a party cannot reach a record outside that party.",
            Self::QueryCursorInvalid => "The query cursor is invalid.",
            Self::QueryFilterRequired => {
                "The list did not carry the search criteria its access profile requires."
            }
            Self::QueryInvalid => "The query request is invalid.",
            Self::RequestAccessReasonRequired => {
                "The access profile requires a valid Registry-Access-Reason header."
            }
            Self::RequestActingForInvalid => {
                "Send Registry-Acting-For once with the party's canonical lowercase UUID. If present, Registry-Acting-For-Actor requires Registry-Acting-For and must appear once with 1 to 512 visible ASCII bytes."
            }
            Self::RequestActingForNotApplicable => {
                "Registry-Acting-For is accepted only on a token that is not delegated, under a grant whose every target is bounded by membership sources keying on one Record type."
            }
            Self::RequestActingForStatementNotAccepted => {
                "This request does not accept a Registry-Acting-For-Actor header."
            }
            Self::RequestActingForStatementRequired => {
                "Send Registry-Acting-For with the party's UUID and Registry-Acting-For-Actor with the actor's subject."
            }
            Self::RequestInvalid => "The request is invalid.",
            Self::RequestTimeout => "The request timed out.",
            Self::ResourceNotFound => "The requested resource was not found.",
            Self::RuntimeFieldEncryptionUnavailable => {
                "The Registry field-encryption service is unavailable."
            }
            Self::RuntimeNotReady => "Registry runtime is not ready.",
            Self::ServiceUnavailable => "The Registry mutation service is unavailable.",
            Self::SourceUnavailable => "The Registry data service is unavailable.",
            Self::StatisticalDatasetDomainViolation => {
                "A statistical dataset contains a code outside its declared domain."
            }
            Self::StatisticalDatasetReleaseRefused => {
                "The statistical dataset release operation is not eligible."
            }
            Self::StatisticalDatasetVersionConflict => {
                "The statistical dataset computation was superseded or its package changed."
            }
            Self::StatisticalDatasetVersionWithdrawn => {
                "The statistical dataset version was withdrawn."
            }
            Self::StatisticsTableNotPublished => {
                "The statistical dataset does not publish this table."
            }
            Self::UnsupportedMediaType => "The request media type is not supported.",
            Self::WriteOutsideBoundary => {
                "The write falls outside what the selected access profile may write: its row boundary or a disclosure condition."
            }
        }
    }

    /// The type URI the service names for this code, resolved the same way the
    /// service builds it: each dot in the code separates a path segment under
    /// the shared Registry Stack product prefix.
    pub(crate) fn type_uri(self) -> String {
        format!(
            "https://id.registrystack.org/problems/registry-breg/{}",
            self.code().replace('.', "/")
        )
    }
}

impl std::fmt::Display for BRegProblemCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

/// The published Problem schema bounds a refusal label at 256 characters. The
/// label is declared by the package, so the client holds it to that bound and
/// to the control-character exclusion every public member shares.
pub(crate) fn bounded_refusal_label(detail: &str) -> bool {
    !detail.is_empty() && detail.chars().count() <= 256 && !detail.chars().any(char::is_control)
}

/// A closed, value-free reason why a Base Registry Engine response was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BRegProtocolFailure {
    HeaderBounds,
    TraceContext,
    MediaType,
    Body,
    Problem,
    EntityTag,
    ProfileLink,
    Location,
    CachePolicy,
    RepresentationDigest,
    Status,
}

impl std::fmt::Display for BRegProtocolFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::HeaderBounds => "response headers exceeded the accepted bounds",
            Self::TraceContext => "response trace context was not canonical",
            Self::MediaType => "response media type was not the requested type",
            Self::Body => "response body did not match the expected shape",
            Self::Problem => {
                "problem response did not match a registered Base Registry Engine problem"
            }
            Self::EntityTag => "response entity tag was not a strong Base Registry Engine tag",
            Self::ProfileLink => {
                "response profile links did not match the Registry Record contract"
            }
            Self::Location => "response location did not match the mutation result",
            Self::CachePolicy => "response cache policy did not match the operation contract",
            Self::RepresentationDigest => {
                "response representation digest did not match the response bytes"
            }
            Self::Status => "response status was not valid for this operation",
        })
    }
}

/// Coarse failures from one Base Registry Engine exchange.
///
/// Values controlled by the caller or service are deliberately absent from
/// every variant and from `Debug`/`Display` output. The bounded declared
/// detail code and validated problem field path are retained because they are
/// machine-readable outcomes. Callers read immediate-action and statistical
/// detail codes through `refusal_code` or `reason_code`, and paths through
/// `field_path`, and declared row-local constraints through `constraint`;
/// none are rendered.
#[derive(Clone, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum BaseRegistryClientError {
    #[error(
        "the peer declared the development posture; a production runtime refuses its responses"
    )]
    DevelopmentPeer,

    #[error("the Base Registry Engine client cannot be used as configured: {reason}")]
    Configuration { reason: &'static str },
    #[error("the Base Registry Engine request is invalid: {reason}")]
    InvalidRequest { reason: &'static str },
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error("the Base Registry Engine exchange did not complete: {kind}")]
    Transport { kind: TransportKind },
    /// A marked refusal from the configured trusted gateway. Its body does
    /// not participate in the Base Registry Engine Problem contract.
    #[error("the Registry Stack gateway refused or failed the request: status {status}")]
    GatewayAnswer { status: u16 },
    #[error("Base Registry Engine refused or failed the request: status {status}, code {code}")]
    Problem {
        status: u16,
        code: BRegProblemCode,
        trace_id: TraceId,
        field_path: Option<BRegProblemFieldPath>,
        constraint: Option<Box<BRegConstraintViolation>>,
        rule: Option<BRegRefusalCode>,
        field_rule_constraint: Option<Box<BRegFieldRuleConstraint>>,
        refusal_code: Option<BRegRefusalCode>,
    },
    /// A valid Problem whose code is newer than this client. Its identifiers
    /// are diagnostics. Recovery uses the actual HTTP status.
    #[error(
        "Base Registry Engine refused or failed the request: status {status}, unrecognized problem code"
    )]
    UnrecognizedProblem {
        status: u16,
        trace_id: TraceId,
        code: Option<String>,
        problem_type: Option<String>,
    },
    #[error(
        "the Base Registry Engine response did not satisfy its wire contract: status {status}, {failure}; verify the server URL and use a matching BReg runtime and client before continuing"
    )]
    Protocol {
        status: u16,
        failure: BRegProtocolFailure,
        trace_id: Option<TraceId>,
        /// The specific runtime metadata decode failure, when `failure` is
        /// `BRegProtocolFailure::Body` and the response was Registry Metadata.
        /// `None` for every other body-shape refusal; never rendered by
        /// `Display`, so a caller must read it explicitly for diagnostics.
        metadata: Option<BRegMetadataErrorKind>,
    },
}

impl std::fmt::Debug for BaseRegistryClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("BaseRegistryClientError");
        debug
            .field("kind", &self.kind())
            .field("status", &self.status())
            .field("message", &format_args!("{self}"));
        if let Self::Problem {
            refusal_code: Some(code),
            ..
        } = self
        {
            debug.field("refusal_code", code);
        }
        debug.finish_non_exhaustive()
    }
}

impl BaseRegistryClientError {
    pub(crate) const fn configuration(reason: &'static str) -> Self {
        Self::Configuration { reason }
    }

    pub(crate) const fn invalid_request(reason: &'static str) -> Self {
        Self::InvalidRequest { reason }
    }

    pub(crate) const fn transport(kind: TransportKind) -> Self {
        Self::Transport { kind }
    }

    pub(crate) fn protocol(
        status: u16,
        failure: BRegProtocolFailure,
        trace_id: Option<TraceId>,
    ) -> Self {
        Self::Protocol {
            status,
            failure,
            trace_id,
            metadata: None,
        }
    }

    /// Build the `Protocol`/`Body` refusal for a runtime metadata document
    /// that failed to decode, keeping the specific kind for diagnostics
    /// instead of discarding it.
    pub(crate) fn protocol_metadata(
        status: u16,
        trace_id: Option<TraceId>,
        error: BRegMetadataError,
    ) -> Self {
        Self::Protocol {
            status,
            failure: BRegProtocolFailure::Body,
            trace_id,
            metadata: Some(error.kind()),
        }
    }

    #[must_use]
    pub fn trace_id(&self) -> Option<&TraceId> {
        match self {
            Self::Problem { trace_id, .. } | Self::UnrecognizedProblem { trace_id, .. } => {
                Some(trace_id)
            }
            Self::Protocol { trace_id, .. } => trace_id.as_ref(),
            _ => None,
        }
    }

    /// The specific runtime metadata decode failure carried by this error,
    /// when it came from a Registry Metadata document that did not decode.
    /// `None` for every other error, including every other protocol failure.
    #[must_use]
    pub fn metadata_error_kind(&self) -> Option<BRegMetadataErrorKind> {
        match self {
            Self::Protocol { metadata, .. } => *metadata,
            _ => None,
        }
    }

    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::DevelopmentPeer => "development-peer",
            Self::Configuration { .. } => "configuration",
            Self::InvalidRequest { .. } => "invalid-request",
            Self::Token(_) => "token",
            Self::Transport { .. } => "transport",
            Self::GatewayAnswer { .. } => "gateway-answer",
            Self::Problem {
                code: BRegProblemCode::ResourceNotFound,
                ..
            } => "not-found",
            Self::Problem { .. } | Self::UnrecognizedProblem { .. } => "problem",
            Self::Protocol { .. } => "protocol",
        }
    }

    #[must_use]
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Problem { status, .. }
            | Self::GatewayAnswer { status }
            | Self::UnrecognizedProblem { status, .. }
            | Self::Protocol { status, .. } => Some(*status),
            _ => None,
        }
    }

    #[must_use]
    pub fn problem_code(&self) -> Option<BRegProblemCode> {
        match self {
            Self::Problem { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// The registered or validated unrecognized Problem code.
    #[must_use]
    pub fn problem_code_str(&self) -> Option<&str> {
        match self {
            Self::Problem { code, .. } => Some(code.code()),
            Self::UnrecognizedProblem { code, .. } => code.as_deref(),
            _ => None,
        }
    }

    /// The validated type URI retained for an unfamiliar Problem.
    /// Use [`Self::problem_code`] for a registered BReg problem code.
    #[must_use]
    pub fn problem_type(&self) -> Option<&str> {
        match self {
            Self::UnrecognizedProblem { problem_type, .. } => problem_type.as_deref(),
            _ => None,
        }
    }

    /// The declared reason an immediate action or statistical release was refused.
    #[must_use]
    pub fn refusal_code(&self) -> Option<&BRegRefusalCode> {
        match self {
            Self::Problem {
                code:
                    BRegProblemCode::ActionRefused | BRegProblemCode::StatisticalDatasetReleaseRefused,
                refusal_code,
                ..
            } => refusal_code.as_ref(),
            _ => None,
        }
    }

    /// The closed withdrawal reason carried by a withdrawn statistical version.
    #[must_use]
    pub fn reason_code(&self) -> Option<&str> {
        match self {
            Self::Problem {
                code: BRegProblemCode::StatisticalDatasetVersionWithdrawn,
                refusal_code: Some(reason_code),
                ..
            } => Some(reason_code.as_str()),
            _ => None,
        }
    }

    /// The disclosed authored guard copy key; never rendered in error messages.
    pub fn guard_reason(&self) -> Option<&str> {
        match self {
            Self::Problem {
                code: BRegProblemCode::ActionGuardFailed,
                refusal_code: Some(reason),
                ..
            } => Some(reason.as_str()),
            _ => None,
        }
    }

    /// The validated location named by the accepted Problem, when present.
    #[must_use]
    pub fn field_path(&self) -> Option<&BRegProblemFieldPath> {
        match self {
            Self::Problem { field_path, .. } => field_path.as_ref(),
            _ => None,
        }
    }

    /// The declared row-local constraint named by a mutation conflict.
    #[must_use]
    pub fn constraint(&self) -> Option<&BRegConstraintViolation> {
        match self {
            Self::Problem { constraint, .. } => constraint.as_deref(),
            _ => None,
        }
    }

    /// The closed rule kind named by a disclosed `422 field.rule-failed` problem.
    #[must_use]
    pub fn rule(&self) -> Option<&str> {
        match self {
            Self::Problem {
                code: BRegProblemCode::FieldRuleFailed,
                rule: Some(rule),
                ..
            } => Some(rule.as_str()),
            _ => None,
        }
    }

    /// The constraint locator carried by a disclosed `422 field.rule-failed` problem.
    #[must_use]
    pub fn field_rule_constraint(&self) -> Option<&BRegFieldRuleConstraint> {
        match self {
            Self::Problem {
                code: BRegProblemCode::FieldRuleFailed,
                field_rule_constraint,
                ..
            } => field_rule_constraint.as_deref(),
            _ => None,
        }
    }

    /// Whether the request may have taken effect although this error was
    /// returned.
    ///
    /// True for a timeout or broken exchange after the request was sent, an
    /// oversized or unparseable answer, and a 5xx answer: a 5xx may follow a
    /// commit. False for a configuration or request defect, a credential the
    /// token provider could not supply, a connection that was never
    /// established, every valid 4xx Problem (including an unrecognized code),
    /// and the two typed 5xx failures
    /// the engine returns only with the attempt rolled back,
    /// `action.handler-failed` and `statistical-dataset.domain-violation`.
    /// When it is true, the safe recovery for an idempotency-keyed mutation is
    /// the same request under the same key, which the engine either replays or
    /// executes once; a new key could apply the mutation twice.
    ///
    /// It is false for `410 idempotency.expired` too, but there an earlier
    /// attempt under the key committed and only its held response is gone:
    /// read the resource before choosing a new key.
    ///
    /// A protocol failure, such as a 3xx answer or an answer that cannot be
    /// parsed or does not meet the contract, counts as unknown conservatively,
    /// as an oversized answer does: the request may have been processed before
    /// the answer went wrong. The client resends such an answer only when it
    /// came with a 5xx status, because any other answer would be replayed
    /// unchanged. It never resends after a 4xx status line, even when the rest
    /// of that answer could not be read and the error is therefore unknown.
    #[must_use]
    pub fn is_outcome_unknown(&self) -> bool {
        match self {
            Self::DevelopmentPeer => true,
            Self::Configuration { .. } | Self::InvalidRequest { .. } | Self::Token(_) => false,
            Self::Transport { kind } => !matches!(kind, TransportKind::Connect),
            Self::Problem { status, code, .. } => *status >= 500 && !code.fails_before_commit(),
            Self::UnrecognizedProblem { status, .. } | Self::GatewayAnswer { status } => {
                *status >= 500
            }
            Self::Protocol { .. } => true,
        }
    }

    /// Whether resending the identical request under the same key may settle
    /// an unknown outcome. An oversized or unparseable non-5xx answer would be
    /// replayed unchanged, so it is not resent. A transport failure carries no
    /// status, so the shared classifier, which sees the answer's status line,
    /// still refuses to resend a timeout or broken exchange after a 4xx one.
    pub(crate) fn resend_may_settle(&self) -> bool {
        match self {
            Self::DevelopmentPeer => false,
            Self::Transport { kind } => {
                matches!(kind, TransportKind::Timeout | TransportKind::Exchange)
            }
            Self::Problem { status, code, .. } => *status >= 500 && !code.fails_before_commit(),
            Self::UnrecognizedProblem { status, .. } | Self::GatewayAnswer { status } => {
                *status >= 500
            }
            Self::Protocol { status, .. } => *status >= 500,
            Self::Configuration { .. } | Self::InvalidRequest { .. } | Self::Token(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        bounded_refusal_label, BRegProblemCode, BRegProtocolFailure, BaseRegistryClientError,
        TokenError, TraceId, TransportKind,
    };

    #[test]
    fn direct_write_boundary_refusal_has_a_fixed_value_free_contract() {
        let code = BRegProblemCode::WriteOutsideBoundary;
        assert_eq!(code.code(), "write.outside-boundary");
        assert_eq!(code.status(), 403);
        assert_eq!(code.title(), "Forbidden");
        assert_eq!(
            code.detail(),
            "The write falls outside what the selected access profile may write: its row boundary or a disclosure condition."
        );
    }

    /// The client resolves a problem type the same way the service builds it,
    /// on the shared Registry Stack identifier host, with each dot in the code
    /// read as a path separator. A type the client cannot rebuild is a problem
    /// it refuses to map.
    #[test]
    fn every_problem_type_resolves_on_the_shared_identifier_host() {
        for code in BRegProblemCode::ALL {
            assert_eq!(
                code.type_uri(),
                format!(
                    "https://id.registrystack.org/problems/registry-breg/{}",
                    code.code().replace('.', "/")
                ),
                "{code}"
            );
        }
    }

    #[test]
    fn every_registered_problem_carries_its_own_detail() {
        for code in BRegProblemCode::ALL {
            let sharing = BRegProblemCode::ALL
                .into_iter()
                .filter(|candidate| candidate.detail() == code.detail())
                .count();
            assert_eq!(sharing, 1, "{code} shares its detail with another problem");
        }
    }

    #[test]
    fn action_refusal_detail_keeps_its_declared_label_bounds() {
        assert!(bounded_refusal_label("A declared refusal label."));
        assert!(bounded_refusal_label(&"é".repeat(256)));
        assert!(!bounded_refusal_label(""));
        assert!(!bounded_refusal_label(&"é".repeat(257)));
        assert!(!bounded_refusal_label("label\ncanary"));
    }

    #[test]
    fn party_scope_problems_are_registered_conflicts() {
        for wire_name in [
            "acting-for.target-outside-party",
            "acting-for.transfer-refused",
        ] {
            let code = BRegProblemCode::ALL
                .into_iter()
                .find(|code| code.code() == wire_name)
                .unwrap_or_else(|| panic!("missing {wire_name}"));
            assert_eq!(code.status(), 409);
            assert_eq!(code.title(), "Conflict");
            assert!(!problem(code).is_outcome_unknown());
        }
    }

    #[test]
    fn ingestion_problem_codes_carry_their_wire_names_and_statuses() {
        let expected: [(BRegProblemCode, &str, u16, &str); 5] = [
            (
                BRegProblemCode::IngestionProfileMismatch,
                "ingestion.profile-mismatch",
                403,
                "Forbidden",
            ),
            (
                BRegProblemCode::IngestionRunNotOpen,
                "ingestion.run-not-open",
                409,
                "Conflict",
            ),
            (
                BRegProblemCode::IngestionRunBlocked,
                "ingestion.run-blocked",
                409,
                "Conflict",
            ),
            (
                BRegProblemCode::IngestionChunkMismatch,
                "ingestion.chunk-mismatch",
                409,
                "Conflict",
            ),
            (
                BRegProblemCode::IngestionReceiptErased,
                "ingestion.receipt-erased",
                410,
                "Gone",
            ),
        ];
        for (code, wire_name, status, title) in expected {
            assert_eq!(code.code(), wire_name);
            assert_eq!(code.status(), status);
            assert_eq!(code.title(), title);
            assert!(
                BRegProblemCode::ALL.contains(&code),
                "{code} is not registered"
            );
        }
    }

    // app-developer-22: a missing record answered with `kind: "problem"` and
    // `status: 404` forces every caller to write a two-field test for the most
    // common failure in any CRUD application. `ResourceNotFound` is the one
    // problem code naming that exact case, so it alone is promoted to its own
    // kind. `LookupUnresolved` is deliberately excluded: it also carries status
    // 404, but it means a lookup matched zero or more than one record, not that
    // a known resource is absent, and folding it into `not-found` would mislead
    // a caller who could instead disambiguate.
    #[test]
    fn only_a_missing_resource_reports_kind_not_found() {
        let trace_id = TraceId::parse("0123456789abcdef0123456789abcdef")
            .expect("a canonical trace identifier");
        for code in BRegProblemCode::ALL {
            let error = BaseRegistryClientError::Problem {
                status: code.status(),
                code,
                trace_id: trace_id.clone(),
                field_path: None,
                constraint: None,
                rule: None,
                field_rule_constraint: None,
                refusal_code: None,
            };
            let expected = if code == BRegProblemCode::ResourceNotFound {
                "not-found"
            } else {
                "problem"
            };
            assert_eq!(error.kind(), expected, "{code} reported an unexpected kind");
        }
    }

    fn problem(code: BRegProblemCode) -> BaseRegistryClientError {
        BaseRegistryClientError::Problem {
            status: code.status(),
            code,
            trace_id: TraceId::parse("0123456789abcdef0123456789abcdef")
                .expect("a canonical trace identifier"),
            field_path: None,
            constraint: None,
            rule: None,
            field_rule_constraint: None,
            refusal_code: None,
        }
    }

    #[test]
    fn field_rule_failed_and_retired_contract_carry_exact_codes_and_statuses() {
        let field_rule = BRegProblemCode::FieldRuleFailed;
        assert_eq!(field_rule.code(), "field.rule-failed");
        assert_eq!(field_rule.status(), 422);
        assert_eq!(field_rule.title(), "Unprocessable Entity");
        assert!(!problem(field_rule).is_outcome_unknown());
        assert!(!problem(field_rule).resend_may_settle());

        let retired = BRegProblemCode::ProposalEvaluationContractRetired;
        assert_eq!(retired.code(), "proposal.evaluation-contract-retired");
        assert_eq!(retired.status(), 410);
        assert_eq!(retired.title(), "Gone");
        assert!(!problem(retired).is_outcome_unknown());
        assert!(!problem(retired).resend_may_settle());
    }

    #[test]
    fn unrecognized_problems_use_only_status_for_outcome_and_resend() {
        for status in [400, 404, 422, 429, 500, 503] {
            let error = BaseRegistryClientError::UnrecognizedProblem {
                status,
                trace_id: TraceId::parse("0123456789abcdef0123456789abcdef").unwrap(),
                code: Some("future.refused".into()),
                problem_type: Some(
                    "https://id.registrystack.org/problems/registry-breg/future/refused".into(),
                ),
            };
            assert_eq!(error.kind(), "problem");
            assert_eq!(error.status(), Some(status));
            assert!(error.trace_id().is_some());
            assert!(error.problem_code().is_none());
            assert!(error.field_path().is_none());
            assert!(error.refusal_code().is_none());
            assert!(error.reason_code().is_none());
            assert_eq!(error.is_outcome_unknown(), status >= 500);
            assert_eq!(error.resend_may_settle(), status >= 500);
        }
    }

    #[test]
    fn the_unknown_outcome_predicate_separates_maybe_committed_from_refused() {
        let unknown = [
            BaseRegistryClientError::transport(TransportKind::Timeout),
            BaseRegistryClientError::transport(TransportKind::Exchange),
            BaseRegistryClientError::transport(TransportKind::ResponseTooLarge),
            BaseRegistryClientError::protocol(502, BRegProtocolFailure::Problem, None),
            BaseRegistryClientError::protocol(201, BRegProtocolFailure::Body, None),
            BaseRegistryClientError::protocol(200, BRegProtocolFailure::TraceContext, None),
        ];
        for error in &unknown {
            assert!(error.is_outcome_unknown(), "{error:?}");
        }
        let settled = [
            BaseRegistryClientError::configuration("fixture reason"),
            BaseRegistryClientError::invalid_request("fixture reason"),
            BaseRegistryClientError::Token(TokenError::Unavailable),
            BaseRegistryClientError::transport(TransportKind::Connect),
        ];
        for error in &settled {
            assert!(!error.is_outcome_unknown(), "{error:?}");
        }
        // Every 4xx code is a deterministic refusal, and so are the two 5xx
        // codes the engine returns only with the attempt rolled back; every
        // other 5xx code may follow a commit.
        let rolled_back = [
            BRegProblemCode::ActionHandlerFailed,
            BRegProblemCode::StatisticalDatasetDomainViolation,
        ];
        for code in BRegProblemCode::ALL {
            assert_eq!(
                problem(code).is_outcome_unknown(),
                code.status() >= 500 && !rolled_back.contains(&code),
                "{code}"
            );
        }
        for code in [
            BRegProblemCode::AuthenticationRefused,
            BRegProblemCode::IdempotencyConflict,
            BRegProblemCode::IdempotencyExpired,
            BRegProblemCode::StatisticalDatasetVersionWithdrawn,
            BRegProblemCode::ActionRefused,
            BRegProblemCode::ActionHandlerFailed,
            BRegProblemCode::StatisticalDatasetDomainViolation,
        ] {
            assert!(!problem(code).is_outcome_unknown(), "{code}");
        }
        for code in [
            BRegProblemCode::ActionEvidenceFailed,
            BRegProblemCode::ServiceUnavailable,
            BRegProblemCode::RequestTimeout,
        ] {
            assert!(problem(code).is_outcome_unknown(), "{code}");
        }
    }

    #[test]
    fn only_a_timeout_a_broken_exchange_or_a_5xx_is_resent() {
        let resent = [
            BaseRegistryClientError::transport(TransportKind::Timeout),
            BaseRegistryClientError::transport(TransportKind::Exchange),
            problem(BRegProblemCode::ServiceUnavailable),
            problem(BRegProblemCode::ActionEvidenceFailed),
            BaseRegistryClientError::protocol(500, BRegProtocolFailure::Problem, None),
        ];
        for error in &resent {
            assert!(error.resend_may_settle(), "{error:?}");
        }
        let kept = [
            BaseRegistryClientError::transport(TransportKind::Connect),
            BaseRegistryClientError::transport(TransportKind::ResponseTooLarge),
            BaseRegistryClientError::protocol(201, BRegProtocolFailure::Body, None),
            problem(BRegProblemCode::IdempotencyConflict),
            problem(BRegProblemCode::IdempotencyExpired),
            problem(BRegProblemCode::ActionHandlerFailed),
            problem(BRegProblemCode::StatisticalDatasetDomainViolation),
            BaseRegistryClientError::Token(TokenError::Unavailable),
            BaseRegistryClientError::invalid_request("fixture reason"),
        ];
        for error in &kept {
            assert!(!error.resend_may_settle(), "{error:?}");
        }
    }
}
