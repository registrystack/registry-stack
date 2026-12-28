// SPDX-License-Identifier: Apache-2.0

//! The closed set of public problem types Base Registry Engine emits.
//!
//! Every refusal names its type on the shared Registry Stack identifier host,
//! the convention Registry Discovery and Evidence Gateway
//! already share, so an adopter can resolve the type it was handed. A dot in a
//! code separates path segments under the product prefix.

/// The prefix every Base Registry Engine problem type resolves under.
pub const PROBLEM_TYPE_BASE: &str = "https://id.registrystack.org/problems/registry-breg/";

/// Maximum UTF-8 byte length of a Base Registry Engine
/// `application/problem+json` response body admitted by the BReg client.
pub(crate) const MAXIMUM_PROBLEM_BYTES: usize = 8 * 1024;

/// Leave 64 bytes in the client budget for additions to the Problem body.
pub(crate) const MAXIMUM_FILTER_REQUIRED_BYTES: usize = MAXIMUM_PROBLEM_BYTES - 64;

/// Resolve one public problem code to its type URI.
#[must_use]
pub fn type_uri(code: &str) -> String {
    format!("{PROBLEM_TYPE_BASE}{}", code.replace('.', "/"))
}

/// Serialize the complete `400 query.filter-required` Problem object with a
/// 32-character lowercase hex `traceId` and return its exact UTF-8 byte length.
#[must_use]
pub(crate) fn filter_required_problem_bytes(
    alternatives: &[crate::model::RequiredFilterAlternative],
) -> usize {
    let code = ProblemCode::QueryFilterRequired;
    let body = serde_json::json!({
        "type": code.type_uri(),
        "title": code.title(),
        "status": code.status(),
        "detail": code.description(),
        "code": code.code(),
        "traceId": "00000000000000000000000000000000",
        "requiredFilters": alternatives,
    });
    serde_json::to_vec(&body)
        .expect("query.filter-required Problem serialization is infallible")
        .len()
}

/// One public problem code, its status, and the value-free text that describes
/// it. The runtime emits the code and the status; the title and description are
/// what a reader of the published catalog is given.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[non_exhaustive]
pub enum ProblemCode {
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
    AttachmentLimitReached,
    ProposalFormUndeclared,
    ProposalFormLimitReached,
    AttachmentRequired,
    AttachmentNotAllowed,
    AttachmentDocumentType,
    AttachmentSlotWriteOnce,
    AttachmentTooLarge,
    AttachmentVerificationPending,
    AttachmentVerificationRejected,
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

impl ProblemCode {
    /// Every registered code, ordered by its code string.
    pub const ALL: &'static [Self] = &[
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
        Self::AttachmentDocumentType,
        Self::AttachmentLimitReached,
        Self::AttachmentNotAllowed,
        Self::AttachmentRequired,
        Self::AttachmentSlotWriteOnce,
        Self::AttachmentTooLarge,
        Self::AttachmentVerificationPending,
        Self::AttachmentVerificationRejected,
        Self::AuthenticationRefused,
        Self::CallContextInvalid,
        Self::CallContextRequired,
        Self::ExternalViewIncomplete,
        Self::FieldRuleFailed,
        Self::HierarchyCycle,
        Self::HierarchyMoveTooLarge,
        Self::HierarchyTooDeep,
        Self::IdempotencyExpired,
        Self::IdempotencyKeyInvalid,
        Self::IdempotencyConflict,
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

    /// The codes a documented HTTP operation can answer with, including the
    /// readiness probe's `runtime.not-ready`. External view routes are not
    /// package operations, so their incomplete-coverage code is published in
    /// the catalogue only. The shared task-grant refusal belongs to
    /// authentication, outside the generated package operation catalogue.
    pub const DOCUMENTED: &'static [Self] = &[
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
        Self::AttachmentDocumentType,
        Self::AttachmentLimitReached,
        Self::AttachmentNotAllowed,
        Self::AttachmentRequired,
        Self::AttachmentSlotWriteOnce,
        Self::AttachmentTooLarge,
        Self::AttachmentVerificationPending,
        Self::AttachmentVerificationRejected,
        Self::AuthenticationRefused,
        Self::CallContextInvalid,
        Self::CallContextRequired,
        Self::FieldRuleFailed,
        Self::HierarchyCycle,
        Self::HierarchyMoveTooLarge,
        Self::HierarchyTooDeep,
        Self::IdempotencyExpired,
        Self::IdempotencyKeyInvalid,
        Self::IdempotencyConflict,
        Self::IngestionChunkMismatch,
        Self::IngestionProfileMismatch,
        Self::IngestionReceiptErased,
        Self::IngestionRunBlocked,
        Self::IngestionRunNotOpen,
        Self::LookupUnresolved,
        Self::MembershipValidityOverlap,
        Self::MutationConflict,
        Self::MutationProposalRequired,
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
            Self::AttachmentLimitReached => "attachment.limit-reached",
            Self::ProposalFormUndeclared => "proposal.form-undeclared",
            Self::ProposalFormLimitReached => "proposal.form-limit-reached",
            Self::AttachmentRequired => "attachment.required",
            Self::AttachmentNotAllowed => "attachment.not-allowed",
            Self::AttachmentDocumentType => "attachment.document-type",
            Self::AttachmentVerificationPending => "attachment.verification-pending",
            Self::AttachmentVerificationRejected => "attachment.verification-rejected",
            Self::AttachmentSlotWriteOnce => "attachment.slot-write-once",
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

    /// The one HTTP status this code is answered under.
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
            Self::AuthenticationRefused | Self::DevelopmentTaskAssertion => 401,
            Self::ActingForNotHeld
            | Self::IngestionProfileMismatch
            | Self::ProfileNotAuthorized
            | Self::ProposalSubjectNotCaller
            | Self::WriteOutsideBoundary => 403,
            Self::LookupUnresolved
            | Self::ResourceNotFound
            | Self::ProposalFormUndeclared
            | Self::StatisticsTableNotPublished => 404,
            Self::AttachmentSlotWriteOnce
            | Self::AttachmentLimitReached
            | Self::ProposalFormLimitReached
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
            | Self::ProposalMessageLimitReached
            | Self::ProposalRejected
            | Self::ActingForTransferRefused
            | Self::ActingForTargetOutsideParty
            | Self::ProposalSubjectChanged
            | Self::ProposalStartAuthorityRefused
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
            Self::ActionHandlerFailed | Self::StatisticalDatasetDomainViolation => 500,
            Self::ActionEvidenceFailed
            | Self::ExternalViewIncomplete
            | Self::RuntimeFieldEncryptionUnavailable
            | Self::RuntimeNotReady
            | Self::ServiceUnavailable
            | Self::SourceUnavailable => 503,
            Self::RequestTimeout => 504,
        }
    }

    /// The registered problem title, normally the reason phrase of its status.
    #[must_use]
    pub const fn title(self) -> &'static str {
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

    /// The value-free sentence published for this code. A refusal carries the
    /// same sentence on the wire, except a refused plan, which names the
    /// planner failure kind from its own closed vocabulary, and an action
    /// business refusal, which uses its package-declared catalogue label.
    #[must_use]
    pub const fn description(self) -> &'static str {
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
            Self::AttachmentLimitReached => "The supporting document slot has reached its file limit.",
            Self::ProposalFormUndeclared => "The Action does not declare this additional form.",
            Self::ProposalFormLimitReached => "The submission has reached the entry limit for this form.",
            Self::AttachmentRequired => "The required attachment slot is empty.",
            Self::AttachmentNotAllowed => "The attachment slot does not accept a file for the answers given. Remove the file before submitting.",
            Self::AttachmentDocumentType => "The file does not state a document type that its attachment slot accepts. Upload it with one of the slot's document types, or with none when the slot declares none.",
            Self::AttachmentVerificationPending => "The attachment is awaiting verification. Refresh the Proposal before submitting.",
            Self::AttachmentVerificationRejected => "The attachment was rejected by verification. Replace or remove the file before submitting.",
            Self::AuthenticationRefused => "The bearer token or delivery signature was not accepted.",
            Self::CallContextInvalid => "The call context could not be verified for this request.",
            Self::CallContextRequired => "The mandate check requires a verified call context naming the party.",
            Self::ExternalViewIncomplete => {
                "The external view's indexed coverage is incomplete for this request."
            }
            Self::FieldRuleFailed => "A field rule was not satisfied.",
            Self::HierarchyCycle => {
                "The write would create a cycle in the hierarchy."
            }
            Self::HierarchyMoveTooLarge => {
                "The write would rewrite more closure rows than the limit allows."
            }
            Self::HierarchyTooDeep => {
                "The write would exceed the maximum hierarchy depth."
            }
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
            Self::ProposalReviewResultMismatch => "The current review result does not match the retained approval.",
            Self::ProposalMessageLimitReached => "This Proposal's message thread is full.",
            Self::ActingForTransferRefused => "A change acting for a party cannot move that party's records to another party. Make the move as its own change, acting for neither party.",
            Self::ActingForTargetOutsideParty => "A change acting for a party cannot reach a record outside that party.",
            Self::ProposalSubjectChanged => "The person this Proposal is about changed since it was first submitted. Cancel it and file a new Proposal.",
            Self::ProposalStartAuthorityRefused => "This draft's input names a record your access profile cannot use for this Action, or one that does not exist. Edit the draft to name another, or cancel it.",
            Self::ProposalSubjectNotCaller => "This Proposal names someone other than you as the person it is about, and your access profile files only for yourself.",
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

    /// The resolvable type URI for this code.
    #[must_use]
    pub fn type_uri(self) -> String {
        type_uri(self.code())
    }
}

impl std::fmt::Display for ProblemCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

#[cfg(test)]
mod tests {
    use super::{type_uri, ProblemCode, PROBLEM_TYPE_BASE};

    #[test]
    fn action_faults_and_business_refusals_have_their_exact_public_contracts() {
        for (problem, status, title, code) in [
            (
                ProblemCode::ActionGuardFailed,
                412,
                "Precondition Failed",
                "action.guard-failed",
            ),
            (
                ProblemCode::ActionHandlerFailed,
                500,
                "Internal Server Error",
                "action.handler-failed",
            ),
            (
                ProblemCode::ActionRefused,
                422,
                "Unprocessable Entity",
                "action.refused",
            ),
        ] {
            assert!(ProblemCode::ALL.contains(&problem));
            assert!(ProblemCode::DOCUMENTED.contains(&problem));
            assert_eq!(problem.status(), status);
            assert_eq!(problem.title(), title);
            assert_eq!(problem.code(), code);
        }
    }

    #[test]
    fn a_write_that_needs_a_proposal_has_its_exact_public_contract() {
        let problem = ProblemCode::MutationProposalRequired;
        assert!(ProblemCode::ALL.contains(&problem));
        assert!(ProblemCode::DOCUMENTED.contains(&problem));
        assert_eq!(problem.status(), 409);
        assert_eq!(problem.title(), "Conflict");
        assert_eq!(problem.code(), "mutation.proposal-required");
        assert_eq!(
            type_uri(problem.code()),
            "https://id.registrystack.org/problems/registry-breg/mutation/proposal-required"
        );
        assert_eq!(
            problem.description(),
            "This change needs a Proposal. The Record type does not accept it as a direct write. The actions member lists the Actions you may start instead."
        );
    }

    #[test]
    fn invalid_acting_for_explains_the_party_and_optional_actor_headers() {
        let problem = ProblemCode::RequestActingForInvalid;
        assert_eq!(problem.status(), 400);
        assert_eq!(
            problem.description(),
            "Send Registry-Acting-For once with the party's canonical lowercase UUID. If present, Registry-Acting-For-Actor requires Registry-Acting-For and must appear once with 1 to 512 visible ASCII bytes."
        );
    }

    #[test]
    fn record_attachment_refusals_have_their_exact_public_contracts() {
        for (problem, status, title, code) in [
            (
                ProblemCode::AttachmentContentType,
                415,
                "Unsupported Media Type",
                "attachment.content-type",
            ),
            (
                ProblemCode::AttachmentDigestMismatch,
                422,
                "Unprocessable Entity",
                "attachment.digest-mismatch",
            ),
            (
                ProblemCode::AttachmentSlotWriteOnce,
                409,
                "Conflict",
                "attachment.slot-write-once",
            ),
            (
                ProblemCode::AttachmentTooLarge,
                413,
                "Content Too Large",
                "attachment.too-large",
            ),
        ] {
            assert!(ProblemCode::ALL.contains(&problem));
            assert!(ProblemCode::DOCUMENTED.contains(&problem));
            assert_eq!(problem.status(), status);
            assert_eq!(problem.title(), title);
            assert_eq!(problem.code(), code);
        }
    }

    #[test]
    fn every_type_resolves_under_the_shared_product_prefix() {
        for problem in ProblemCode::ALL {
            let uri = problem.type_uri();
            assert_eq!(uri, type_uri(problem.code()), "{problem}");
            let path = uri
                .strip_prefix(PROBLEM_TYPE_BASE)
                .unwrap_or_else(|| panic!("{problem} resolves under the product prefix"));
            assert!(!path.is_empty(), "{problem}");
            assert!(!path.contains('.'), "{problem}");
            assert_eq!(path, problem.code().replace('.', "/"), "{problem}");
        }
    }

    #[test]
    fn codes_are_unique_and_ordered() {
        let codes: Vec<_> = ProblemCode::ALL.iter().map(|code| code.code()).collect();
        let mut sorted = codes.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(codes, sorted);
    }

    #[test]
    fn readiness_problem_has_exact_documented_contract() {
        let problem = ProblemCode::RuntimeNotReady;
        assert!(ProblemCode::ALL.contains(&problem));
        assert!(ProblemCode::DOCUMENTED.contains(&problem));
        assert_eq!(problem.status(), 503);
        assert_eq!(problem.title(), "Service Unavailable");
        assert_eq!(problem.code(), "runtime.not-ready");
        assert_eq!(problem.description(), "Registry runtime is not ready.");
        assert_eq!(
            problem.type_uri(),
            "https://id.registrystack.org/problems/registry-breg/runtime/not-ready"
        );
    }

    #[test]
    fn only_problems_outside_package_operations_are_excluded() {
        let undocumented: Vec<_> = ProblemCode::ALL
            .iter()
            .filter(|code| !ProblemCode::DOCUMENTED.contains(code))
            .copied()
            .collect();
        assert_eq!(
            undocumented,
            vec![
                ProblemCode::ExternalViewIncomplete,
                ProblemCode::DevelopmentTaskAssertion,
            ]
        );
    }

    #[test]
    fn every_code_carries_a_refusal_status_and_its_own_description() {
        for problem in ProblemCode::ALL {
            assert!((400..600).contains(&problem.status()), "{problem}");
            assert_ne!(problem.title(), "Request failed", "{problem}");
            let sharing = ProblemCode::ALL
                .iter()
                .filter(|candidate| candidate.description() == problem.description())
                .count();
            assert_eq!(sharing, 1, "{problem} shares its description");
        }
    }
}
