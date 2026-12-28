use registry_casework_core::{
    ReviewValidationError, ReviewValidationReason, CASEWORK_PROBLEM_TYPE_BASE,
};
use registry_casework_core::{
    ABSENCE_COVER_CYCLE_PROBLEM, ABSENCE_INVALID_PERIOD_PROBLEM, ABSENCE_OVERLAP_PROBLEM,
    ABSENCE_SELF_COVER_PROBLEM, ACCESS_PROFILE_AMBIGUOUS_PROBLEM, AUTHENTICATION_REFUSED_PROBLEM,
    CLOCK_RECOMPUTE_PREVIEW_EXPIRED_PROBLEM, CURSOR_EXPIRED_PROBLEM, CURSOR_INVALID_PROBLEM,
    IDEMPOTENCY_EXPIRED_PROBLEM, IDEMPOTENCY_KEY_INVALID_PROBLEM, IDEMPOTENCY_KEY_REUSED_PROBLEM,
    OPERATION_NOT_AUTHORIZED_PROBLEM, PRECONDITION_FAILED_PROBLEM, PRECONDITION_REQUIRED_PROBLEM,
    PROFILE_NOT_AUTHORIZED_PROBLEM, PROFILE_NOT_HUMAN_PROBLEM, REQUEST_BODY_TOO_LARGE_PROBLEM,
    REQUEST_INVALID_PROBLEM, REQUEST_LIMIT_OUT_OF_RANGE_PROBLEM,
    REQUEST_METHOD_NOT_ALLOWED_PROBLEM, REQUEST_NOT_FOUND_PROBLEM, REQUEST_UNPROCESSABLE_PROBLEM,
    REQUEST_UNSUPPORTED_MEDIA_TYPE_PROBLEM, RUNTIME_FAILURE_PROBLEM, SERVICE_UNAVAILABLE_PROBLEM,
    SOURCE_AUTHORIZATION_REQUIRED_PROBLEM, SOURCE_BAD_GATEWAY_PROBLEM,
    SOURCE_PROFILE_NOT_APPLICABLE_PROBLEM, SOURCE_PROFILE_REQUIRED_PROBLEM,
};
use registry_platform_httputil::client::TransportKind;
use std::fmt;
use thiserror::Error;

const ACTING_FOR_UNSUPPORTED_PROBLEM: &str = "acting-for.unsupported";
const CALL_CONTEXT_INVALID_PROBLEM: &str = "call-context.invalid";
const REVIEW_INITIATOR_EXCLUDED_PROBLEM: &str = "review.initiator-excluded";
const REVIEW_INITIATOR_REQUIRED_PROBLEM: &str = "review.initiator-required";
const REVIEW_QUERY_TOO_BROAD_PROBLEM: &str = "review.query-too-broad";
const REVIEW_POLICY_MISMATCH_PROBLEM: &str = "review.policy-mismatch";
const REVIEW_FILE_NOT_ACCEPTED_PROBLEM: &str = "review.file-not-accepted";
const REVIEW_FILE_NOT_ATTACHED_PROBLEM: &str = "review.file-not-attached";
const REVIEW_FILE_NOT_READY_PROBLEM: &str = "review.file-not-ready";
const REVIEW_FILE_STORE_NOT_CONFIGURED_PROBLEM: &str = "review.file-store-not-configured";
const REVIEW_FILE_STORE_UNAVAILABLE_PROBLEM: &str = "review.file-store-unavailable";
const REVIEW_RESULT_EXPIRED_PROBLEM: &str = "review.result-expired";
const REVIEW_SUBMISSION_CONFLICT_PROBLEM: &str = "review.submission-conflict";
const REVIEW_TASK_NOT_HELD_PROBLEM: &str = "review.task-not-held";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CaseworkProtocolFailure {
    HeaderBounds,
    TraceContext,
    MediaType,
    Body,
    Problem,
    Status,
}

#[derive(Clone, Copy)]
pub(crate) enum ProblemSource {
    Casework,
    Review,
}

#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CaseworkProblemCode {
    AbsenceCoverCycle,
    AbsenceInvalidPeriod,
    AbsenceOverlap,
    AbsenceSelfCover,
    AccessProfileAmbiguous,
    ActingForUnsupported,
    AuthenticationRefused,
    CallContextInvalid,
    ClockRecomputePreviewExpired,
    CursorExpired,
    CursorInvalid,
    IdempotencyExpired,
    IdempotencyKeyInvalid,
    IdempotencyKeyReused,
    OperationNotAuthorized,
    PreconditionFailed,
    PreconditionRequired,
    ProfileNotAuthorized,
    ProfileNotHuman,
    RequestBodyTooLarge,
    RequestInvalid,
    RequestLimitOutOfRange,
    RequestMethodNotAllowed,
    RequestNotFound,
    RequestUnprocessable,
    RequestUnsupportedMediaType,
    ReviewAskAlreadyOpen,
    ReviewAskAnswerRequired,
    ReviewAskAnswerTimeInvalid,
    ReviewAskFormUnknown,
    ReviewAskLimitReached,
    ReviewAskNotOffered,
    ReviewAskNotOpen,
    ReviewAskProducerUnsupported,
    ReviewAskTaskInactive,
    ReviewBlocked,
    ReviewDistinctApproverRequired,
    ReviewInitiatorExcluded,
    ReviewInitiatorRequired,
    ReviewPolicyMismatch,
    ReviewQueryTooBroad,
    ReviewFileNotAccepted,
    ReviewFileNotAttached,
    ReviewFileNotReady,
    ReviewFileStoreNotConfigured,
    ReviewFileStoreUnavailable,
    ReviewResultExpired,
    ReviewSubmissionConflict,
    ReviewTaskNotHeld,
    RuntimeFailure,
    ServiceUnavailable,
    SourceAuthorizationRequired,
    SourceProfileNotApplicable,
    SourceProfileRequired,
    SourceUnavailable,
    SourceVersionMismatch,
    SourceVersionUnavailable,
    SourceBadGateway,
    /// An unrecognized problem code from a newer Casework service.
    Unknown(String),
}

impl CaseworkProblemCode {
    /// Every code this client recognizes, in code-string order.
    ///
    /// `Unknown` is absent: it carries whatever a newer Casework service
    /// answered, so it names no registered code.
    pub const ALL: [Self; 58] = [
        Self::AbsenceCoverCycle,
        Self::AbsenceInvalidPeriod,
        Self::AbsenceOverlap,
        Self::AbsenceSelfCover,
        Self::AccessProfileAmbiguous,
        Self::ActingForUnsupported,
        Self::AuthenticationRefused,
        Self::CallContextInvalid,
        Self::ClockRecomputePreviewExpired,
        Self::CursorExpired,
        Self::CursorInvalid,
        Self::IdempotencyExpired,
        Self::IdempotencyKeyInvalid,
        Self::IdempotencyKeyReused,
        Self::OperationNotAuthorized,
        Self::PreconditionFailed,
        Self::PreconditionRequired,
        Self::ProfileNotAuthorized,
        Self::ProfileNotHuman,
        Self::RequestBodyTooLarge,
        Self::RequestInvalid,
        Self::RequestLimitOutOfRange,
        Self::RequestMethodNotAllowed,
        Self::RequestNotFound,
        Self::RequestUnprocessable,
        Self::RequestUnsupportedMediaType,
        Self::ReviewAskAlreadyOpen,
        Self::ReviewAskAnswerRequired,
        Self::ReviewAskAnswerTimeInvalid,
        Self::ReviewAskFormUnknown,
        Self::ReviewAskLimitReached,
        Self::ReviewAskNotOffered,
        Self::ReviewAskNotOpen,
        Self::ReviewAskProducerUnsupported,
        Self::ReviewAskTaskInactive,
        Self::ReviewBlocked,
        Self::ReviewDistinctApproverRequired,
        Self::ReviewInitiatorExcluded,
        Self::ReviewInitiatorRequired,
        Self::ReviewPolicyMismatch,
        Self::ReviewQueryTooBroad,
        Self::ReviewFileNotAccepted,
        Self::ReviewFileNotAttached,
        Self::ReviewFileNotReady,
        Self::ReviewFileStoreNotConfigured,
        Self::ReviewFileStoreUnavailable,
        Self::ReviewResultExpired,
        Self::ReviewSubmissionConflict,
        Self::ReviewTaskNotHeld,
        Self::RuntimeFailure,
        Self::ServiceUnavailable,
        Self::SourceAuthorizationRequired,
        Self::SourceProfileNotApplicable,
        Self::SourceProfileRequired,
        Self::SourceBadGateway,
        Self::SourceUnavailable,
        Self::SourceVersionMismatch,
        Self::SourceVersionUnavailable,
    ];

    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::AbsenceCoverCycle => ABSENCE_COVER_CYCLE_PROBLEM,
            Self::AbsenceInvalidPeriod => ABSENCE_INVALID_PERIOD_PROBLEM,
            Self::AbsenceOverlap => ABSENCE_OVERLAP_PROBLEM,
            Self::AbsenceSelfCover => ABSENCE_SELF_COVER_PROBLEM,
            Self::AccessProfileAmbiguous => ACCESS_PROFILE_AMBIGUOUS_PROBLEM,
            Self::ActingForUnsupported => ACTING_FOR_UNSUPPORTED_PROBLEM,
            Self::AuthenticationRefused => AUTHENTICATION_REFUSED_PROBLEM,
            Self::CallContextInvalid => CALL_CONTEXT_INVALID_PROBLEM,
            Self::ClockRecomputePreviewExpired => CLOCK_RECOMPUTE_PREVIEW_EXPIRED_PROBLEM,
            Self::CursorExpired => CURSOR_EXPIRED_PROBLEM,
            Self::CursorInvalid => CURSOR_INVALID_PROBLEM,
            Self::IdempotencyExpired => IDEMPOTENCY_EXPIRED_PROBLEM,
            Self::IdempotencyKeyInvalid => IDEMPOTENCY_KEY_INVALID_PROBLEM,
            Self::IdempotencyKeyReused => IDEMPOTENCY_KEY_REUSED_PROBLEM,
            Self::OperationNotAuthorized => OPERATION_NOT_AUTHORIZED_PROBLEM,
            Self::PreconditionFailed => PRECONDITION_FAILED_PROBLEM,
            Self::PreconditionRequired => PRECONDITION_REQUIRED_PROBLEM,
            Self::ProfileNotAuthorized => PROFILE_NOT_AUTHORIZED_PROBLEM,
            Self::ProfileNotHuman => PROFILE_NOT_HUMAN_PROBLEM,
            Self::RequestBodyTooLarge => REQUEST_BODY_TOO_LARGE_PROBLEM,
            Self::RequestInvalid => REQUEST_INVALID_PROBLEM,
            Self::RequestLimitOutOfRange => REQUEST_LIMIT_OUT_OF_RANGE_PROBLEM,
            Self::RequestMethodNotAllowed => REQUEST_METHOD_NOT_ALLOWED_PROBLEM,
            Self::RequestNotFound => REQUEST_NOT_FOUND_PROBLEM,
            Self::RequestUnprocessable => REQUEST_UNPROCESSABLE_PROBLEM,
            Self::RequestUnsupportedMediaType => REQUEST_UNSUPPORTED_MEDIA_TYPE_PROBLEM,
            Self::ReviewQueryTooBroad => REVIEW_QUERY_TOO_BROAD_PROBLEM,
            Self::ReviewPolicyMismatch => REVIEW_POLICY_MISMATCH_PROBLEM,
            Self::ReviewResultExpired => REVIEW_RESULT_EXPIRED_PROBLEM,
            Self::ReviewAskAlreadyOpen => "review.ask-already-open",
            Self::ReviewAskAnswerRequired => "review.ask-answer-required",
            Self::ReviewAskLimitReached => "review.ask-limit-reached",
            Self::ReviewAskAnswerTimeInvalid => "review.ask-answer-time-invalid",
            Self::ReviewAskFormUnknown => "review.ask-form-unknown",
            Self::ReviewAskNotOffered => "review.ask-not-offered",
            Self::ReviewAskNotOpen => "review.ask-not-open",
            Self::ReviewAskProducerUnsupported => "review.ask-producer-unsupported",
            Self::ReviewAskTaskInactive => "review.ask-task-inactive",
            Self::ReviewBlocked => "review.blocked",
            Self::ReviewDistinctApproverRequired => "review.distinct-approver-required",
            Self::ReviewInitiatorExcluded => REVIEW_INITIATOR_EXCLUDED_PROBLEM,
            Self::ReviewInitiatorRequired => REVIEW_INITIATOR_REQUIRED_PROBLEM,
            Self::ReviewFileNotAccepted => REVIEW_FILE_NOT_ACCEPTED_PROBLEM,
            Self::ReviewFileNotAttached => REVIEW_FILE_NOT_ATTACHED_PROBLEM,
            Self::ReviewFileNotReady => REVIEW_FILE_NOT_READY_PROBLEM,
            Self::ReviewFileStoreNotConfigured => REVIEW_FILE_STORE_NOT_CONFIGURED_PROBLEM,
            Self::ReviewFileStoreUnavailable => REVIEW_FILE_STORE_UNAVAILABLE_PROBLEM,
            Self::ReviewSubmissionConflict => REVIEW_SUBMISSION_CONFLICT_PROBLEM,
            Self::ReviewTaskNotHeld => REVIEW_TASK_NOT_HELD_PROBLEM,
            Self::RuntimeFailure => RUNTIME_FAILURE_PROBLEM,
            Self::ServiceUnavailable => SERVICE_UNAVAILABLE_PROBLEM,
            Self::SourceAuthorizationRequired => SOURCE_AUTHORIZATION_REQUIRED_PROBLEM,
            Self::SourceProfileNotApplicable => SOURCE_PROFILE_NOT_APPLICABLE_PROBLEM,
            Self::SourceProfileRequired => SOURCE_PROFILE_REQUIRED_PROBLEM,
            Self::SourceUnavailable => "source.unavailable",
            Self::SourceVersionMismatch => "source.version-mismatch",
            Self::SourceVersionUnavailable => "source.version-unavailable",
            Self::SourceBadGateway => SOURCE_BAD_GATEWAY_PROBLEM,
            Self::Unknown(code) => code,
        }
    }

    pub(crate) fn parse(value: &str) -> Self {
        match value {
            ABSENCE_COVER_CYCLE_PROBLEM => Self::AbsenceCoverCycle,
            ABSENCE_INVALID_PERIOD_PROBLEM => Self::AbsenceInvalidPeriod,
            ABSENCE_OVERLAP_PROBLEM => Self::AbsenceOverlap,
            ABSENCE_SELF_COVER_PROBLEM => Self::AbsenceSelfCover,
            ACCESS_PROFILE_AMBIGUOUS_PROBLEM => Self::AccessProfileAmbiguous,
            ACTING_FOR_UNSUPPORTED_PROBLEM => Self::ActingForUnsupported,
            AUTHENTICATION_REFUSED_PROBLEM => Self::AuthenticationRefused,
            CALL_CONTEXT_INVALID_PROBLEM => Self::CallContextInvalid,
            CLOCK_RECOMPUTE_PREVIEW_EXPIRED_PROBLEM => Self::ClockRecomputePreviewExpired,
            CURSOR_EXPIRED_PROBLEM => Self::CursorExpired,
            CURSOR_INVALID_PROBLEM => Self::CursorInvalid,
            IDEMPOTENCY_EXPIRED_PROBLEM => Self::IdempotencyExpired,
            IDEMPOTENCY_KEY_INVALID_PROBLEM => Self::IdempotencyKeyInvalid,
            IDEMPOTENCY_KEY_REUSED_PROBLEM => Self::IdempotencyKeyReused,
            OPERATION_NOT_AUTHORIZED_PROBLEM => Self::OperationNotAuthorized,
            PRECONDITION_FAILED_PROBLEM => Self::PreconditionFailed,
            PRECONDITION_REQUIRED_PROBLEM => Self::PreconditionRequired,
            PROFILE_NOT_AUTHORIZED_PROBLEM => Self::ProfileNotAuthorized,
            PROFILE_NOT_HUMAN_PROBLEM => Self::ProfileNotHuman,
            REQUEST_BODY_TOO_LARGE_PROBLEM => Self::RequestBodyTooLarge,
            REQUEST_INVALID_PROBLEM => Self::RequestInvalid,
            REQUEST_LIMIT_OUT_OF_RANGE_PROBLEM => Self::RequestLimitOutOfRange,
            REQUEST_METHOD_NOT_ALLOWED_PROBLEM => Self::RequestMethodNotAllowed,
            REQUEST_NOT_FOUND_PROBLEM => Self::RequestNotFound,
            REQUEST_UNPROCESSABLE_PROBLEM => Self::RequestUnprocessable,
            REQUEST_UNSUPPORTED_MEDIA_TYPE_PROBLEM => Self::RequestUnsupportedMediaType,
            REVIEW_QUERY_TOO_BROAD_PROBLEM => Self::ReviewQueryTooBroad,
            REVIEW_POLICY_MISMATCH_PROBLEM => Self::ReviewPolicyMismatch,
            REVIEW_RESULT_EXPIRED_PROBLEM => Self::ReviewResultExpired,
            "review.ask-already-open" => Self::ReviewAskAlreadyOpen,
            "review.ask-answer-required" => Self::ReviewAskAnswerRequired,
            "review.ask-limit-reached" => Self::ReviewAskLimitReached,
            "review.ask-answer-time-invalid" => Self::ReviewAskAnswerTimeInvalid,
            "review.ask-form-unknown" => Self::ReviewAskFormUnknown,
            "review.ask-not-offered" => Self::ReviewAskNotOffered,
            "review.ask-not-open" => Self::ReviewAskNotOpen,
            "review.ask-producer-unsupported" => Self::ReviewAskProducerUnsupported,
            "review.ask-task-inactive" => Self::ReviewAskTaskInactive,
            "review.blocked" => Self::ReviewBlocked,
            "review.distinct-approver-required" => Self::ReviewDistinctApproverRequired,
            REVIEW_INITIATOR_EXCLUDED_PROBLEM => Self::ReviewInitiatorExcluded,
            REVIEW_INITIATOR_REQUIRED_PROBLEM => Self::ReviewInitiatorRequired,
            REVIEW_FILE_NOT_ACCEPTED_PROBLEM => Self::ReviewFileNotAccepted,
            REVIEW_FILE_NOT_ATTACHED_PROBLEM => Self::ReviewFileNotAttached,
            REVIEW_FILE_NOT_READY_PROBLEM => Self::ReviewFileNotReady,
            REVIEW_FILE_STORE_NOT_CONFIGURED_PROBLEM => Self::ReviewFileStoreNotConfigured,
            REVIEW_FILE_STORE_UNAVAILABLE_PROBLEM => Self::ReviewFileStoreUnavailable,
            REVIEW_SUBMISSION_CONFLICT_PROBLEM => Self::ReviewSubmissionConflict,
            REVIEW_TASK_NOT_HELD_PROBLEM => Self::ReviewTaskNotHeld,
            RUNTIME_FAILURE_PROBLEM => Self::RuntimeFailure,
            SERVICE_UNAVAILABLE_PROBLEM => Self::ServiceUnavailable,
            SOURCE_AUTHORIZATION_REQUIRED_PROBLEM => Self::SourceAuthorizationRequired,
            SOURCE_PROFILE_NOT_APPLICABLE_PROBLEM => Self::SourceProfileNotApplicable,
            SOURCE_PROFILE_REQUIRED_PROBLEM => Self::SourceProfileRequired,
            "source.unavailable" => Self::SourceUnavailable,
            "source.version-mismatch" => Self::SourceVersionMismatch,
            "source.version-unavailable" => Self::SourceVersionUnavailable,
            SOURCE_BAD_GATEWAY_PROBLEM => Self::SourceBadGateway,
            _ => Self::Unknown(value.to_owned()),
        }
    }

    pub(crate) fn checked(
        status: u16,
        value: &str,
        type_uri: &str,
        source: ProblemSource,
    ) -> Option<Self> {
        let code = Self::parse(value);
        let expected_status = code.expected_status();
        if !(400..600).contains(&status)
            || expected_status.is_some_and(|expected| expected != status)
        {
            return None;
        }
        // The shared Review reader validates other providers' identifiers.
        // Apply the Casework binding to its own namespace and known codes.
        if (matches!(source, ProblemSource::Casework)
            || expected_status.is_some()
            || type_uri.starts_with(CASEWORK_PROBLEM_TYPE_BASE))
            && (!valid_casework_problem_code(value)
                || type_uri.strip_prefix(CASEWORK_PROBLEM_TYPE_BASE)
                    != Some(value.replace('.', "/").as_str()))
        {
            return None;
        }
        Some(code)
    }

    /// The one status Casework answers this code under, or `None` for a code
    /// this client does not recognize.
    #[must_use]
    pub fn expected_status(&self) -> Option<u16> {
        Some(match self {
            Self::AbsenceCoverCycle
            | Self::AbsenceInvalidPeriod
            | Self::AbsenceOverlap
            | Self::AbsenceSelfCover => 422,
            Self::AuthenticationRefused | Self::SourceAuthorizationRequired => 401,
            Self::ClockRecomputePreviewExpired
            | Self::CursorExpired
            | Self::ReviewResultExpired => 410,
            Self::CursorInvalid => 400,
            Self::IdempotencyExpired => 410,
            Self::ActingForUnsupported
            | Self::ProfileNotAuthorized
            | Self::ProfileNotHuman
            | Self::OperationNotAuthorized
            | Self::ReviewDistinctApproverRequired
            | Self::ReviewInitiatorExcluded => 403,
            Self::AccessProfileAmbiguous
            | Self::CallContextInvalid
            | Self::IdempotencyKeyInvalid
            | Self::RequestInvalid
            | Self::RequestLimitOutOfRange
            | Self::SourceProfileNotApplicable
            | Self::SourceProfileRequired => 400,
            Self::RequestNotFound => 404,
            Self::RequestMethodNotAllowed => 405,
            Self::IdempotencyKeyReused
            | Self::ReviewAskAlreadyOpen
            | Self::ReviewAskAnswerRequired
            | Self::ReviewAskLimitReached
            | Self::ReviewAskNotOffered
            | Self::ReviewAskNotOpen
            | Self::ReviewAskProducerUnsupported
            | Self::ReviewAskTaskInactive
            | Self::ReviewBlocked
            | Self::ReviewPolicyMismatch
            | Self::ReviewFileNotAttached
            | Self::ReviewFileNotReady
            | Self::ReviewSubmissionConflict
            | Self::ReviewTaskNotHeld => 409,
            Self::PreconditionFailed => 412,
            Self::RequestBodyTooLarge => 413,
            Self::RequestUnsupportedMediaType => 415,
            Self::RequestUnprocessable
            | Self::ReviewFileNotAccepted
            | Self::ReviewAskAnswerTimeInvalid
            | Self::ReviewAskFormUnknown
            | Self::ReviewInitiatorRequired => 422,
            Self::ReviewQueryTooBroad => 422,
            Self::PreconditionRequired => 428,
            Self::SourceUnavailable => 503,
            Self::SourceVersionMismatch => 502,
            Self::SourceVersionUnavailable => 502,
            Self::SourceBadGateway => 502,
            Self::RuntimeFailure => 500,
            Self::ReviewFileStoreNotConfigured
            | Self::ReviewFileStoreUnavailable
            | Self::ServiceUnavailable => 503,
            Self::Unknown(_) => return None,
        })
    }

    pub(crate) fn expected_text(&self) -> Option<(&'static str, &'static str)> {
        Some(match self {
            Self::AbsenceCoverCycle => (
                "Absence cover cycle",
                "Choose cover assignments that do not return to an earlier person during a shared period.",
            ),
            Self::AbsenceInvalidPeriod => ("Invalid absence period", "Set until later than from."),
            Self::AbsenceOverlap => (
                "Absence period overlaps",
                "Adjust the period so this person has no overlapping absence.",
            ),
            Self::AbsenceSelfCover => (
                "Absence self-cover not allowed",
                "Choose a different staff member as cover.",
            ),
            Self::AccessProfileAmbiguous => (
                "Bad Request",
                "Multiple access profiles admit this request on this route; select one with accessProfile.",
            ),
            Self::ActingForUnsupported => (
                "Acting for a party is unsupported",
                "Casework does not support acting for a party. Retry without a represented party.",
            ),
            Self::AuthenticationRefused => (
                "Authentication refused",
                "The bearer credential is missing, invalid, or expired. Sign in again.",
            ),
            Self::CallContextInvalid => (
                "Invalid call context",
                "The call context is invalid. Obtain a fresh context for this bearer and audience.",
            ),
            Self::ClockRecomputePreviewExpired => (
                "Clock recompute preview expired",
                "Create a new recompute preview and review it before applying.",
            ),
            Self::CursorExpired => (
                "Cursor expired",
                "This cursor has expired. Start again without a cursor and deduplicate entries by eventId.",
            ),
            Self::CursorInvalid => ("Cursor invalid", "The cursor is invalid for this request."),
            Self::IdempotencyExpired => (
                "Idempotency window expired",
                "The stored response for this idempotency key has expired. Reconcile the original operation before choosing a new key.",
            ),
            Self::IdempotencyKeyInvalid => (
                "Idempotency key invalid",
                "Supply one Idempotency-Key header of 1 to 256 visible ASCII bytes.",
            ),
            Self::IdempotencyKeyReused => (
                "Idempotency key reused",
                "This idempotency key was used for a different request.",
            ),
            Self::OperationNotAuthorized => (
                "Operation not authorized",
                "Your current Casework authority does not allow this operation.",
            ),
            Self::PreconditionFailed => (
                "Precondition failed",
                "The item or directory changed since you loaded it. Reload and try again.",
            ),
            Self::PreconditionRequired => (
                "Precondition required",
                "This mutation requires the revision that you loaded.",
            ),
            Self::ProfileNotAuthorized => (
                "Profile not authorized",
                "The selected Casework profile does not authorize this request.",
            ),
            Self::ProfileNotHuman => (
                "Human session required",
                "This action is reserved for a human session.",
            ),
            Self::RequestBodyTooLarge => (
                "Request body too large",
                "The request body exceeds the limit of this route: 64 MiB for a review file, one MiB everywhere else.",
            ),
            Self::RequestInvalid => ("Invalid request", "The Casework request is invalid."),
            Self::RequestLimitOutOfRange => (
                "Page size out of range",
                "The limit query parameter must be from 1 to 100, or from 1 to 1000 on the directory absence list. Omit it for the default page size.",
            ),
            Self::RequestMethodNotAllowed => (
                "Method not allowed",
                "This route does not accept that HTTP method.",
            ),
            Self::RequestNotFound => (
                "Route not found",
                "The requested Casework route does not exist.",
            ),
            Self::RequestUnprocessable => (
                "Request could not be processed",
                "The request body does not match the Casework contract.",
            ),
            Self::RequestUnsupportedMediaType => (
                "Unsupported media type",
                "Send a JSON request body with Content-Type application/json.",
            ),
            Self::ReviewAskLimitReached => (
                "Review ask limit reached",
                "This review request has reached its limit of 50 asks. Continue the review without opening another ask.",
            ),
            Self::ReviewAskAlreadyOpen => (
                "Review ask already open",
                "Wait for the open ask on this request to be answered or closed before asking again.",
            ),
            Self::ReviewAskAnswerRequired => (
                "Review ask answer required",
                "Wait for the required reply before advancing the review. You can still end the review with a rejection or a request for changes if the policy allows it.",
            ),
            Self::ReviewAskAnswerTimeInvalid => (
                "Review ask answer time invalid",
                "Report the time the applicant's answer was committed: not before the ask was made and no more than five minutes ahead of Casework's clock.",
            ),
            Self::ReviewAskFormUnknown => (
                "Unknown review ask form",
                "The review source does not declare the requested form.",
            ),
            Self::ReviewAskNotOffered => (
                "Review ask not offered",
                "The active stage of this review policy does not let a reviewer ask the applicant.",
            ),
            Self::ReviewAskNotOpen => (
                "Review ask not open",
                "This ask was already answered or closed, or the applicant answered after its due date.",
            ),
            Self::ReviewAskProducerUnsupported => (
                "Review ask producer unsupported",
                "The producer of this request does not read asks, so the reviewer cannot ask the applicant.",
            ),
            Self::ReviewAskTaskInactive => (
                "Review ask task inactive",
                "Ask from a task at the active stage of a request that is still under review.",
            ),
            Self::ReviewBlocked => (
                "Review blocked",
                "This review cannot continue under the current configuration. An operator restores what it needs or cancels it.",
            ),
            Self::ReviewDistinctApproverRequired => ("Distinct approver required", "Each approval in this stage must be supplied by a different reviewer."),
            Self::ReviewInitiatorExcluded => (
                "Review initiator excluded",
                "You submitted this request, and this review stage excludes the person who submitted it. Another reviewer must take it.",
            ),
            Self::ReviewInitiatorRequired => (
                "Review initiator required",
                "This review policy excludes the person who submitted the request, so the request must name its initiator.",
            ),
            Self::ReviewQueryTooBroad => ("Review query too broad", "Casework cannot check every case this request needs within its limits. Choose a queue or an exact subject. To see all cases, list them by due date or subject and leave out the reference."),
            Self::ReviewPolicyMismatch => ("Review policy mismatch", "The expected review policy binding does not match the active policy."),
            Self::ReviewResultExpired => (
                "Review result expired",
                "The retained review result is no longer available. Reconcile through the producer's retained source correlation.",
            ),
            Self::ReviewSubmissionConflict => (
                "Review submission conflict",
                "The same producer, source subject, version, and policy were already submitted with different canonical content.",
            ),
            Self::ReviewFileNotAccepted => (
                "Review file not accepted",
                "The review policy takes no file of this type or size, or the bytes do not match the length and digest sent with them. Choose a file the policy accepts and send it again.",
            ),
            Self::ReviewFileNotAttached => (
                "Review file not attached",
                "The file is not the one attached to this review task, or another change replaced it. Read the task's file and send its values unchanged, or attach the file again.",
            ),
            Self::ReviewFileNotReady => (
                "Review file not ready",
                "The document store does not release this file now. Before deciding, wait until the file reads as ready, or attach another file if it was rejected. When opening the file of a result, try again later: the result still names it, and the operator can have it checked again.",
            ),
            Self::ReviewFileStoreNotConfigured => (
                "Document store not configured",
                "This deployment connects no document store, so it cannot take, check or open files. Ask the operator to add documentStore to the Casework runtime configuration.",
            ),
            Self::ReviewFileStoreUnavailable => (
                "Document store unavailable",
                "The document store gave no usable answer. The case and its file are unchanged. Try again. If it continues, ask the operator to read the Casework log.",
            ),
            Self::ReviewTaskNotHeld => (
                "Review task not held",
                "Claim the review task before deciding it, and decide only while the claim remains current.",
            ),
            Self::RuntimeFailure => (
                "Casework runtime failure",
                "Casework could not complete the request.",
            ),
            Self::ServiceUnavailable => (
                "Casework service unavailable",
                "Casework storage is unavailable. Try again after the service recovers.",
            ),
            Self::SourceAuthorizationRequired => (
                "Source authorization required",
                "Send a separate source bearer token in the Registry-Source-Authorization header along with Registry-Source-Profile.",
            ),
            Self::SourceProfileNotApplicable => (
                "Source profile not applicable",
                "Omit the Registry-Source-Profile header for this request.",
            ),
            Self::SourceProfileRequired => (
                "Source profile required",
                "Send the Registry-Source-Profile header to select the source profile for this request.",
            ),
            Self::SourceUnavailable => (
                "Source unavailable",
                "The source could not complete the checks for this request in time. Stored cases are not affected. Try again.",
            ),
            Self::SourceVersionMismatch => ("Source version mismatch", "Casework cannot read the metadata of this source, which runs another version. Deploy Registry Stack versions that share the review contract."),
            Self::SourceVersionUnavailable => ("Source version unavailable", "Casework cannot read the metadata of this source, which reports no version. Deploy Registry Stack versions that share the review contract."),
            Self::SourceBadGateway => (
                "Invalid source response",
                "The source returned a response that does not match its registered contract.",
            ),
            Self::Unknown(_) => return None,
        })
    }
}

/// Match the dotted code grammar in the Registry Stack identifier catalogue.
/// The exact derived type URI is bounded by the fixed prefix and this code.
fn valid_casework_problem_code(code: &str) -> bool {
    code.len() <= 128
        && code.contains('.')
        && code.split('.').all(|segment| {
            segment
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_lowercase)
                && segment.split('-').all(|word| {
                    !word.is_empty()
                        && word
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                })
        })
}

impl fmt::Debug for CaseworkProblemCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl fmt::Display for CaseworkProblemCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(_) => formatter.write_str("unknown"),
            known => formatter.write_str(known.code()),
        }
    }
}

#[derive(Error)]
#[non_exhaustive]
pub enum CaseworkClientError {
    #[error(
        "the peer declared the development posture; a production runtime refuses its responses"
    )]
    DevelopmentPeer,

    #[error("Registry Casework client configuration is invalid: {reason}")]
    Configuration { reason: &'static str },
    #[error("Registry Casework client request is invalid: {reason}")]
    InvalidRequest { reason: &'static str },
    #[error("Registry Casework exchange did not complete: {kind}")]
    Transport { kind: TransportKind },
    #[error("Registry Casework refused the request (HTTP {status}, problem {code})")]
    Problem {
        status: u16,
        code: CaseworkProblemCode,
        /// Validated Problem type URI for explicit machine access.
        problem_type: Option<String>,
        /// Curated human detail for a recognized, exactly validated problem.
        detail: Option<String>,
        trace_id: Option<String>,
        validation: Option<Box<ReviewValidationError>>,
    },
    #[error("Registry Casework returned an invalid response")]
    Protocol {
        status: u16,
        failure: CaseworkProtocolFailure,
        trace_id: Option<String>,
    },
}

impl fmt::Debug for CaseworkClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DevelopmentPeer => formatter.write_str("DevelopmentPeer"),
            Self::Configuration { reason } => formatter
                .debug_struct("Configuration")
                .field("reason", reason)
                .finish(),
            Self::InvalidRequest { reason } => formatter
                .debug_struct("InvalidRequest")
                .field("reason", reason)
                .finish(),
            Self::Transport { kind } => formatter
                .debug_struct("Transport")
                .field("kind", kind)
                .finish(),
            Self::Problem {
                status,
                code,
                detail,
                trace_id,
                ..
            } => formatter
                .debug_struct("Problem")
                .field("status", status)
                .field("code", code)
                .field("detail", detail)
                .field("trace_id", trace_id)
                .finish_non_exhaustive(),
            Self::Protocol {
                status,
                failure,
                trace_id,
            } => formatter
                .debug_struct("Protocol")
                .field("status", status)
                .field("failure", failure)
                .field("trace_id", trace_id)
                .finish(),
        }
    }
}

impl CaseworkClientError {
    pub(crate) fn configuration(reason: &'static str) -> Self {
        Self::Configuration { reason }
    }

    pub(crate) fn invalid_request(reason: &'static str) -> Self {
        Self::InvalidRequest { reason }
    }

    pub(crate) fn validated_problem(
        status: u16,
        code: CaseworkProblemCode,
        problem_type: String,
        trace_id: String,
        validation: Option<Box<ReviewValidationError>>,
    ) -> Self {
        const ASSERTION_LIMIT: &str = "The task grant assertion exceeds the 32768-byte exchange limit. Choose a template with fewer permissions, scopes or subject fields.";
        let detail = if code == CaseworkProblemCode::RequestInvalid
            && validation.as_ref().is_some_and(|error| {
                error.path == "$.assertion"
                    && error.reason == ReviewValidationReason::MaximumBytesExceeded
            }) {
            Some(ASSERTION_LIMIT.to_owned())
        } else {
            code.expected_text().map(|(_, detail)| detail.to_owned())
        };
        Self::Problem {
            status,
            detail,
            code,
            problem_type: Some(problem_type),
            trace_id: Some(trace_id),
            validation,
        }
    }

    /// Classify a mutation failure for exact-key recovery decisions.
    ///
    /// `Ambiguous` exactly when [`Self::is_outcome_unknown`] holds, and
    /// `Deterministic` otherwise.
    #[must_use]
    pub fn mutation_class(&self) -> registry_review_client::ReviewMutationErrorClass {
        use registry_review_client::ReviewMutationErrorClass::{Ambiguous, Deterministic};

        if self.is_outcome_unknown() {
            Ambiguous
        } else {
            Deterministic
        }
    }

    /// Whether the request may have taken effect although this error was
    /// returned.
    ///
    /// True for a timeout or broken exchange after the request was sent, an
    /// oversized or unparseable answer, and a 5xx answer: a 5xx may follow a
    /// commit. False for a request defect, a connection that was never
    /// established, and every typed 4xx refusal. When it is true, the safe
    /// recovery for an idempotency-keyed mutation is the same request under
    /// the same key, which the service either replays or settles; a new key
    /// could apply the mutation twice.
    ///
    /// It is false for `410 idempotency.expired` too, but there an earlier
    /// attempt under the key committed and only its stored response was
    /// erased by retention: reconcile the original operation, by reading the
    /// item, review request, or directory, before choosing a new key.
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
            Self::Configuration { .. } | Self::InvalidRequest { .. } => false,
            Self::Transport { kind } => !matches!(kind, TransportKind::Connect),
            Self::Problem { status, .. } => *status >= 500,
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
            Self::Problem { status, .. } | Self::Protocol { status, .. } => *status >= 500,
            Self::Configuration { .. } | Self::InvalidRequest { .. } => false,
        }
    }

    pub(crate) fn from_review(error: registry_review_client::ReviewClientError) -> Self {
        use registry_review_client::{ReviewClientError, ReviewProtocolFailure};

        match error {
            ReviewClientError::DevelopmentPeer => Self::DevelopmentPeer,
            ReviewClientError::Configuration { reason } => Self::Configuration { reason },
            ReviewClientError::InvalidRequest { reason } => Self::InvalidRequest { reason },
            ReviewClientError::Transport { kind } => Self::Transport { kind },
            ReviewClientError::Protocol {
                status,
                failure,
                trace_id,
            } => Self::Protocol {
                status,
                failure: match failure {
                    ReviewProtocolFailure::HeaderBounds
                    | ReviewProtocolFailure::ProducerIdentity => {
                        CaseworkProtocolFailure::HeaderBounds
                    }
                    ReviewProtocolFailure::TraceContext => CaseworkProtocolFailure::TraceContext,
                    ReviewProtocolFailure::MediaType => CaseworkProtocolFailure::MediaType,
                    ReviewProtocolFailure::Body => CaseworkProtocolFailure::Body,
                    ReviewProtocolFailure::Problem => CaseworkProtocolFailure::Problem,
                    ReviewProtocolFailure::Status => CaseworkProtocolFailure::Status,
                    _ => CaseworkProtocolFailure::Status,
                },
                trace_id,
            },
            ReviewClientError::Problem { status, problem } => {
                let problem_type = problem.problem_type().to_owned();
                let registry_review_client::ReviewProblem {
                    code,
                    title: _,
                    detail: _,
                    trace_id,
                    validation,
                } = *problem;
                let Some(code) = CaseworkProblemCode::checked(
                    status,
                    code.as_str(),
                    &problem_type,
                    ProblemSource::Review,
                ) else {
                    return Self::Protocol {
                        status,
                        failure: CaseworkProtocolFailure::Problem,
                        trace_id: Some(trace_id),
                    };
                };
                let validation = match validation {
                    None => None,
                    Some(validation) => {
                        let reason = match validation.reason {
                        registry_review_client::ReviewValidationReason::PolicyNotAllowed => {
                            ReviewValidationReason::PolicyNotAllowed
                        }
                        registry_review_client::ReviewValidationReason::ReferenceInvalid => {
                            ReviewValidationReason::ReferenceInvalid
                        }
                        registry_review_client::ReviewValidationReason::ObjectRequired => {
                            ReviewValidationReason::ObjectRequired
                        }
                        registry_review_client::ReviewValidationReason::MaximumBytesExceeded => {
                            ReviewValidationReason::MaximumBytesExceeded
                        }
                        registry_review_client::ReviewValidationReason::MaximumDepthExceeded => {
                            ReviewValidationReason::MaximumDepthExceeded
                        }
                        registry_review_client::ReviewValidationReason::SchemaMismatch => {
                            ReviewValidationReason::SchemaMismatch
                        }
                        registry_review_client::ReviewValidationReason::OutcomeNotDeclared => {
                            ReviewValidationReason::OutcomeNotDeclared
                        }
                        registry_review_client::ReviewValidationReason::ReasonRequired => {
                            ReviewValidationReason::ReasonRequired
                        }
                        registry_review_client::ReviewValidationReason::TextInvalid => {
                            ReviewValidationReason::TextInvalid
                        }
                        registry_review_client::ReviewValidationReason::ResultNotDeclared => {
                            ReviewValidationReason::ResultNotDeclared
                        }
                        registry_review_client::ReviewValidationReason::ResultRequired => {
                            ReviewValidationReason::ResultRequired
                        }
                        registry_review_client::ReviewValidationReason::FieldNotDeclared => {
                            ReviewValidationReason::FieldNotDeclared
                        }
                        registry_review_client::ReviewValidationReason::ConstraintInvalid => {
                            ReviewValidationReason::ConstraintInvalid
                        }
                        registry_review_client::ReviewValidationReason::ConstraintViolated => {
                            ReviewValidationReason::ConstraintViolated
                        }
                            _ => {
                                return Self::Protocol {
                                    status,
                                    failure: CaseworkProtocolFailure::Problem,
                                    trace_id: Some(trace_id),
                                }
                            }
                        };
                        Some(Box::new(ReviewValidationError {
                            path: validation.path,
                            reason,
                            allowed: Box::default(),
                        }))
                    }
                };
                Self::validated_problem(status, code, problem_type, trace_id, validation)
            }
            _ => Self::Protocol {
                status: 0,
                failure: CaseworkProtocolFailure::Status,
                trace_id: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_failures_distinguish_refusal_from_ambiguous_outcome() {
        let refusal = CaseworkClientError::Problem {
            status: 409,
            code: CaseworkProblemCode::ReviewSubmissionConflict,
            problem_type: None,
            detail: None,
            trace_id: None,

            validation: None,
        };
        assert_eq!(
            refusal.mutation_class(),
            registry_review_client::ReviewMutationErrorClass::Deterministic
        );

        let invalid_response = CaseworkClientError::Protocol {
            status: 503,
            failure: CaseworkProtocolFailure::Status,
            trace_id: None,
        };
        assert_eq!(
            invalid_response.mutation_class(),
            registry_review_client::ReviewMutationErrorClass::Ambiguous
        );
    }

    fn problem(status: u16, code: CaseworkProblemCode) -> CaseworkClientError {
        CaseworkClientError::Problem {
            status,
            code,
            problem_type: None,
            detail: None,
            trace_id: None,

            validation: None,
        }
    }

    fn protocol(status: u16, failure: CaseworkProtocolFailure) -> CaseworkClientError {
        CaseworkClientError::Protocol {
            status,
            failure,
            trace_id: None,
        }
    }

    fn transport(kind: TransportKind) -> CaseworkClientError {
        CaseworkClientError::Transport { kind }
    }

    fn maybe_committed() -> Vec<CaseworkClientError> {
        vec![
            transport(TransportKind::Timeout),
            transport(TransportKind::Exchange),
            transport(TransportKind::ResponseTooLarge),
            problem(500, CaseworkProblemCode::RuntimeFailure),
            problem(502, CaseworkProblemCode::SourceBadGateway),
            problem(503, CaseworkProblemCode::ServiceUnavailable),
            problem(503, CaseworkProblemCode::ServiceUnavailable),
            problem(503, CaseworkProblemCode::SourceUnavailable),
            protocol(502, CaseworkProtocolFailure::Status),
            protocol(201, CaseworkProtocolFailure::Body),
            protocol(200, CaseworkProtocolFailure::TraceContext),
            protocol(409, CaseworkProtocolFailure::Problem),
        ]
    }

    fn refused() -> Vec<CaseworkClientError> {
        vec![
            CaseworkClientError::configuration("fixture reason"),
            CaseworkClientError::invalid_request("fixture reason"),
            transport(TransportKind::Connect),
            problem(401, CaseworkProblemCode::AuthenticationRefused),
            problem(403, CaseworkProblemCode::OperationNotAuthorized),
            problem(409, CaseworkProblemCode::IdempotencyKeyReused),
            problem(410, CaseworkProblemCode::IdempotencyExpired),
            problem(412, CaseworkProblemCode::PreconditionFailed),
        ]
    }

    #[test]
    fn the_unknown_outcome_predicate_separates_maybe_committed_from_refused() {
        for error in &maybe_committed() {
            assert!(error.is_outcome_unknown(), "{error:?}");
        }
        for error in &refused() {
            assert!(!error.is_outcome_unknown(), "{error:?}");
        }
    }

    #[test]
    fn the_mutation_class_agrees_with_the_unknown_outcome_predicate() {
        use registry_review_client::ReviewMutationErrorClass::{Ambiguous, Deterministic};

        for error in &maybe_committed() {
            assert_eq!(error.mutation_class(), Ambiguous, "{error:?}");
        }
        for error in &refused() {
            assert_eq!(error.mutation_class(), Deterministic, "{error:?}");
        }
    }

    #[test]
    fn only_a_timeout_a_broken_exchange_or_a_5xx_is_resent() {
        let resent = [
            transport(TransportKind::Timeout),
            transport(TransportKind::Exchange),
            problem(500, CaseworkProblemCode::RuntimeFailure),
            problem(503, CaseworkProblemCode::ServiceUnavailable),
            problem(503, CaseworkProblemCode::SourceUnavailable),
            protocol(500, CaseworkProtocolFailure::Status),
        ];
        for error in &resent {
            assert!(error.resend_may_settle(), "{error:?}");
        }
        let kept = [
            transport(TransportKind::Connect),
            transport(TransportKind::ResponseTooLarge),
            protocol(201, CaseworkProtocolFailure::Body),
            problem(409, CaseworkProblemCode::IdempotencyKeyReused),
            CaseworkClientError::invalid_request("fixture reason"),
        ];
        for error in &kept {
            assert!(!error.resend_may_settle(), "{error:?}");
        }
    }

    #[test]
    fn absence_validation_problems_have_exact_safe_contracts() {
        for (value, expected, title, detail) in [
            (
                "absence.cover-cycle",
                CaseworkProblemCode::AbsenceCoverCycle,
                "Absence cover cycle",
                "Choose cover assignments that do not return to an earlier person during a shared period.",
            ),
            (
                "absence.invalid-period",
                CaseworkProblemCode::AbsenceInvalidPeriod,
                "Invalid absence period",
                "Set until later than from.",
            ),
            (
                "absence.overlap",
                CaseworkProblemCode::AbsenceOverlap,
                "Absence period overlaps",
                "Adjust the period so this person has no overlapping absence.",
            ),
            (
                "absence.self-cover",
                CaseworkProblemCode::AbsenceSelfCover,
                "Absence self-cover not allowed",
                "Choose a different staff member as cover.",
            ),
        ] {
            let code = CaseworkProblemCode::parse(value);
            assert_eq!(code, expected);
            assert_eq!(code.expected_status(), Some(422));
            assert_eq!(code.expected_text(), Some((title, detail)));
        }
    }

    #[test]
    fn expired_clock_preview_has_actionable_recovery() {
        let code = CaseworkProblemCode::parse("clock.recompute-preview-expired");
        assert_eq!(code, CaseworkProblemCode::ClockRecomputePreviewExpired);
        assert_eq!(code.expected_status(), Some(410));
        assert_eq!(
            code.expected_text(),
            Some((
                "Clock recompute preview expired",
                "Create a new recompute preview and review it before applying."
            ))
        );
    }

    #[test]
    fn idempotency_expiry_has_an_exact_recoverable_contract() {
        let code = CaseworkProblemCode::parse("idempotency.expired");
        assert_eq!(code, CaseworkProblemCode::IdempotencyExpired);
        assert_eq!(code.expected_status(), Some(410));
        assert_eq!(
            code.expected_text(),
            Some((
                "Idempotency window expired",
                "The stored response for this idempotency key has expired. Reconcile the original operation before choosing a new key."
            ))
        );
    }

    #[test]
    fn the_ask_limit_problem_is_registered_under_conflict() {
        let code = CaseworkProblemCode::ALL
            .iter()
            .find(|code| code.code() == "review.ask-limit-reached");
        assert!(
            code.is_some(),
            "the canonical client must recognise the ask-limit refusal"
        );
        assert_eq!(code.unwrap().expected_status(), Some(409));
        assert_eq!(
            CaseworkProblemCode::parse("review.ask-limit-reached"),
            *code.unwrap()
        );
        assert_eq!(code.unwrap().expected_text(),Some(("Review ask limit reached","This review request has reached its limit of 50 asks. Continue the review without opening another ask.")));
    }

    #[test]
    fn unknown_ask_form_has_an_exact_recovery_contract() {
        let value = "review.ask-form-unknown";
        let code = CaseworkProblemCode::parse(value);
        assert!(CaseworkProblemCode::ALL.contains(&code));
        assert_eq!(code.code(), value);
        assert_eq!(code.expected_status(), Some(422));
        assert_eq!(
            code.expected_text(),
            Some((
                "Unknown review ask form",
                "The review source does not declare the requested form.",
            ))
        );
    }

    #[test]
    fn review_lifecycle_problems_have_exact_recovery_contracts() {
        for (value, expected, status, title, detail) in [
            (
                "review.initiator-excluded",
                CaseworkProblemCode::ReviewInitiatorExcluded,
                403,
                "Review initiator excluded",
                "You submitted this request, and this review stage excludes the person who submitted it. Another reviewer must take it.",
            ),
            (
                "review.initiator-required",
                CaseworkProblemCode::ReviewInitiatorRequired,
                422,
                "Review initiator required",
                "This review policy excludes the person who submitted the request, so the request must name its initiator.",
            ),
            (
                "review.result-expired",
                CaseworkProblemCode::ReviewResultExpired,
                410,
                "Review result expired",
                "The retained review result is no longer available. Reconcile through the producer's retained source correlation.",
            ),
            (
                "review.submission-conflict",
                CaseworkProblemCode::ReviewSubmissionConflict,
                409,
                "Review submission conflict",
                "The same producer, source subject, version, and policy were already submitted with different canonical content.",
            ),
            (
                "review.ask-already-open",
                CaseworkProblemCode::ReviewAskAlreadyOpen,
                409,
                "Review ask already open",
                "Wait for the open ask on this request to be answered or closed before asking again.",
            ),
            (
                "review.ask-answer-time-invalid",
                CaseworkProblemCode::ReviewAskAnswerTimeInvalid,
                422,
                "Review ask answer time invalid",
                "Report the time the applicant's answer was committed: not before the ask was made and no more than five minutes ahead of Casework's clock.",
            ),
            (
                "review.ask-answer-required",
                CaseworkProblemCode::ReviewAskAnswerRequired,
                409,
                "Review ask answer required",
                "Wait for the required reply before advancing the review. You can still end the review with a rejection or a request for changes if the policy allows it.",
            ),
            (
                "review.ask-not-offered",
                CaseworkProblemCode::ReviewAskNotOffered,
                409,
                "Review ask not offered",
                "The active stage of this review policy does not let a reviewer ask the applicant.",
            ),
            (
                "review.ask-not-open",
                CaseworkProblemCode::ReviewAskNotOpen,
                409,
                "Review ask not open",
                "This ask was already answered or closed, or the applicant answered after its due date.",
            ),
            (
                "review.ask-producer-unsupported",
                CaseworkProblemCode::ReviewAskProducerUnsupported,
                409,
                "Review ask producer unsupported",
                "The producer of this request does not read asks, so the reviewer cannot ask the applicant.",
            ),
            (
                "review.ask-task-inactive",
                CaseworkProblemCode::ReviewAskTaskInactive,
                409,
                "Review ask task inactive",
                "Ask from a task at the active stage of a request that is still under review.",
            ),
            (
                "review.blocked",
                CaseworkProblemCode::ReviewBlocked,
                409,
                "Review blocked",
                "This review cannot continue under the current configuration. An operator restores what it needs or cancels it.",
            ),
            (
                "review.task-not-held",
                CaseworkProblemCode::ReviewTaskNotHeld,
                409,
                "Review task not held",
                "Claim the review task before deciding it, and decide only while the claim remains current.",
            ),
        ] {
            let code = CaseworkProblemCode::parse(value);
            assert_eq!(code, expected);
            assert_eq!(code.expected_status(), Some(status));
            assert_eq!(code.expected_text(), Some((title, detail)));
        }
    }

    #[test]
    fn call_context_invalid_has_an_exact_recovery_contract() {
        assert_call_context_refusal(
            "call-context.invalid",
            "call-context/invalid",
            400,
            403,
            "Invalid call context",
            "The call context is invalid. Obtain a fresh context for this bearer and audience.",
        );
    }

    #[test]
    fn acting_for_unsupported_has_an_exact_recovery_contract() {
        assert_call_context_refusal(
            "acting-for.unsupported",
            "acting-for/unsupported",
            403,
            400,
            "Acting for a party is unsupported",
            "Casework does not support acting for a party. Retry without a represented party.",
        );
    }

    fn assert_call_context_refusal(
        value: &str,
        path: &str,
        status: u16,
        wrong_status: u16,
        title: &str,
        detail: &str,
    ) {
        let type_uri = format!("{CASEWORK_PROBLEM_TYPE_BASE}{path}");
        let other_type = format!("https://example.org/problems/{path}");
        for source in [ProblemSource::Casework, ProblemSource::Review] {
            let code = CaseworkProblemCode::checked(status, value, &type_uri, source).unwrap();
            assert!(CaseworkProblemCode::ALL.contains(&code), "{value}");
            assert_eq!(code.code(), value);
            assert_eq!(code.expected_status(), Some(status));
            assert_eq!(code.expected_text(), Some((title, detail)));
            assert!(CaseworkProblemCode::checked(wrong_status, value, &type_uri, source).is_none());
            assert!(CaseworkProblemCode::checked(status, value, &other_type, source).is_none());
        }
    }

    #[test]
    fn source_profile_header_problems_have_exact_recovery_contracts() {
        for (value, expected, status, title, detail) in [
            (
                "source-authorization.required",
                CaseworkProblemCode::SourceAuthorizationRequired,
                401,
                "Source authorization required",
                "Send a separate source bearer token in the Registry-Source-Authorization header along with Registry-Source-Profile.",
            ),
            (
                "source-profile.not-applicable",
                CaseworkProblemCode::SourceProfileNotApplicable,
                400,
                "Source profile not applicable",
                "Omit the Registry-Source-Profile header for this request.",
            ),
            (
                "source-profile.required",
                CaseworkProblemCode::SourceProfileRequired,
                400,
                "Source profile required",
                "Send the Registry-Source-Profile header to select the source profile for this request.",
            ),
        ] {
            let code = CaseworkProblemCode::parse(value);
            assert_eq!(code, expected);
            assert_eq!(code.expected_status(), Some(status));
            assert_eq!(code.expected_text(), Some((title, detail)));
        }
    }

    #[test]
    fn context_refusals_use_current_safe_contracts() {
        for (value, expected, status) in [
            (
                "request.not-found",
                CaseworkProblemCode::RequestNotFound,
                404,
            ),
            (
                "source.bad-gateway",
                CaseworkProblemCode::SourceBadGateway,
                502,
            ),
            (
                "service.unavailable",
                CaseworkProblemCode::ServiceUnavailable,
                503,
            ),
            (
                "review.policy-mismatch",
                CaseworkProblemCode::ReviewPolicyMismatch,
                409,
            ),
            (
                "review.query-too-broad",
                CaseworkProblemCode::ReviewQueryTooBroad,
                422,
            ),
        ] {
            let code = CaseworkProblemCode::parse(value);
            assert_eq!(code, expected);
            assert_eq!(code.expected_status(), Some(status));
            assert!(code.expected_text().is_some());
        }
    }
}
