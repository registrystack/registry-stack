// SPDX-License-Identifier: Apache-2.0
//! Canonical, bounded client for Registry Casework.
//!
//! Mutating calls carry a caller-supplied idempotency key; the client never
//! generates one. A keyed mutation whose outcome is unknown (a timeout or
//! broken exchange after the request was sent, or a 5xx answer) is resent,
//! byte for byte and under the same key, at most
//! `CaseworkClientConfig::with_maximum_mutation_retries` times (2 by default, 0
//! disables it). Reads, unkeyed operations, completion redelivery, and review
//! request creation and cancellation are never resent. A 5xx may follow a commit.
//! When `CaseworkClientError::is_outcome_unknown` is still true, the safe recovery
//! is the same request under the same key, never a new key.

#![deny(unsafe_code)]

mod accepted;
mod client;
pub use accepted::{accepted_binding, AcceptedBindingValidation};
pub use registry_platform_httputil::PeerPolicy;
mod config;
mod error;
mod model;
mod task_assertion_source;
mod wire;

pub use client::CaseworkClient;
pub use config::CaseworkClientConfig;
pub use error::{CaseworkClientError, CaseworkProblemCode, CaseworkProtocolFailure};
pub use model::{
    CaseworkAuth, CaseworkComplete, CompletionDeliveryQuery, DelegatedStaffReadAuth,
    HumanSourceCredential, OperatorReviewRequestQuery, OwnReviewDecisionQuery, ReviewPageQuery,
    ReviewResultObservation, ReviewResultResponse, SupervisoryReviewTaskQuery,
};
pub use registry_casework_core::{
    review_submission_key_digest, submission_digest, work_submission_digest, AbsenceInput,
    AbsenceList, AbsenceRecord, AbsencesQuery, AssignmentRequest, BootstrapDirectoryRequest,
    CalendarPolicy, ClockNextEffect, ClockPolicy, ClockReassignment, ClockReminder,
    ClockRuntimeState, ClockStep, ClockStepAction, ClockStepInstant, CompletionDelivery,
    CompletionDeliveryPage, CompletionDeliveryState, CompletionFailureClass,
    CompletionRedeliveryReason, CompletionRedeliveryRequest, ContentDigest, CorrectionInput,
    CorrectionRecipient, CorrectionRule, Decision, DecisionKind, DelegateRequest, Description,
    DirectoryMember, DirectoryResponse, DirectoryTargetPage, DirectoryTargetPurpose,
    DirectoryTargetsQuery, DirectoryTeamUpdateRequest, ElapsedDuration, EqualsPredicate,
    FollowUpInput, FollowUpReply, FollowUpRequest, FollowUpRule, FormalReturnPolicy,
    HolidaySetDocument, HolidaySetRevisionInput, HumanIdentity, IssuerPrincipal, OfficeControls,
    OneOfPredicate, OperatorReviewRequest, OperatorReviewRequestPage, OperatorReviewState,
    OwnReviewDecision, OwnReviewDecisionPage, Page, PageStatus, PolicyBinding, PolicySelection,
    PreviousReviewResult, QueueRecord, RequiredReviewAnswer, ReturnLimit,
    ReviewAccountabilityRecord, ReviewAnswerDocument, ReviewAnswerDownload, ReviewAnswerProof,
    ReviewAnswerReference, ReviewAnswerRole, ReviewAnswerSubmission, ReviewAsk, ReviewAskOnDue,
    ReviewAskState, ReviewAskWant, ReviewBoundAnswer, ReviewCancelRequest, ReviewCancelResponse,
    ReviewCardinality, ReviewCaseloadApplyRequest, ReviewCaseloadMoveRequest,
    ReviewCaseloadPreview, ReviewCaseloadResult, ReviewCaseloadTask, ReviewClockOccurrence,
    ReviewClockRecomputeApplyRequest, ReviewClockRecomputePreview, ReviewClockRecomputeRequest,
    ReviewClockRecomputeResult, ReviewClockRecomputeTask, ReviewClockState, ReviewCloseRequest,
    ReviewCompletion, ReviewCompletionType, ReviewContext, ReviewContextAnswer, ReviewContextAsk,
    ReviewContextCapability, ReviewContextContract, ReviewContextPolicy,
    ReviewContextProviderPolicy, ReviewCorrection, ReviewCorrectionItem, ReviewCorrections,
    ReviewCreateRequest, ReviewDecisionReceipt, ReviewDecisionType, ReviewFileSlot, ReviewFinding,
    ReviewFollowUp, ReviewFollowUps, ReviewGroupSnapshot, ReviewGroupWork, ReviewHistoryAudience,
    ReviewHistoryEntry, ReviewHistoryPage, ReviewMember, ReviewNegativeDecisionMode,
    ReviewNoteRequest, ReviewPolicy, ReviewPolicyClosure, ReviewPolicyDependencies, ReviewPurpose,
    ReviewRequestAccepted, ReviewRequestLifecycle, ReviewRequestView, ReviewResubmissionPolicy,
    ReviewResult, ReviewResultFeedEntry, ReviewResultFeedPage, ReviewResultFile,
    ReviewResultStatus, ReviewReturnBinding, ReviewReturnProof, ReviewReturnSnapshot,
    ReviewRevisit, ReviewRoleAnswers, ReviewSourceBindingStatus, ReviewSourceProjection,
    ReviewStaffingQuery, ReviewStageAsksPolicy, ReviewStagePolicy, ReviewSubmissionClosure,
    ReviewSuccessor, ReviewTask, ReviewTaskAskRequest, ReviewTaskAsked, ReviewTaskContext,
    ReviewTaskContextData, ReviewTaskDecisionRequest, ReviewTaskDraft, ReviewTaskDraftInput,
    ReviewTaskFile, ReviewTaskFileStatus, ReviewTaskMarker, ReviewTaskOwnership, ReviewTaskPage,
    ReviewTaskSort, ReviewTaskState, ReviewValidationError, ReviewValidationReason, ReviewWork,
    ReviewWorkSubmission, RoutingCondition, RoutingPredicate, RoutingRule,
    SchedulingTaskPermission, SourceContextBinding, StaffingDiagnostic, StageClockAnchor,
    StageClockAnchorType, SubjectBinding, SubjectClockAnchor, SubjectClockAnchorType,
    SubmissionDigest, SupervisoryReviewTask, SupervisoryReviewTaskPage, SupervisoryReviewTaskState,
    TaskApprovalRequest, TaskAssertionResponse, TaskAuthorizationMode, TaskGrantBounds,
    TaskGrantList, TaskGrantRevocation, TaskGrantStatus, TaskGrantStatusDetails, TaskGrantView,
    TaskPermission, TaskTemplatePreview, TaskTemplatePreviews, TeamRecord, WorkingDays,
    WorkingDaysBefore, WorkingWeekday, MAXIMUM_REVIEW_CONSTRAINT_TITLE_CHARS,
    REVIEW_CLOSE_CONTRACT, REVIEW_CLOSE_HEADER, REVIEW_GROUP_CONTRACT, REVIEW_GROUP_HEADER,
    REVIEW_RETURN_CONTRACT, REVIEW_RETURN_HEADER, REVIEW_SUBMISSION_CLOSE_PATH,
    REVIEW_WORK_CONTRACT, REVIEW_WORK_HEADER, REVIEW_WORK_SUBMISSION_PATH,
};
pub use registry_platform_httputil::client::BearerToken;
pub use registry_review_client::{ReviewMutationErrorClass, ReviewProgressCode};
pub use task_assertion_source::CaseworkTaskAssertionSource;
/// The identifier type every task, request, and event argument carries, so a
/// caller names it through this crate rather than a second `uuid` dependency.
pub use uuid::Uuid;

/// Exact native transport capability, independent of package-version guesses.
pub const HUMAN_SOURCE_CREDENTIAL_CONTRACT: &str =
    registry_casework_core::HUMAN_SOURCE_CREDENTIAL_CONTRACT;

pub use registry_casework_core::{
    timed_submission_digest, ReviewAcceptance, TimedReviewCancelResponse, TimedReviewCreateRequest,
    TimedReviewRequestAccepted, TimedReviewResult, TimedReviewResultStatus, REVIEW_EXPIRY_CONTRACT,
};

/// HTTP 410 means evidence loss. Only an available result with status
/// `TimedReviewResultStatus::Expired` proves that the deadline ended the work.
pub type TimedReviewResultResponse = ReviewResultResponse<TimedReviewResult>;
