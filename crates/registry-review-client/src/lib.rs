// SPDX-License-Identifier: Apache-2.0
//! Product-neutral, bounded client for the review handoff protocol.

#![deny(unsafe_code)]

mod client;
mod config;
mod error;
mod model;

#[doc(hidden)]
pub use client::ReviewAskWantsWire;
pub use client::ReviewClient;
pub use config::{ReviewClientConfig, MAXIMUM_REVIEW_RESPONSE_BYTES};
pub use error::{
    ReviewClientError, ReviewMutationErrorClass, ReviewProblem, ReviewProblemCode,
    ReviewProtocolFailure, ReviewValidationError, ReviewValidationReason,
};
pub use model::{
    ReviewAskAnswerResponse, ReviewAskResponse, ReviewAuth, ReviewComplete,
    ReviewResultObservation, ReviewResultResponse, ReviewResultsQuery,
};
pub use registry_platform_httputil::client::BearerToken;
pub use registry_platform_httputil::PeerPolicy;
pub use registry_review_protocol::{
    review_submission_key_digest, submission_digest, work_submission_digest, ContentDigest,
    HumanIdentity, PolicyBinding, PolicySelection, ProtocolError, ReviewAsk, ReviewAskAnswer,
    ReviewAskFeedEntry, ReviewAskFeedPage, ReviewAskState, ReviewAskWant, ReviewCancelRequest,
    ReviewCancelResponse, ReviewCloseRequest, ReviewCompletion, ReviewCompletionType,
    ReviewContext, ReviewCreateRequest, ReviewProgressCode, ReviewRequestAccepted,
    ReviewRequestLifecycle, ReviewRequestView, ReviewResult, ReviewResultFeedEntry,
    ReviewResultFeedPage, ReviewResultLookup, ReviewResultStatus, ReviewSubmissionClosure,
    ReviewWork, ReviewWorkSubmission, SourceContextBinding, SubjectBinding, SubmissionDigest,
    ACCESS_PROFILE_QUERY_PARAM, REVIEW_ASK_NOT_OPEN_PROBLEM, REVIEW_CLOSE_CONTRACT,
    REVIEW_CLOSE_HEADER, REVIEW_GROUP_CONTRACT, REVIEW_GROUP_HEADER, REVIEW_PRODUCER_HEADER,
    REVIEW_SUBMISSION_CLOSE_PATH, REVIEW_VALIDATION_PATH_HEADER, REVIEW_VALIDATION_REASON_HEADER,
    REVIEW_WORK_CONTRACT, REVIEW_WORK_HEADER, REVIEW_WORK_SUBMISSION_PATH,
};
pub use uuid::Uuid;

pub use registry_review_protocol::{
    timed_submission_digest, ReviewAcceptance, TimedReviewCancelResponse, TimedReviewCreateRequest,
    TimedReviewRequestAccepted, TimedReviewResult, TimedReviewResultStatus, REVIEW_EXPIRY_CONTRACT,
};

/// HTTP 410 means evidence loss. Only an available result with status
/// `TimedReviewResultStatus::Expired` proves that the deadline ended the work.
pub type TimedReviewResultResponse = ReviewResultResponse<TimedReviewResult>;
