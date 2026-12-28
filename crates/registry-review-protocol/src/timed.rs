// SPDX-License-Identifier: Apache-2.0
//! A producer supplies an interval. Only the provider can start or settle it.
use super::*;

pub const REVIEW_EXPIRY_HEADER: &str = "registry-review-expiry";
pub const REVIEW_EXPIRY_CONTRACT: &str = "registry.review.expiry.v1";
pub const TIMED_REVIEW_REQUESTS_PATH: &str = "/v1/review-requests/timed";

#[must_use]
pub fn review_expiry_path(request_id: Uuid) -> String {
    format!("{REVIEW_REQUESTS_PATH}/{request_id}/expire")
}

/// The original submission and its elapsed interval are a single identity.
/// A separate route prevents an older provider accepting an untimed request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimedReviewCreateRequest {
    pub request: ReviewCreateRequest,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = u32::MAX)))]
    pub expires_after_seconds: u32,
}

impl TimedReviewCreateRequest {
    pub fn check(&self) -> Result<(), ProtocolError> {
        self.request.check()?;
        if self.expires_after_seconds == 0 {
            return Err(ProtocolError::Deadline);
        }
        if canonical_bytes(self)?.len() > MAXIMUM_CANONICAL_CREATE_BYTES {
            return Err(ProtocolError::CreateTooLarge);
        }
        Ok(())
    }
}

pub fn timed_submission_digest(
    producer: &str,
    source_namespace: &str,
    request: &TimedReviewCreateRequest,
) -> Result<SubmissionDigest, ProtocolError> {
    request.check()?;
    digest_submission(producer, source_namespace, request)
}

/// Persist this entire binding before checking, closing or consuming the review.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimedReviewRequestAccepted {
    pub accepted: ReviewRequestAccepted,
    pub created_at: DateTime<Utc>,
    pub due_at: DateTime<Utc>,
}

impl TimedReviewRequestAccepted {
    pub fn check(&self) -> Result<(), ProtocolError> {
        self.accepted.subject.check()?;
        self.accepted.policy.check()?;
        if self.accepted.request_id.is_nil() {
            return Err(ProtocolError::Identifier);
        }
        let duration = self.due_at - self.created_at;
        let seconds = u32::try_from(duration.num_seconds()).map_err(|_| ProtocolError::Deadline)?;
        self.check_duration(seconds)
    }

    pub fn check_duration(&self, seconds: u32) -> Result<(), ProtocolError> {
        if seconds == 0
            || self.created_at.timestamp_subsec_nanos() >= 1_000_000_000
            || !self
                .created_at
                .timestamp_subsec_nanos()
                .is_multiple_of(1000)
            || self
                .created_at
                .checked_add_signed(chrono::TimeDelta::seconds(i64::from(seconds)))
                != Some(self.due_at)
        {
            return Err(ProtocolError::Deadline);
        }
        Ok(())
    }
}

/// Untimed producers keep their closed set of statuses. On a timed request,
/// HTTP 200 with status expired proves the deadline won. HTTP 410 never does.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum TimedReviewResultStatus {
    Expired,
    #[serde(untagged)]
    Review(ReviewResultStatus),
}

impl From<ReviewResultStatus> for TimedReviewResultStatus {
    fn from(status: ReviewResultStatus) -> Self {
        Self::Review(status)
    }
}

impl PartialEq<ReviewResultStatus> for TimedReviewResultStatus {
    fn eq(&self, other: &ReviewResultStatus) -> bool {
        *self == Self::Review(*other)
    }
}

pub type TimedReviewResult = ReviewResult<TimedReviewResultStatus>;
pub type TimedReviewCancelResponse = ReviewCancelResponse<TimedReviewResultStatus>;

impl TimedReviewResult {
    pub fn check_for(&self, binding: &TimedReviewRequestAccepted) -> Result<(), ProtocolError> {
        self.check_for_with_approval_form(binding, None)
    }

    /// Correlate a timed decision, including the admission interval, under
    /// the consumer's independently installed approval form pin.
    pub fn check_for_with_approval_form(
        &self,
        binding: &TimedReviewRequestAccepted,
        form: Option<&PolicyBinding>,
    ) -> Result<(), ProtocolError> {
        binding.check()?;
        self.check_with_approval_form(form)?;
        let expected = &binding.accepted;
        if self.request_id != expected.request_id
            || self.subject != expected.subject
            || self.policy != expected.policy
            || self.submission_digest != expected.submission_digest
            || self.completed_at < binding.created_at
            || (self.status == TimedReviewResultStatus::Expired)
                != (self.completed_at >= binding.due_at)
        {
            return Err(ProtocolError::Deadline);
        }
        Ok(())
    }
}

#[must_use]
pub fn review_acceptance_path(request_id: Uuid) -> String {
    format!("{REVIEW_REQUESTS_PATH}/{request_id}/acceptance")
}

/// Admission metadata for either submission route. The recovery deadline
/// belongs to the creation receipt. Terminal retention starts at settlement.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAcceptance {
    pub accepted: ReviewRequestAccepted,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_at: Option<DateTime<Utc>>,
    pub recovery_deadline: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_until: Option<DateTime<Utc>>,
}

impl ReviewAcceptance {
    pub fn timed_binding(&self) -> Option<TimedReviewRequestAccepted> {
        Some(TimedReviewRequestAccepted {
            accepted: self.accepted.clone(),
            created_at: self.created_at,
            due_at: self.due_at?,
        })
    }

    pub fn check(&self) -> Result<(), ProtocolError> {
        self.accepted.subject.check()?;
        self.accepted.policy.check()?;
        if self.accepted.request_id.is_nil() {
            return Err(ProtocolError::Identifier);
        }
        if self.recovery_deadline <= self.created_at
            || self
                .available_until
                .is_some_and(|until| until <= self.created_at)
        {
            return Err(ProtocolError::Availability);
        }
        if let Some(binding) = self.timed_binding() {
            binding.check()?;
        }
        Ok(())
    }
}
