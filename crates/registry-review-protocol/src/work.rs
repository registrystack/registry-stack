// SPDX-License-Identifier: Apache-2.0
//! Independent initial work does not advance another review of the same
//! filing. The key, opaque work ID and semantic digest are distinct bindings.
use super::*;

pub const REVIEW_WORK_HEADER: &str = "registry-review-work";
pub const REVIEW_WORK_CONTRACT: &str = "registry.review.work.v1";
pub const REVIEW_WORK_SUBMISSION_PATH: &str = "/v1/review-submissions/work";

/// Supply a fresh opaque ID for each independent piece of work. Only an
/// explicitly supported formal return permits another round of the same ID.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewWorkSubmission {
    pub work_id: Uuid,
    pub request: ReviewCreateRequest,
    #[serde(
        default,
        deserialize_with = "deserialize_present_pin",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with="u32",range(min = 1, max = u32::MAX)))]
    pub expires_after_seconds: Option<u32>,
}

impl ReviewWorkSubmission {
    pub fn check(&self) -> Result<(), ProtocolError> {
        self.request.check()?;
        if self.work_id.is_nil() {
            return Err(ProtocolError::Identifier);
        }
        if self.request.policy.digest.is_none() {
            return Err(ProtocolError::PolicySelection);
        }
        if self.request.work.as_ref().is_none()
            || self.request.changed_inputs.is_some()
            || self.request.compared_submission_digest.is_some()
        {
            return Err(ProtocolError::Work);
        }
        // Do not interpret any existing first-round display as protected
        // correlation. The pinned policy opts that round into the contract.
        if self
            .request
            .work
            .as_ref()
            .is_some_and(|work| work.round > 1)
        {
            ReviewReturnSnapshot::read(&self.request)?;
        }
        if self.expires_after_seconds == Some(0) {
            return Err(ProtocolError::Deadline);
        }
        if canonical_bytes(self)?.len() > MAXIMUM_CANONICAL_CREATE_BYTES {
            return Err(ProtocolError::CreateTooLarge);
        }
        Ok(())
    }
}

/// The owner echoes this digest on both acceptance and settlement. Neither a
/// v1 submission nor a different work ID can satisfy the binding.
pub fn work_submission_digest(
    producer: &str,
    source_namespace: &str,
    submission: &ReviewWorkSubmission,
) -> Result<SubmissionDigest, ProtocolError> {
    submission.check()?;
    digest_submission(producer, source_namespace, submission)
}
