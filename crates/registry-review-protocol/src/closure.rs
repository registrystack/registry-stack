// SPDX-License-Identifier: Apache-2.0
//! A producer can stop an in-flight submission before it has an acceptance.
//! The close carries no review content and cannot act as a create.
use super::*;

pub const REVIEW_CLOSE_HEADER: &str = "registry-review-close";
pub const REVIEW_CLOSE_CONTRACT: &str = "registry.review.close.v1";
pub const REVIEW_SUBMISSION_CLOSE_PATH: &str = "/v1/review-submissions/close";

/// Name this producer's original key without returning it in the receipt.
/// The NUL separators are outside both the producer and key alphabets.
#[must_use]
pub fn review_submission_key_digest(producer: &str, key: &str) -> ContentDigest {
    ContentDigest::for_bytes(format!("{REVIEW_CLOSE_CONTRACT}\0{producer}\0{key}").as_bytes())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewCloseRequest {
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = MAXIMUM_IDENTIFIER_BYTES), regex(pattern = r"^[A-Za-z0-9_.:-]+$")))]
    pub producer: String,
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = MAXIMUM_IDENTIFIER_BYTES), extend("x-maximum-utf8-bytes" = MAXIMUM_IDENTIFIER_BYTES)))]
    pub source: String,
    pub policy: PolicySelection,
}

impl ReviewCloseRequest {
    pub fn check(&self) -> Result<(), ProtocolError> {
        check_bounded_text(&self.producer, MAXIMUM_IDENTIFIER_BYTES)?;
        check_bounded_text(&self.source, MAXIMUM_IDENTIFIER_BYTES)?;
        if self.source.trim() != self.source
            || !self
                .producer
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(ProtocolError::Text);
        }
        self.policy.check()
    }
}

/// A repeated close recovers the first disposition. An admitted request
/// always carries its immutable result, even if a human decision won.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    tag = "disposition",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ReviewSubmissionClosure {
    Prevented {
        key_digest: ContentDigest,
        submission_digest: SubmissionDigest,
    },
    Cancelled {
        key_digest: ContentDigest,
        submission_digest: SubmissionDigest,
        acceptance: Box<ReviewAcceptance>,
        result: Box<TimedReviewResult>,
    },
    AlreadyTerminal {
        key_digest: ContentDigest,
        submission_digest: SubmissionDigest,
        acceptance: Box<ReviewAcceptance>,
        result: Box<TimedReviewResult>,
    },
}

impl ReviewSubmissionClosure {
    /// Verify the original correlation and the complete owner settlement.
    /// The producer must supply an independently installed pin for form data.
    pub fn check_for(
        &self,
        expected_key: &ContentDigest,
        expected_digest: &SubmissionDigest,
        original: &ReviewCreateRequest,
        interval: Option<u32>,
        form: Option<&PolicyBinding>,
    ) -> Result<(), ProtocolError> {
        let (key, digest, settled) = match self {
            Self::Prevented {
                key_digest,
                submission_digest,
            } => (key_digest, submission_digest, None),
            Self::Cancelled {
                key_digest,
                submission_digest,
                acceptance,
                result,
            }
            | Self::AlreadyTerminal {
                key_digest,
                submission_digest,
                acceptance,
                result,
            } => (key_digest, submission_digest, Some((acceptance, result))),
        };
        if key != expected_key || digest != expected_digest {
            return Err(ProtocolError::Digest);
        }
        let Some((acceptance, result)) = settled else {
            return Ok(());
        };
        acceptance.check()?;
        let accepted = &acceptance.accepted;
        if accepted.submission_digest != *digest
            || result.submission_digest != *digest
            || accepted.request_id != result.request_id
            || accepted.subject != original.subject
            || result.subject != accepted.subject
            || !original.policy.matches(&accepted.policy)
            || result.policy != accepted.policy
            || result.completed_at < acceptance.created_at
            || acceptance.available_until != Some(result.available_until)
            || (matches!(self, Self::Cancelled { .. })
                && result.status != ReviewResultStatus::Cancelled)
        {
            return Err(ProtocolError::TerminalPayload);
        }
        match (interval, acceptance.timed_binding()) {
            (Some(seconds), Some(timed)) => {
                timed.check_duration(seconds)?;
                result.check_for_with_approval_form(&timed, form)
            }
            (None, None) if result.status != TimedReviewResultStatus::Expired => {
                result.check_with_approval_form(form)
            }
            _ => Err(ProtocolError::Deadline),
        }
    }
}
