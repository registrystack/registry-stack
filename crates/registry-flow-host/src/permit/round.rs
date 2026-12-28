// SPDX-License-Identifier: Apache-2.0
//! The receipt, complete original submission and terminal result travel only
//! through the worker's protected evidence channel.
use super::call::require;
use super::register::Change;
use super::*;
use registry_review_protocol::{
    submission_digest, timed_submission_digest, ContentDigest, ReviewAcceptance,
    ReviewCreateRequest, ReviewResult, ReviewResultStatus, TimedReviewCreateRequest,
    TimedReviewResultStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub(super) enum Body {
    Timed(TimedReviewCreateRequest),
    Ordinary(ReviewCreateRequest),
}

impl Body {
    pub fn new(request: ReviewCreateRequest, seconds: Option<i64>) -> Result<Self> {
        match seconds {
            Some(seconds) => {
                let timed = TimedReviewCreateRequest {
                    request,
                    expires_after_seconds: seconds
                        .try_into()
                        .map_err(|_deadline_out_of_range| Error::Invalid)?,
                };
                timed.check().map_err(crate::invalid_review)?;
                Ok(Self::Timed(timed))
            }
            None => Ok(Self::Ordinary(request)),
        }
    }

    pub fn request(&self) -> &ReviewCreateRequest {
        match self {
            Self::Timed(t) => &t.request,
            Self::Ordinary(o) => o,
        }
    }

    pub fn digest(&self, c: &PermitInstallation) -> Result<ContentDigest> {
        match self {
            Self::Timed(t) => timed_submission_digest(&c.producer_id, &c.source, t),
            Self::Ordinary(o) => submission_digest(&c.producer_id, &c.source, o),
        }
        .map_err(crate::invalid_review)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Round {
    pub scope: ContentDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation: Option<String>,
    pub submission: Body,
    pub receipt: ReviewAcceptance,
}

impl Round {
    pub fn acceptance(&self) -> Result<Acceptance> {
        Ok(Acceptance {
            binding: serde_json::to_value(self)?,
            created_at: self.receipt.created_at,
            due_at: self.receipt.due_at,
            available_until: self.receipt.recovery_deadline,
        })
    }

    pub fn check(&self, c: &PermitInstallation) -> Result<()> {
        self.check_for(c, &c.policy)
    }

    pub fn check_for(
        &self,
        c: &PermitInstallation,
        policy: &registry_review_protocol::PolicyBinding,
    ) -> Result<()> {
        self.receipt.check().map_err(crate::invalid_review)?;
        match (&self.submission, self.receipt.timed_binding()) {
            (Body::Timed(t), Some(binding)) => binding
                .check_duration(t.expires_after_seconds)
                .map_err(crate::invalid_review)?,
            (Body::Ordinary(_), None) => {}
            _ => return Err(Error::Invalid),
        }
        let expected = &self.receipt.accepted;
        require(
            &expected.policy == policy
                && self.submission.request().policy == policy.clone().into()
                && expected.subject == self.submission.request().subject
                && expected.subject.source == c.source
                && expected.submission_digest == self.submission.digest(c)?,
        )
    }

    pub fn check_result<S: Copy + Into<TimedReviewResultStatus>>(
        &self,
        result: &ReviewResult<S>,
    ) -> Result<()> {
        result.check().map_err(crate::invalid_review)?;
        let expected = &self.receipt.accepted;
        // The maintained client checks the live binding. Recheck persisted
        // evidence too, before using an approval as authority for a write.
        let expired = result.status.into() == TimedReviewResultStatus::Expired;
        require(
            result.request_id == expected.request_id
                && result.subject == expected.subject
                && result.policy == expected.policy
                && result.submission_digest == expected.submission_digest
                && result.completed_at >= self.receipt.created_at
                && expired
                    == self
                        .receipt
                        .due_at
                        .is_some_and(|due| result.completed_at >= due)
                && self
                    .receipt
                    .available_until
                    .is_none_or(|until| until == result.available_until),
        )
    }

    pub fn terminal<S: Copy + Into<TimedReviewResultStatus> + Serialize>(
        &self,
        result: ReviewResult<S>,
        change: Option<Change>,
    ) -> Result<Observation> {
        self.terminal_for(result, change, None)
    }

    pub fn terminal_for<S: Copy + Into<TimedReviewResultStatus> + Serialize>(
        &self,
        result: ReviewResult<S>,
        change: Option<Change>,
        answer: Option<&AnswerPin>,
    ) -> Result<Observation> {
        self.check_result(&result)?;
        if let Some(pin) = answer {
            require(result.policy == pin.policy)?;
        }
        let TimedReviewResultStatus::Review(status) = result.status.into() else {
            return Ok(Observation::Expired {
                evidence: json!({"round":self,"result":result}),
                expired_at: result.completed_at,
            });
        };
        let mut output = match (status, result.outcome.as_deref()) {
            (ReviewResultStatus::Answered, outcome) => answer
                .ok_or(Error::Invalid)?
                .project(outcome, result.result.as_ref())?,
            (ReviewResultStatus::Approved, Some("approved")) if answer.is_none() => {
                json!({"status":"approved","completedAt":result.completed_at,"receipt":result.result_id})
            }
            (ReviewResultStatus::Rejected, Some("rejected")) if answer.is_none() => {
                let reason = result.public_reason.as_deref().ok_or(Error::Invalid)?;
                // ReviewResult::check enforces the protocol's UTF-8 byte limit.
                require(result.result.is_none())?;
                json!({"status":"rejected","completedAt":result.completed_at,"publicReason":reason})
            }
            (ReviewResultStatus::Superseded, None) => json!({"status":"superseded"}),
            (ReviewResultStatus::Cancelled, None) => {
                json!({"status":change.as_ref().ok_or(Error::Invalid)?.status()})
            }
            _ => return Err(Error::Invalid),
        };
        if let Some(correlation) = &self.correlation {
            require(answer.is_some())?;
            output["subject"] = json!(correlation);
        }
        let mut evidence = json!({"round":self,"result":result,"replacement":null});
        match change {
            Some(Change::Superseded(proof)) => evidence["replacement"] = proof,
            Some(Change::Withdrawn(proof)) => evidence["withdrawal"] = proof,
            None => {}
        }
        Ok(Observation::Confirmed {
            output,
            evidence,
            completed_at: Some(result.completed_at),
        })
    }
}
