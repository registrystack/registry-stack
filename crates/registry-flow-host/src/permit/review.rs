// SPDX-License-Identifier: Apache-2.0
use super::call::{require, Review};
use super::register::Submission;
use super::*;
use registry_casework_client::{
    BearerToken, CaseworkAuth, CaseworkClientError, ReviewContextPolicy, ReviewPurpose,
    ReviewResultResponse,
};
use registry_platform_httputil::client::TransportKind;
use registry_review_protocol::{
    submission_digest, ContentDigest, ReviewAcceptance, ReviewCancelRequest, ReviewCancelResponse,
    ReviewContext, ReviewCreateRequest, ReviewResult, ReviewResultStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Round {
    pub scope: ContentDigest,
    pub submission: ReviewCreateRequest,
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
        self.receipt.check().map_err(|_| Error::Invalid)?;
        let expected = &self.receipt.accepted;
        require(
            self.receipt.due_at.is_none()
                && expected.policy == c.policy
                && self.submission.policy == c.policy.clone().into()
                && expected.subject == self.submission.subject
                && expected.subject.source == c.source
                && expected.submission_digest
                    == submission_digest(&c.producer_id, &c.source, &self.submission)
                        .map_err(|_| Error::Invalid)?,
        )
    }

    pub fn check_result(&self, result: &ReviewResult) -> Result<()> {
        result.check().map_err(|_| Error::Invalid)?;
        let expected = &self.receipt.accepted;
        require(
            result.request_id == expected.request_id
                && result.subject == expected.subject
                && result.policy == expected.policy
                && result.submission_digest == expected.submission_digest
                && result.completed_at >= self.receipt.created_at
                && self
                    .receipt
                    .available_until
                    .is_none_or(|until| until == result.available_until),
        )
    }

    pub fn terminal(
        &self,
        result: ReviewResult,
        replacement: Option<Value>,
    ) -> Result<Observation> {
        self.check_result(&result)?;
        let output = match (result.status, result.outcome.as_deref()) {
            (ReviewResultStatus::Approved, Some("approved")) => {
                json!({"status":"approved","completedAt":result.completed_at,"receipt":result.result_id})
            }
            (ReviewResultStatus::Rejected, Some("rejected")) => {
                let reason = result.public_reason.as_deref().ok_or(Error::Invalid)?;
                require(
                    !reason.trim().is_empty()
                        && reason.chars().count() <= 128
                        && result.result.is_none(),
                )?;
                json!({"status":"rejected","completedAt":result.completed_at,"publicReason":reason})
            }
            (ReviewResultStatus::Superseded, None) => json!({"status":"superseded"}),
            (ReviewResultStatus::Cancelled, None) if replacement.is_some() => {
                json!({"status":"superseded"})
            }
            _ => return Err(Error::Invalid),
        };
        Ok(Observation::Confirmed {
            output,
            evidence: json!({"round":self,"result":result,"replacement":replacement}),
            completed_at: Some(result.completed_at),
        })
    }
}

fn office_error(error: CaseworkClientError) -> Error {
    match error {
        CaseworkClientError::Problem {
            status: 401 | 403, ..
        } => Error::Denied,
        _ if error.is_outcome_unknown()
            || matches!(error, CaseworkClientError::Transport { .. }) =>
        {
            Error::Unavailable
        }
        _ => Error::Invalid,
    }
}

impl PermitOwner {
    async fn office_token(&self) -> Result<BearerToken> {
        self.config
            .office_token
            .bearer_token()
            .await
            .map_err(|_| Error::Denied)
    }

    fn auth<'a>(&'a self, token: &'a BearerToken) -> CaseworkAuth<'a> {
        CaseworkAuth::new(token, &self.config.producer_profile)
    }

    pub(super) async fn check_policy(&self) -> Result<()> {
        let c = &self.config;
        let policy = self
            .office
            .review_policy(self.auth(&self.office_token().await?), &c.policy.id)
            .await
            .map_err(office_error)?
            .value;
        if policy.binding() != c.policy
            || policy.purpose != ReviewPurpose::Approval
            || policy.context != ReviewContextPolicy::Submitted
            || policy.stages.is_empty()
            || !policy.stages.iter().all(|s| s.exclude_initiator)
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub(super) fn review_submission(
        &self,
        request: &Invocation,
        input: &Review,
    ) -> Result<(Submission, ReviewCreateRequest)> {
        let original = self.submission(request, &input.subject)?;
        require(
            request.protected["initiator"] == original.initiator_reference()?
                && input.venue == original.venue
                && input.day == original.day
                && !input.band.is_empty(),
        )?;
        let submission = self.create_request(&original, &input.band, &request.operation_key)?;
        Ok((original, submission))
    }

    pub(super) fn create_request(
        &self,
        original: &Submission,
        band: &str,
        reference: &str,
    ) -> Result<ReviewCreateRequest> {
        let request = ReviewCreateRequest {
            policy: self.config.policy.clone().into(),
            subject: original.subject.clone(),
            requester_reference: reference.to_owned(),
            title: None,
            first_submitted_at: Some(original.first_submitted_at),
            initiator: Some(original.initiator.clone()),
            context: ReviewContext::Submitted {
                snapshot: json!({"venue":original.venue,"day":original.day,"band":band}),
            },
            changed_inputs: None,
            compared_submission_digest: None,
            work: None,
            result_constraints: None,
        };
        request.check().map_err(|_| Error::Invalid)?;
        Ok(request)
    }

    pub(super) fn round(
        &self,
        request: &Invocation,
        submission: ReviewCreateRequest,
        receipt: ReviewAcceptance,
    ) -> Result<Round> {
        let round = Round {
            scope: self.scope(request, &request.step)?,
            submission,
            receipt,
        };
        round.check(&self.config)?;
        Ok(round)
    }

    async fn open(
        &self,
        request: &Invocation,
        submission: ReviewCreateRequest,
    ) -> Result<Observation> {
        let c = &self.config;
        let digest = submission_digest(&c.producer_id, &c.source, &submission)
            .map_err(|_| Error::Invalid)?;
        let response = self
            .office
            .create_or_recover_review_request(
                self.auth(&self.office_token().await?),
                &request.operation_key,
                &submission,
                &digest,
            )
            .await;
        let accepted = match response {
            Ok(answer) => answer.value,
            Err(CaseworkClientError::Transport {
                kind: TransportKind::Connect,
            }) => return Ok(Observation::NotDispatched),
            Err(error) => return Err(office_error(error)),
        };
        require(
            !accepted.request_id.is_nil()
                && accepted.policy == c.policy
                && accepted.subject == submission.subject
                && accepted.submission_digest == digest,
        )?;
        // A failure here occurs after a possible mutation. Never classify it as unsent.
        let receipt = self
            .office
            .review_acceptance(self.auth(&self.office_token().await?), &accepted)
            .await
            .map_err(office_error)?
            .value;
        require(receipt.accepted == accepted)?;
        Ok(Observation::Accepted(
            self.round(request, submission, receipt)?.acceptance()?,
        ))
    }

    async fn close(
        &self,
        request: &Invocation,
        round: &Round,
        replacement: Option<Value>,
    ) -> Result<Observation> {
        let reason = if replacement.is_some() {
            "submission-replaced"
        } else {
            "withdrawn"
        };
        let cancellation = ReviewCancelRequest {
            subject: round.receipt.accepted.subject.clone(),
            reason: reason.to_owned(),
        };
        let key = format!("{}.{reason}", request.operation_key);
        let response = self
            .office
            .cancel_review_request(
                self.auth(&self.office_token().await?),
                &round.receipt.accepted,
                &key,
                &cancellation,
            )
            .await
            .map_err(office_error)?
            .value;
        let result = match response {
            ReviewCancelResponse::Cancelled { result } => {
                require(result.status == ReviewResultStatus::Cancelled)?;
                result
            }
            ReviewCancelResponse::AlreadyTerminal { result } if replacement.is_some() => {
                // A cancellation from another source is not proof of replacement.
                return round.terminal(result, None);
            }
            ReviewCancelResponse::AlreadyTerminal { result } => result,
        };
        if replacement.is_some() {
            return round.terminal(result, replacement);
        }
        round.check_result(&result)?;
        Ok(Observation::Closed {
            evidence: json!({"round":round, "result":result}),
        })
    }

    pub(super) async fn observe_review(
        &self,
        request: &Invocation,
        input: &Review,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Result<Observation> {
        let (original, submission) = self.review_submission(request, input)?;
        let Some(accepted) = accepted else {
            // The producer create route can start new work. No POST to that
            // route is allowed for a lookup-only reservation or withdrawal.
            if mode != Mode::Dispatch {
                return Ok(Observation::Pending);
            }
            self.check_policy().await?;
            return self.open(request, submission).await;
        };
        let round: Round = serde_json::from_value(accepted.binding.clone())?;
        round.check(&self.config)?;
        require(
            round.scope == self.scope(request, &request.step)?
                && round.submission == submission
                && round.acceptance()? == *accepted,
        )?;
        self.check_policy().await?;
        if mode == Mode::Close {
            return self.close(request, &round, None).await;
        }
        let status = self
            .office
            .review_result(
                self.auth(&self.office_token().await?),
                &round.receipt.accepted,
            )
            .await
            .map_err(office_error)?;
        match status {
            ReviewResultResponse::Available(result) => round.terminal(result.value, None),
            ReviewResultResponse::Pending { .. } => {
                match self.replacement(request, &original).await? {
                    Some(evidence) => self.close(request, &round, Some(evidence)).await,
                    None => Ok(Observation::Pending),
                }
            }
            ReviewResultResponse::ConcealedOrUnknown { .. } => Err(Error::Denied),
            ReviewResultResponse::Expired { .. } => Err(Error::Invalid),
        }
    }
}
