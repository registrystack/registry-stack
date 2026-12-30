// SPDX-License-Identifier: Apache-2.0
use super::call::{require, Review};
use super::register::{Change, Submission};
use super::round::{Body, Round};
use super::*;
use registry_casework_client::{
    BearerToken, CaseworkAuth, CaseworkClientError, ReviewContextPolicy, ReviewPurpose,
    ReviewResultResponse,
};
use registry_platform_httputil::client::TransportKind;
use registry_review_protocol::{
    ReviewAcceptance, ReviewCancelRequest, ReviewCancelResponse, ReviewContext,
    ReviewCreateRequest, ReviewResult, ReviewResultStatus, TimedReviewResultStatus,
};
use serde::Serialize;
use serde_json::json;

pub(crate) fn office_error(error: CaseworkClientError) -> Error {
    match error {
        CaseworkClientError::Problem {
            status: 401 | 403, ..
        } => Error::Denied,
        CaseworkClientError::Protocol { status, .. } => crate::foreign_answer(status),
        _ if error.is_outcome_unknown()
            || matches!(error, CaseworkClientError::Transport { .. }) =>
        {
            Error::Unavailable
        }
        _ => Error::Invalid,
    }
}

impl PermitOwner {
    async fn office_token(&self, request: &Invocation) -> Result<BearerToken> {
        self.selection(request)?
            .map_or(&self.config.office_token, |pin| &pin.token)
            .bearer_token()
            .await
            .map_err(crate::no_token)
    }

    fn auth<'a>(&'a self, token: &'a BearerToken) -> CaseworkAuth<'a> {
        CaseworkAuth::new(token, &self.config.producer_profile)
    }

    pub(super) async fn check_policy(&self, request: &Invocation) -> Result<()> {
        let selected = self.policy(request)?;
        let purpose = if self.selection(request)?.is_some() {
            ReviewPurpose::Answer
        } else {
            ReviewPurpose::Approval
        };
        let token = self.office_token(request).await?;
        let policy = if request.deadline_seconds.is_some() {
            self.office
                .timed_review_policy(self.auth(&token), &selected.id)
                .await
        } else {
            self.office
                .review_policy(self.auth(&token), &selected.id)
                .await
        }
        .map_err(office_error)?
        .value;
        if &policy.binding() != selected
            || policy.purpose != purpose
            || policy.context != ReviewContextPolicy::Submitted
            || policy.stages.is_empty()
            || !policy.stages.iter().all(|s| s.exclude_initiator)
        {
            return Err(Error::Denied);
        }
        if let Some(pin) = self.selection(request)? {
            pin.check_result(&policy)?;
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
                && input.attendance == original.attendance
                && !input.band.is_empty(),
        )?;
        let submission = self.create_request(
            request,
            &original,
            &input.band,
            &request.operation_key,
            input.limits.as_ref(),
        )?;
        Ok((original, submission))
    }

    pub(super) fn create_request(
        &self,
        invocation: &Invocation,
        original: &Submission,
        band: &str,
        reference: &str,
        limits: Option<&super::limits::Limits>,
    ) -> Result<ReviewCreateRequest> {
        let snapshot = match (original.attendance, limits) {
            (None, None) => json!({"venue":original.venue,"day":original.day,"band":band}),
            (Some(count), Some(limits)) => {
                self.reviewed_facts(invocation, original, band, count, limits)?
            }
            _ => return Err(Error::Invalid),
        };
        let request = ReviewCreateRequest {
            policy: self.config.policy.clone().into(),
            subject: original.subject.clone(),
            requester_reference: reference.to_owned(),
            title: None,
            first_submitted_at: Some(original.first_submitted_at),
            initiator: Some(original.initiator.clone()),
            context: ReviewContext::Submitted { snapshot },
            changed_inputs: None,
            compared_submission_digest: None,
            work: None,
            result_constraints: None,
        };
        request.check().map_err(crate::invalid_review)?;
        Ok(request)
    }

    pub(super) fn round(
        &self,
        request: &Invocation,
        submission: Body,
        receipt: ReviewAcceptance,
    ) -> Result<Round> {
        let round = Round {
            scope: self.scope(request, &request.step)?,
            correlation: self.correlation(request)?,
            submission,
            receipt,
        };
        round.check_for(&self.config, self.policy(request)?)?;
        Ok(round)
    }

    async fn open(
        &self,
        request: &Invocation,
        submission: ReviewCreateRequest,
    ) -> Result<Observation> {
        let c = &self.config;
        let body = Body::new(submission, request.deadline_seconds)?;
        let digest = body.digest(c)?;
        let token = self.office_token(request).await?;
        let auth = self.auth(&token);
        let response = match &body {
            Body::Ordinary(create) => self
                .office
                .create_or_recover_review_request(auth, &request.operation_key, create, &digest)
                .await
                .map(|response| (response.value, None)),
            Body::Timed(create) => self
                .office
                .create_or_recover_timed_review_request(
                    auth,
                    &request.operation_key,
                    create,
                    &digest,
                )
                .await
                .map(|response| (response.value.accepted.clone(), Some(response.value))),
        };
        let (accepted, timed) = match response {
            Ok(answer) => answer,
            Err(CaseworkClientError::Transport {
                kind: TransportKind::Connect,
            }) => return Ok(Observation::NotDispatched),
            Err(error) => return Err(office_error(error)),
        };
        require(
            !accepted.request_id.is_nil()
                && &accepted.policy == self.policy(request)?
                && accepted.subject == body.request().subject
                && accepted.submission_digest == digest,
        )?;
        // A failure here occurs after a possible mutation. Never classify it as unsent.
        let receipt = self
            .office
            .review_acceptance(self.auth(&self.office_token(request).await?), &accepted)
            .await
            .map_err(office_error)?
            .value;
        require(receipt.accepted == accepted && receipt.timed_binding() == timed)?;
        Ok(Observation::Accepted(
            self.round(request, body, receipt)?.acceptance()?,
        ))
    }

    /// A lost creation response may already represent an assigned task.
    /// Resolve it by its original signed producer, key and submission only.
    async fn lookup(
        &self,
        request: &Invocation,
        submission: ReviewCreateRequest,
    ) -> Result<Observation> {
        let body = Body::new(submission, request.deadline_seconds)?;
        let digest = body.digest(&self.config)?;
        let token = self.office_token(request).await?;
        let auth = self.auth(&token);
        let key = &request.operation_key;
        let result = match &body {
            Body::Ordinary(create) => {
                self.office
                    .lookup_review_acceptance(auth, key, create, &digest)
                    .await
            }
            Body::Timed(create) => {
                self.office
                    .lookup_timed_review_acceptance(auth, key, create, &digest)
                    .await
            }
        };
        let receipt = match result {
            Ok(response) => response.value,
            // A concealed or unavailable original never rearms dispatch.
            Err(CaseworkClientError::Problem {
                status: 404 | 410, ..
            }) => return Ok(Observation::Pending),
            Err(error) => return Err(office_error(error)),
        };
        Ok(Observation::Accepted(
            self.round(request, body, receipt)?.acceptance()?,
        ))
    }

    async fn close(
        &self,
        request: &Invocation,
        round: &Round,
        change: Option<Change>,
    ) -> Result<Observation> {
        let reason = match &change {
            Some(Change::Superseded(_)) => "submission-replaced",
            Some(Change::Withdrawn(_)) | None => "withdrawn",
        };
        let cancellation = ReviewCancelRequest {
            subject: round.receipt.accepted.subject.clone(),
            reason: reason.to_owned(),
        };
        let key = format!("{}.{reason}", request.operation_key);
        let token = self.office_token(request).await?;
        let auth = self.auth(&token);
        if let Some(binding) = round.receipt.timed_binding() {
            let response = self
                .office
                .cancel_timed_review_request(auth, &binding, &key, &cancellation)
                .await
                .map_err(office_error)?
                .value;
            return Self::closed(round, change, response, self.selection(request)?);
        }
        let response = self
            .office
            .cancel_review_request(auth, &round.receipt.accepted, &key, &cancellation)
            .await
            .map_err(office_error)?
            .value;
        Self::closed(round, change, response, self.selection(request)?)
    }

    pub(super) fn closed<S: Copy + Serialize + Into<TimedReviewResultStatus>>(
        round: &Round,
        change: Option<Change>,
        response: ReviewCancelResponse<S>,
        pin: Option<&AnswerPin>,
    ) -> Result<Observation> {
        let result = match response {
            ReviewCancelResponse::Cancelled { result } => {
                require(result.status.into() == ReviewResultStatus::Cancelled)?;
                result
            }
            ReviewCancelResponse::AlreadyTerminal { result } if change.is_some() => {
                // A different cancellation cannot attest to this register change.
                return round.terminal_for(result, None, pin);
            }
            ReviewCancelResponse::AlreadyTerminal { result } => result,
        };
        if change.is_some() {
            return round.terminal_for(result, change, pin);
        }
        round.check_result(&result)?;
        Ok(Observation::Closed {
            evidence: json!({"round":round, "result":result}),
        })
    }

    pub(super) async fn observe_office(
        &self,
        request: &Invocation,
        (original, submission): (Submission, ReviewCreateRequest),
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Result<Observation> {
        let Some(accepted) = accepted else {
            if mode == Mode::Close {
                return Ok(Observation::Unknown);
            }
            self.check_policy(request).await?;
            if mode == Mode::Lookup {
                return self.lookup(request, submission).await;
            }
            return self.open(request, submission).await;
        };
        let round: Round = serde_json::from_value(accepted.binding.clone())?;
        round.check_for(&self.config, self.policy(request)?)?;
        require(
            round.scope == self.scope(request, &request.step)?
                && round.correlation == self.correlation(request)?
                && round.submission == Body::new(submission, request.deadline_seconds)?
                && round.acceptance()? == *accepted,
        )?;
        self.check_policy(request).await?;
        if mode == Mode::Close {
            return self.close(request, &round, None).await;
        }
        let token = self.office_token(request).await?;
        if let Some(binding) = round.receipt.timed_binding() {
            // The producer cannot decide that a deadline has passed. Casework
            // reports an existing decision, pending, or atomic expiry.
            let status = self
                .office
                .settle_review_expiry(self.auth(&token), &binding)
                .await
                .map_err(office_error)?;
            return self.result(request, &original, &round, status).await;
        }
        let status = self
            .office
            .review_result(self.auth(&token), &round.receipt.accepted)
            .await
            .map_err(office_error)?;
        self.result(request, &original, &round, status).await
    }

    async fn result<S: Copy + Serialize + Into<TimedReviewResultStatus>>(
        &self,
        request: &Invocation,
        original: &Submission,
        round: &Round,
        status: ReviewResultResponse<ReviewResult<S>>,
    ) -> Result<Observation> {
        let cancelled = match status {
            ReviewResultResponse::Available(result) => {
                if result.value.status.into() != ReviewResultStatus::Cancelled {
                    return match self.selection(request)? {
                        None => round.terminal(result.value, None),
                        pin => round.terminal_for(result.value, None, pin),
                    };
                }
                // We may have lost the cancellation acknowledgement. Recheck
                // the register and replay only the original reason-bound key.
                round.check_result(&result.value)?;
                Some(serde_json::to_value(result.value)?)
            }
            ReviewResultResponse::Pending { .. } => None,
            ReviewResultResponse::ConcealedOrUnknown { .. } => return Err(Error::Denied),
            ReviewResultResponse::Expired { .. } => return Err(Error::Invalid),
        };
        let Some(change) = self.change(request, original).await? else {
            require(cancelled.is_none())?;
            return Ok(Observation::Pending);
        };
        let closed = self.close(request, round, Some(change)).await?;
        if let Some(expected) = cancelled {
            require(matches!(&closed, Observation::Confirmed { evidence, .. }
                if evidence["result"] == expected))?;
        }
        Ok(closed)
    }
}
