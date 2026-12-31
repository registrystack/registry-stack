// SPDX-License-Identifier: Apache-2.0
use super::*;
use binding::proof;
use registry_casework_client::{
    CaseworkAuth, CaseworkClientError, ReviewContextPolicy, ReviewPurpose, ReviewResultResponse,
};
use registry_review_protocol::{
    canonical_bytes, submission_digest, ContentDigest, PolicyBinding, ReviewCancelRequest,
    ReviewCancelResponse, ReviewContext, ReviewCreateRequest, ReviewRequestAccepted,
    ReviewResultStatus, ReviewWork, SubjectBinding, SubmissionDigest,
};

pub(super) struct Office {
    pub policy: PolicyBinding,
    pub producer_id: String,
    pub profile: String,
    pub source: String,
    pub step: String,
}

impl Office {
    pub fn submission(
        &self,
        r: &Invocation,
        input: &Admission,
        key: &str,
    ) -> Result<ReviewCreateRequest> {
        let start = &input.start;
        let subject = json!({"application":start.application,"name":start.name});
        let bytes = canonical_bytes(&subject).map_err(crate::invalid_review)?;
        let request = ReviewCreateRequest {
            policy: self.policy.clone().into(),
            subject: SubjectBinding {
                source: self.source.clone(),
                subject_type: "application".into(),
                id: start.application.clone(),
                version: r.run.to_string(),
                digest: ContentDigest::for_bytes(&bytes),
            },
            requester_reference: key.to_owned(),
            title: None,
            first_submitted_at: None,
            initiator: None,
            changed_inputs: None,
            compared_submission_digest: None,
            work: Some(ReviewWork {
                procedure: "approve_document".into(),
                step: self.step.clone(),
                round: 1,
            }),
            context: ReviewContext::Submitted {
                snapshot: json!({"name":start.name}),
            },
            result_constraints: None,
        };
        request.check().map_err(crate::invalid_review)?;
        Ok(request)
    }

    pub fn digest(&self, request: &ReviewCreateRequest) -> Result<SubmissionDigest> {
        submission_digest(&self.producer_id, &self.source, request).map_err(crate::invalid_review)
    }

    /// A lost create response may already correspond to an assigned task.
    /// Only the original producer, key and submission can identify it.
    pub(super) async fn lookup(
        &self,
        client: &CaseworkClient,
        bearer: &BearerToken,
        key: &str,
        submission: &ReviewCreateRequest,
    ) -> Result<Option<ReviewAcceptance>> {
        let auth = CaseworkAuth::new(bearer, &self.profile);
        let receipt = match client
            .lookup_review_acceptance(auth, key, submission, &self.digest(submission)?)
            .await
        {
            Ok(response) => response.value,
            Err(CaseworkClientError::Problem {
                status: 404 | 410, ..
            }) => return Ok(None),
            Err(error) => return Err(office_error(error)),
        };
        self.check(submission, &receipt)?;
        Ok(Some(receipt))
    }

    fn check_id(&self, submission: &ReviewCreateRequest, id: &ReviewRequestAccepted) -> Result<()> {
        require(
            !id.request_id.is_nil()
                && id.policy == self.policy
                && submission.policy == self.policy.clone().into()
                && id.subject == submission.subject
                && id.submission_digest == self.digest(submission)?,
        )
    }

    pub fn check(
        &self,
        submission: &ReviewCreateRequest,
        receipt: &ReviewAcceptance,
    ) -> Result<()> {
        receipt.check().map_err(crate::invalid_review)?;
        require(receipt.due_at.is_none())?;
        self.check_id(submission, &receipt.accepted)
    }
}

fn check_result(receipt: &ReviewAcceptance, result: &ReviewResult) -> Result<()> {
    result.check().map_err(crate::invalid_review)?;
    let id = &receipt.accepted;
    require(
        !result.result_id.is_nil()
            && result.request_id == id.request_id
            && result.subject == id.subject
            && result.policy == id.policy
            && result.submission_digest == id.submission_digest
            && result.result.is_none()
            && result.completed_at >= receipt.created_at
            && result.available_until > result.completed_at
            && receipt
                .available_until
                .is_none_or(|until| until == result.available_until),
    )
}

pub(super) fn decision(
    receipt: &ReviewAcceptance,
    result: &ReviewResult,
) -> Result<(Decision, Value)> {
    check_result(receipt, result)?;
    match (
        result.status,
        result.outcome.as_deref(),
        result.public_reason.as_deref(),
    ) {
        (ReviewResultStatus::Approved, Some("approved"), None) => Ok((
            Decision::Approved,
            json!({"status":"approved","completedAt":result.completed_at,"receipt":result.result_id}),
        )),
        (ReviewResultStatus::Rejected, Some("rejected"), Some(reason))
            if !reason.trim().is_empty()
                && reason.chars().count() <= 128
                && !reason.chars().any(char::is_control) =>
        {
            Ok((
                Decision::Refused(reason.into()),
                json!({"status":"rejected",
                    "publicReason":reason,"completedAt":result.completed_at}),
            ))
        }
        _ => Err(Error::Invalid),
    }
}

fn acceptance(trace: &Trace, receipt: &ReviewAcceptance) -> Acceptance {
    Acceptance {
        binding: json!({"trace":trace,"receipt":receipt}),
        created_at: receipt.created_at,
        due_at: None,
        available_until: receipt.recovery_deadline,
    }
}

fn accepted(trace: &Trace, record: &Acceptance) -> Result<ReviewAcceptance> {
    let saved: binding::Evidence<ReviewAcceptance> =
        serde_json::from_value(record.binding.clone())?;
    require(saved.trace == *trace && acceptance(trace, &saved.receipt) == *record)?;
    Ok(saved.receipt)
}

pub(crate) fn office_error(e: CaseworkClientError) -> Error {
    match e {
        CaseworkClientError::Problem {
            status: 401 | 403, ..
        } => Error::Denied,
        CaseworkClientError::Protocol { status, .. } => crate::foreign_answer(status),
        _ if e.is_outcome_unknown() || matches!(e, CaseworkClientError::Transport { .. }) => {
            Error::Unavailable
        }
        _ => Error::Invalid,
    }
}

impl DocumentOwner {
    /// Reconstruct the exact submission for the original review step, then
    /// compare both retained owner records before using any decision fields.
    pub(super) fn reviewed(
        &self,
        r: &Invocation,
        input: &Admission,
        bound: &Bound,
        contact: Recipient,
    ) -> Result<(Reviewed, Value)> {
        let prior = proof::<ReviewResult>(r, bound, REVIEW)?;
        let submission = self.office.submission(r, input, &prior.trace.key)?;
        require(
            prior.trace.step == self.office.step
                && prior.trace.digest == self.office.digest(&submission)?.as_str(),
        )?;
        let receipt = accepted(
            &prior.trace,
            &serde_json::from_value(prior.acceptance.clone())?,
        )?;
        self.office.check(&submission, &receipt)?;
        let result = prior.receipt;
        let (choice, output) = decision(&receipt, &result)?;
        require(&output == prior.output)?;
        let origin = |subject: &str, policy: &str, id: uuid::Uuid, hash: &SubmissionDigest| {
            Origin::new(
                subject,
                "casework.municipal",
                policy,
                &id.to_string(),
                hash.as_str(),
            )
            .map_err(failure)
        };
        let id = receipt.accepted;
        let mut target = Target::new(&input.start.recipient, contact).map_err(failure)?;
        if let Some(issuer) = &input.start.recipient_sign_in_issuer {
            target = target.signing_in_at(issuer).map_err(failure)?;
        }
        let application = Application::new(
            self.delivery
                .effect(&r.run.to_string(), &prior.trace.key, REVIEW)?,
            origin(
                &id.subject.id,
                &id.policy.id,
                id.request_id,
                &id.submission_digest,
            )?,
            target,
            [("name", json!(input.start.name))],
        )
        .map_err(failure)?;
        let binding = application.binding().map_err(failure)?;
        let observed = origin(
            &result.subject.id,
            &result.policy.id,
            result.request_id,
            &result.submission_digest,
        )?;
        let reviewed = application
            .resolve(&binding, &observed, result.completed_at, choice)
            .map_err(failure)?;
        Ok((reviewed, output))
    }

    async fn check_policy(&self, auth: CaseworkAuth<'_>) -> Result<()> {
        let policy = self
            .casework
            .review_policy(auth, &self.office.policy.id)
            .await
            .map_err(office_error)?
            .value;
        if policy.binding() != self.office.policy
            || policy.purpose != ReviewPurpose::Approval
            || policy.context != ReviewContextPolicy::Submitted
            || policy.stages.len() != 1
            || policy.stages[0].exclude_initiator
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Only dispatch can create work. Lookup uses a journalled ID when
    /// available, or recovers the original acceptance by submission.
    async fn admit(
        &self,
        mode: Mode,
        trace: &Trace,
        submission: &ReviewCreateRequest,
    ) -> Result<Observation> {
        let db = self.delivery.database.protected_session().await?;
        let journal = Handoff::new(&db);
        let key = &trace.key;
        let binding = digest(trace)?;
        let id = match journal
            .receipt::<ReviewRequestAccepted>(key, &binding)
            .await
            .map_err(failure)?
        {
            Some(id) => id,
            None if mode == Mode::Dispatch => {
                let bearer = token(&self.office_token).await?;
                journal.attach(key, &[key]).await.map_err(failure)?;
                journal
                    .attempt(key, &binding, Exchange::First, self.delivery.budget)
                    .await
                    .map_err(failure)?;
                let id = self
                    .casework
                    .create_or_recover_review_request(
                        CaseworkAuth::new(&bearer, &self.office.profile),
                        key,
                        submission,
                        &self.office.digest(submission)?,
                    )
                    .await
                    .map_err(office_error)?
                    .value;
                self.office.check_id(submission, &id)?;
                journal.record(key, &binding, &id).await.map_err(failure)?;
                id
            }
            None if mode == Mode::Lookup => {
                let bearer = token(&self.office_token).await?;
                let Some(receipt) = self
                    .office
                    .lookup(&self.casework, &bearer, key, submission)
                    .await?
                else {
                    return Ok(Observation::Pending);
                };
                journal
                    .record(key, &binding, &receipt.accepted)
                    .await
                    .map_err(failure)?;
                return Ok(Observation::Accepted(acceptance(trace, &receipt)));
            }
            None => return Ok(Observation::Unknown),
        };
        self.office.check_id(submission, &id)?;
        let bearer = token(&self.office_token).await?;
        let receipt = self
            .casework
            .review_acceptance(CaseworkAuth::new(&bearer, &self.office.profile), &id)
            .await
            .map_err(office_error)?
            .value;
        require(receipt.accepted == id)?;
        self.office.check(submission, &receipt)?;
        Ok(Observation::Accepted(acceptance(trace, &receipt)))
    }

    pub(super) async fn review(
        &self,
        r: &Invocation,
        mode: Mode,
        record: Option<&Acceptance>,
        trace: Trace,
        submission: ReviewCreateRequest,
    ) -> Result<Observation> {
        let bearer = token(&self.office_token).await?;
        self.check_policy(CaseworkAuth::new(&bearer, &self.office.profile))
            .await?;
        let Some(record) = record else {
            return self.admit(mode, &trace, &submission).await;
        };
        let receipt = accepted(&trace, record)?;
        self.office.check(&submission, &receipt)?;
        let auth = CaseworkAuth::new(&bearer, &self.office.profile);
        let result = match mode {
            Mode::Lookup => match self
                .casework
                .review_result(auth, &receipt.accepted)
                .await
                .map_err(office_error)?
            {
                ReviewResultResponse::Pending { .. } => return Ok(Observation::Pending),
                ReviewResultResponse::Available(result) => result.value,
                ReviewResultResponse::ConcealedOrUnknown { .. } => return Err(Error::Denied),
                ReviewResultResponse::Expired { .. } => return Err(Error::Invalid),
            },
            Mode::Close => {
                let key = self
                    .delivery
                    .effect(&r.run.to_string(), &trace.key, REVIEW)?
                    .key("withdraw")
                    .map_err(failure)?;
                let cancel = ReviewCancelRequest {
                    subject: receipt.accepted.subject.clone(),
                    reason: "withdrawn".into(),
                };
                let response = self
                    .casework
                    .cancel_review_request(auth, &receipt.accepted, &key, &cancel)
                    .await
                    .map_err(office_error)?
                    .value;
                let result = match response {
                    ReviewCancelResponse::Cancelled { result } => {
                        require(result.status == ReviewResultStatus::Cancelled)?;
                        result
                    }
                    ReviewCancelResponse::AlreadyTerminal { result } => result,
                };
                if result.status == ReviewResultStatus::Cancelled {
                    check_result(&receipt, &result)?;
                    return Ok(Observation::Closed {
                        evidence: json!({"trace":trace,"receipt":result}),
                    });
                }
                result
            }
            Mode::Dispatch | Mode::ResumeUpload => return Err(Error::Invalid),
        };
        let (_, output) = decision(&receipt, &result)?;
        Ok(Observation::Confirmed {
            output,
            evidence: json!({"trace":trace,"receipt":result}),
            completed_at: Some(result.completed_at),
        })
    }
}
