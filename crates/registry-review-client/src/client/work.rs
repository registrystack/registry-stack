// SPDX-License-Identifier: Apache-2.0
//! Initial work can use the same policy and filing as a sibling. Both owner
//! replies must bind the supplied ID through the canonical submission digest.
use super::*;
use registry_review_protocol::{
    work_submission_digest, ReviewSubmissionClosure, ReviewWorkSubmission,
    REVIEW_WORK_SUBMISSION_PATH,
};

fn invalid_work(_rejected_submission: crate::ProtocolError) -> ReviewClientError {
    ReviewClientError::invalid_request("the review work is invalid")
}

impl ReviewClient {
    pub async fn create_or_recover_work(
        &self,
        auth: ReviewAuth<'_>,
        key: &str,
        work: &ReviewWorkSubmission,
        digest: &SubmissionDigest,
    ) -> Result<ReviewComplete<ReviewAcceptance>, ReviewClientError> {
        work.check().map_err(invalid_work)?;
        let outgoing = self
            .authorized(
                self.http
                    .post(self.url_from_constant(REVIEW_WORK_SUBMISSION_PATH)?)
                    .json(work),
                &auth,
            )?
            .header(IDEMPOTENCY_KEY_HEADER, submission_key(key)?)
            .header(
                REVIEW_SUBMISSION_DIGEST_HEADER,
                submission_digest_header(digest)?,
            );
        let (value, status, trace_id, producer) = self
            .send_acceptance::<ReviewAcceptance>(outgoing, &[StatusCode::OK, StatusCode::CREATED])
            .await?;
        verify_work(work, digest, value, status, trace_id, producer)
    }

    pub async fn lookup_work_acceptance(
        &self,
        auth: ReviewAuth<'_>,
        key: &str,
        work: &ReviewWorkSubmission,
        digest: &SubmissionDigest,
    ) -> Result<ReviewComplete<ReviewAcceptance>, ReviewClientError> {
        work.check().map_err(invalid_work)?;
        let (value, status, trace_id, producer) = self.read_submission(auth, key, digest).await?;
        verify_work(work, digest, value, status, trace_id, producer)
    }

    pub async fn close_work(
        &self,
        auth: ReviewAuth<'_>,
        producer: &str,
        key: &str,
        work: &ReviewWorkSubmission,
        digest: &SubmissionDigest,
    ) -> Result<ReviewComplete<ReviewSubmissionClosure>, ReviewClientError> {
        if work_submission_digest(producer, &work.request.subject.source, work).as_ref()
            != Ok(digest)
        {
            return Err(ReviewClientError::invalid_request(
                "the work submission digest does not match",
            ));
        }
        self.close_bound_submission(
            auth,
            producer,
            key,
            &work.request,
            digest,
            work.expires_after_seconds,
        )
        .await
    }
}

fn verify_work(
    work: &ReviewWorkSubmission,
    expected: &SubmissionDigest,
    value: ReviewAcceptance,
    status: StatusCode,
    trace_id: String,
    producer: Option<String>,
) -> Result<ReviewComplete<ReviewAcceptance>, ReviewClientError> {
    let request = &work.request;
    check_accepted(
        &value.accepted,
        &request.policy,
        &request.subject,
        &trace_id,
        status,
    )?;
    let Some(producer) = producer else {
        return Err(protocol(
            status,
            ReviewProtocolFailure::ProducerIdentity,
            Some(trace_id),
        ));
    };
    let correct_duration = match (work.expires_after_seconds, value.timed_binding()) {
        (Some(seconds), Some(binding)) => binding.check_duration(seconds).is_ok(),
        (None, None) => true,
        _ => false,
    };
    if value.check().is_err()
        || !correct_duration
        || value.accepted.submission_digest != *expected
        || work_submission_digest(&producer, &request.subject.source, work).as_ref() != Ok(expected)
    {
        return Err(protocol(
            status,
            ReviewProtocolFailure::Body,
            Some(trace_id),
        ));
    }
    Ok(ReviewComplete { value, trace_id })
}
