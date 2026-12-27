// SPDX-License-Identifier: Apache-2.0
//! The producer recomputes the original digest locally. A close never sends
//! the original create payload, even when the owner has no admission record.
use super::*;
use registry_review_protocol::{
    review_submission_key_digest, submission_digest, ReviewCloseRequest, ReviewSubmissionClosure,
    REVIEW_SUBMISSION_CLOSE_PATH,
};

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "disposition",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum ClosureWire {
    Prevented {
        key_digest: SubmissionDigest,
        submission_digest: SubmissionDigest,
    },
    Cancelled {
        key_digest: SubmissionDigest,
        submission_digest: SubmissionDigest,
        acceptance: Box<ResponseObject<ReviewAcceptanceWire>>,
        result: Box<ResponseObject<ReviewResultWire>>,
    },
    AlreadyTerminal {
        key_digest: SubmissionDigest,
        submission_digest: SubmissionDigest,
        acceptance: Box<ResponseObject<ReviewAcceptanceWire>>,
        result: Box<ResponseObject<ReviewResultWire>>,
    },
}

impl ClientResponse for ReviewSubmissionClosure {
    type Wire = ClosureWire;
    fn from_wire(wire: Self::Wire) -> Result<Self, serde_json::Error> {
        validate_wire(wire)
    }
}

impl ReviewClient {
    pub async fn close_submission(
        &self,
        auth: ReviewAuth<'_>,
        producer: &str,
        key: &str,
        request: &ReviewCreateRequest,
        digest: &SubmissionDigest,
    ) -> Result<ReviewComplete<ReviewSubmissionClosure>, ReviewClientError> {
        if submission_digest(producer, &request.subject.source, request).as_ref() != Ok(digest) {
            return Err(ReviewClientError::invalid_request(
                "the review submission digest does not match",
            ));
        }
        self.close_bound_submission(auth, producer, key, request, digest, None)
            .await
    }

    pub async fn close_timed_submission(
        &self,
        auth: ReviewAuth<'_>,
        producer: &str,
        key: &str,
        timed: &TimedReviewCreateRequest,
        digest: &SubmissionDigest,
    ) -> Result<ReviewComplete<ReviewSubmissionClosure>, ReviewClientError> {
        if timed_submission_digest(producer, &timed.request.subject.source, timed).as_ref()
            != Ok(digest)
        {
            return Err(ReviewClientError::invalid_request(
                "the timed review submission digest does not match",
            ));
        }
        self.close_bound_submission(
            auth,
            producer,
            key,
            &timed.request,
            digest,
            Some(timed.expires_after_seconds),
        )
        .await
    }

    pub(super) async fn close_bound_submission(
        &self,
        auth: ReviewAuth<'_>,
        producer: &str,
        key: &str,
        request: &ReviewCreateRequest,
        digest: &SubmissionDigest,
        interval: Option<u32>,
    ) -> Result<ReviewComplete<ReviewSubmissionClosure>, ReviewClientError> {
        let selector = ReviewCloseRequest {
            producer: producer.to_owned(),
            source: request.subject.source.clone(),
            policy: request.policy.clone(),
        };
        selector.check().map_err(|_| {
            ReviewClientError::invalid_request("the review close selector is invalid")
        })?;
        let url = self.url_from_constant(REVIEW_SUBMISSION_CLOSE_PATH)?;
        let outgoing = self
            .authorized(self.http.post(url).json(&selector), &auth)?
            .header(IDEMPOTENCY_KEY_HEADER, submission_key(key)?)
            .header(
                REVIEW_SUBMISSION_DIGEST_HEADER,
                submission_digest_header(digest)?,
            );
        let (value, status, trace_id, admitted) = self
            .send_acceptance::<ReviewSubmissionClosure>(outgoing, &[StatusCode::OK])
            .await?;
        if admitted.as_deref() != Some(producer) {
            return Err(protocol(
                status,
                ReviewProtocolFailure::ProducerIdentity,
                Some(trace_id),
            ));
        }
        if value
            .check_for(
                &review_submission_key_digest(producer, key),
                digest,
                request,
                interval,
                self.approval_form.as_ref(),
            )
            .is_err()
        {
            return Err(protocol(
                status,
                ReviewProtocolFailure::Body,
                Some(trace_id),
            ));
        }
        Ok(ReviewComplete { value, trace_id })
    }
}
