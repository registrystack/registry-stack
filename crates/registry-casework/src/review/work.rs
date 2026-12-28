// SPDX-License-Identifier: Apache-2.0
//! Opaque work and verified corrected rounds on the same filing and policy.
use super::*;

pub(crate) fn supports_review_work(policy: &ReviewPolicyClosure) -> bool {
    policy.required_answers.is_empty()
        && !policy
            .office_controls()
            .is_some_and(|office| office.corrections)
}

impl CaseworkService {
    pub async fn create_review_work(
        &self,
        actor: &ActorContext,
        submission: ReviewWorkSubmission,
        idempotency_key: &str,
        expected_digest: &SubmissionDigest,
    ) -> Result<ReviewCreateOutcome<ReviewAcceptance>, ReviewRuntimeError> {
        let admission = self.producer_for_create(actor, &submission.request)?;
        let producer = &admission.producer;
        let digest = work_submission_digest(
            &producer.id,
            &submission.request.subject.source,
            &submission,
        )
        .map_err(|_| ReviewRuntimeError::Invalid)?;
        if &digest != expected_digest {
            return Err(ReviewRuntimeError::SubmissionConflict);
        }
        let previous = if submission
            .request
            .work
            .as_ref()
            .is_some_and(|w| w.round > 1)
        {
            let proof = ReviewReturnSnapshot::read(&submission.request)
                .map_err(|_| ReviewRuntimeError::Invalid)?
                .return_review
                .previous
                .ok_or(ReviewRuntimeError::Invalid)?;
            Some(ReviewAnswerReference {
                request_id: proof.request_id,
                result_id: proof.result_id,
                submission_digest: proof.submission_digest,
            })
        } else {
            None
        };
        let interval = submission.expires_after_seconds;
        let outcome = self
            .create_bound_review(
                actor,
                producer,
                submission.request,
                digest,
                interval,
                previous.as_ref(),
                Some(submission.work_id),
                idempotency_key,
            )
            .await?;
        let accepted = self
            .review_acceptance(actor, outcome.accepted.request_id)
            .await?;
        if accepted.accepted != outcome.accepted
            || !match (interval, accepted.timed_binding()) {
                (Some(seconds), Some(binding)) => binding.check_duration(seconds).is_ok(),
                (None, None) => true,
                _ => false,
            }
        {
            return Err(ReviewRuntimeError::Corrupt);
        }
        Ok(ReviewCreateOutcome {
            accepted,
            producer_id: outcome.producer_id,
            recovered: outcome.recovered,
        })
    }
}

/// A producer's opaque ID cannot be rebound to another case, step or policy.
/// The ordinary digest is byte-for-byte unchanged for existing callers.
pub(super) fn binding_digest(
    producer: &str,
    request: &ReviewCreateRequest,
    work_id: Option<Uuid>,
) -> String {
    match work_id {
        Some(id) if stored_work(request).2 > 1 => {
            let round = stored_work(request).2;
            ContentDigest::for_bytes(
                format!("{REVIEW_RETURN_CONTRACT}\0{producer}\0{id}\0{round}").as_bytes(),
            )
            .to_string()
        }
        Some(id) => {
            ContentDigest::for_bytes(format!("{REVIEW_WORK_CONTRACT}\0{producer}\0{id}").as_bytes())
                .to_string()
        }
        None => review_submission_binding_digest(producer, request),
    }
}

/// The original key is the only recovery path for opaque work. An alias
/// could otherwise recreate it after a close and accountability erasure.
pub(super) async fn check_fresh(
    tx: &Transaction<'_>,
    resource: &str,
    key: &str,
    work_digest: &str,
) -> Result<(), ReviewRuntimeError> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,2))",
        &[&work_digest],
    )
    .await?;
    if tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM casework_review_work_keys WHERE work_digest=$1)
           OR EXISTS(SELECT 1 FROM casework_idempotency WHERE operation='review.create'
                      AND resource=$2 AND idempotency_key=$3)",
            &[&work_digest, &resource, &key],
        )
        .await?
        .get::<_, bool>(0)
    {
        return Err(ReviewRuntimeError::SubmissionConflict);
    }
    Ok(())
}
