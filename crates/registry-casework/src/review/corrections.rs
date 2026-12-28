// SPDX-License-Identifier: Apache-2.0
//! A correction opens new work. It never amends an existing outcome, copies an
//! approval, or invokes a register. Both predecessor and successor are owner
//! records, including when recovery takes a different idempotency key.
use super::*;

impl CaseworkService {
    pub async fn correct_review(
        &self,
        actor: &ActorContext,
        previous_request_id: Uuid,
        correction: ReviewCorrection,
        idempotency_key: &str,
    ) -> Result<ReviewCreateOutcome<ReviewSuccessor>, ReviewRuntimeError> {
        let ReviewCorrection {
            previous,
            request,
            expires_after_seconds,
        } = correction;
        if previous_request_id.is_nil()
            || previous.result_id.is_nil()
            || request.work.is_none()
            || request.changed_inputs.is_some()
            || request.compared_submission_digest.is_some()
        {
            return Err(ReviewRuntimeError::Invalid);
        }
        request.check().map_err(invalid_review_input)?;
        let admission = self.producer_for_create(actor, &request)?;
        let producer = &admission.producer;
        // Keep the accepted request digest interoperable with existing reads.
        // Exact recovery also checks the immutable predecessor below.
        let digest = match expires_after_seconds {
            Some(seconds) => {
                let timed = TimedReviewCreateRequest {
                    request: request.clone(),
                    expires_after_seconds: seconds,
                };
                timed.check().map_err(invalid_review_input)?;
                timed_submission_digest(&producer.id, &request.subject.source, &timed)
            }
            None => submission_digest(&producer.id, &request.subject.source, &request),
        }
        .map_err(invalid_review_input)?;
        let previous = ReviewAnswerReference {
            request_id: previous_request_id,
            result_id: previous.result_id,
            submission_digest: previous.submission_digest,
        };
        let outcome = self
            .create_bound_review(
                actor,
                producer,
                request,
                digest,
                expires_after_seconds,
                Some(&previous),
                None,
                idempotency_key,
            )
            .await?;
        Ok(ReviewCreateOutcome {
            producer_id: outcome.producer_id,
            accepted: ReviewSuccessor {
                previous,
                accepted: outcome.accepted,
            },
            recovered: outcome.recovered,
        })
    }
}

/// A normal create cannot recover a successor or vice versa. A new key or
/// a correct successor digest cannot be used to substitute another parent.
pub(super) async fn check_recovery(
    tx: &Transaction<'_>,
    request_id: Uuid,
    previous: Option<&ReviewAnswerReference>,
) -> Result<(), ReviewRuntimeError> {
    let link = tx
        .query_opt(
            "SELECT previous_request_id,previous_result_id,previous_digest
           FROM casework_review_successors WHERE request_id=$1",
            &[&request_id],
        )
        .await?;
    match (link, previous) {
        (None, None) => Ok(()),
        (Some(row), Some(p))
            if row.get::<_, Uuid>(0) == p.request_id
                && row.get::<_, Uuid>(1) == p.result_id
                && row.get::<_, String>(2) == p.submission_digest.as_str() =>
        {
            Ok(())
        }
        _ => Err(ReviewRuntimeError::SubmissionConflict),
    }
}

fn revision(text: &str) -> Option<u64> {
    let value = text.parse::<u64>().ok()?;
    (value > 0 && value.to_string() == text).then_some(value)
}

/// Run only under the producer/subject/policy advisory lock. Never infer the
/// predecessor from arrival order, a notification, or another procedure.
pub(super) async fn check_fresh(
    tx: &Transaction<'_>,
    producer: &ReviewProducerPolicy,
    request: &ReviewCreateRequest,
    policy: &ReviewPolicyClosure,
    duration: Option<u32>,
    previous: Option<&ReviewAnswerReference>,
) -> Result<(), ReviewRuntimeError> {
    let enabled = policy
        .office_controls()
        .is_some_and(|office| office.corrections);
    if !enabled {
        return if previous.is_none() {
            Ok(())
        } else {
            Err(ReviewRuntimeError::Invalid)
        };
    }
    let (procedure, step, round) = stored_work(request);
    let version = revision(&request.subject.version).ok_or(ReviewRuntimeError::Invalid)?;
    if request.changed_inputs.is_some() || request.compared_submission_digest.is_some() {
        return Err(ReviewRuntimeError::Invalid);
    }
    let Some(previous) = previous else {
        return if round == 1 {
            Ok(())
        } else {
            Err(ReviewRuntimeError::SubmissionConflict)
        };
    };
    let prior = load_request(tx, producer, previous.request_id, true).await?;
    ensure_review_result_retained(&prior)?;
    let same_duration = match (prior.timed_binding(), duration) {
        (Some(bound), Some(seconds)) => bound.check_duration(seconds).is_ok(),
        (None, None) => true,
        _ => false,
    };
    if !same_duration
        || !matches!(
            prior.lifecycle,
            ReviewRequestLifecycle::Approved
                | ReviewRequestLifecycle::Rejected
                | ReviewRequestLifecycle::Answered
                | ReviewRequestLifecycle::ChangesRequested
        )
        || prior.submission_digest != previous.submission_digest
        || prior.policy.binding != policy.binding()
        || !prior
            .policy
            .closure()?
            .office_controls()
            .is_some_and(|office| office.corrections)
        || prior.subject.source != request.subject.source
        || prior.subject.subject_type != request.subject.subject_type
        || prior.subject.id != request.subject.id
        || prior.subject.digest == request.subject.digest
        || revision(&prior.subject.version).is_none_or(|old| old >= version)
        || !prior
            .filing_time(tx)
            .await?
            .matches(FilingTime::submitted(request)?)
        || !prior
            .initiator
            .as_ref()
            .zip(request.initiator.as_ref())
            .is_some_and(|(a, b)| a.issuer == b.issuer && a.subject == b.subject)
        || load_result(tx, &prior).await?.result_id != previous.result_id
    {
        return Err(ReviewRuntimeError::SubmissionConflict);
    }
    let exact = tx.query_opt(
        "SELECT 1 FROM casework_review_requests p WHERE p.request_id=$1
           AND p.work_procedure=$2 AND p.work_step=$3 AND p.work_round=$4 AND p.work_id='00000000-0000-0000-0000-000000000000'
           AND NOT EXISTS (SELECT 1 FROM casework_review_successors s WHERE s.previous_request_id=p.request_id)",
        &[&previous.request_id,&procedure,&step,&(round-1)],
    ).await?;
    if exact.is_none() {
        return Err(ReviewRuntimeError::SubmissionConflict);
    }
    Ok(())
}

pub(super) async fn link(
    tx: &Transaction<'_>,
    request_id: Uuid,
    previous: &ReviewAnswerReference,
) -> Result<(), ReviewRuntimeError> {
    let added = tx
        .execute(
            "INSERT INTO casework_review_successors
          (previous_request_id,previous_result_id,previous_digest,request_id)
          VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
            &[
                &previous.request_id,
                &previous.result_id,
                &previous.submission_digest.as_str(),
                &request_id,
            ],
        )
        .await?;
    if added != 1 {
        return Err(ReviewRuntimeError::SubmissionConflict);
    }
    Ok(())
}
