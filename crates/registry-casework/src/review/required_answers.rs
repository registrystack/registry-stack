// SPDX-License-Identifier: Apache-2.0
//! Independent answers are checked by their owner. The submission digest
//! covers the protected references and display, but only the display is
//! exposed to a reviewer, routing, task grants or a list.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

pub(super) type References = BTreeMap<String, ReviewAnswerReference>;

// A serde struct can also decode a positional sequence. Require the actual
// named objects, including the canonical UUID representation, at this boundary.
pub(super) fn submitted(value: &Value) -> Result<ReviewAnswerSubmission, ReviewRuntimeError> {
    let proof: ReviewAnswerSubmission =
        serde_json::from_value(value.clone()).map_err(|_| ReviewRuntimeError::Invalid)?;
    if serde_json::to_value(&proof)? != *value {
        return Err(ReviewRuntimeError::Invalid);
    }
    Ok(proof)
}

pub(super) struct Evidence<'a> {
    pub policy: &'a ReviewPolicyClosure,
    pub producer: &'a ReviewProducerPolicy,
    pub subject: &'a SubjectBinding,
    pub initiator: &'a IssuerPrincipal,
    pub first_submitted_at: Option<DateTime<Utc>>,
    pub display: &'a Value,
    pub answers: &'a References,
}

impl Evidence<'_> {
    /// Return the earliest end of retention. The caller compares it to the
    /// owner's clock at the same point it starts or settles the review timer.
    pub async fn verify(&self, tx: &Transaction<'_>) -> Result<DateTime<Utc>, ReviewRuntimeError> {
        if self.first_submitted_at.is_none()
            || !self.policy.required_answers.keys().eq(self.answers.keys())
        {
            return Err(ReviewRuntimeError::Invalid);
        }
        let mut requests = BTreeSet::new();
        let mut results = BTreeSet::new();
        let mut until = DateTime::<Utc>::MAX_UTC;
        for (id, requirement) in &self.policy.required_answers {
            let proof = &self.answers[id];
            if proof.request_id.is_nil()
                || proof.result_id.is_nil()
                || !requests.insert(proof.request_id)
                || !results.insert(proof.result_id)
            {
                return Err(ReviewRuntimeError::Invalid);
            }
            // Only already answered requests can be locked. In particular a
            // pair of untrusted references cannot make two approvals wait
            // on each other. Erasure takes a conflicting request row lock.
            let row = tx
                .query_opt(
                    &request_query(
                        "producer_id=$1 AND request_id=$2 AND policy_id=$3
                    AND lifecycle='answered' AND result_erased_at IS NULL FOR SHARE",
                    ),
                    &[&self.producer.id, &proof.request_id, id],
                )
                .await?
                .ok_or(ReviewRuntimeError::Invalid)?;
            let answer = request_from_row(&row)?;
            ensure_review_producer_access(&answer, self.producer)
                .map_err(|_| ReviewRuntimeError::Invalid)?;
            let policy = answer.policy.closure()?;
            let Some(ReviewContext::Submitted { snapshot: question }) = &answer.context else {
                return Err(ReviewRuntimeError::Invalid);
            };
            let accepted = answer.timed_binding().ok_or(ReviewRuntimeError::Invalid)?;
            if policy.purpose != ReviewPurpose::Answer
                || policy.identity.version != requirement.version
                || policy.identity.digest != requirement.digest
                || &answer.subject != self.subject
                || answer.initiator.as_ref() != Some(self.initiator)
                || answer.first_submitted_at.map(|at| at.timestamp_micros())
                    != self.first_submitted_at.map(|at| at.timestamp_micros())
                || answer.submission_digest != proof.submission_digest
                || !requirement
                    .expires_after_seconds
                    .iter()
                    .any(|s| accepted.check_duration(*s).is_ok())
                || !self.includes(question)
            {
                return Err(ReviewRuntimeError::Invalid);
            }
            let result = load_result(tx, &answer).await?;
            if result.result_id != proof.result_id
                || result.status != ReviewResultStatus::Answered
                || result.outcome.as_ref() != Some(&requirement.outcome)
                || !result
                    .result
                    .as_ref()
                    .is_some_and(|facts| self.includes(facts))
                || answer.result_available_until != Some(result.available_until)
            {
                return Err(ReviewRuntimeError::Invalid);
            }
            until = until.min(result.available_until);
        }
        Ok(until)
    }

    fn includes(&self, facts: &Value) -> bool {
        facts.as_object().is_some_and(|fields| {
            !fields.is_empty()
                && fields
                    .iter()
                    .all(|(name, value)| self.display.get(name) == Some(value))
        })
    }
}

pub(super) async fn before_approval(
    tx: &Transaction<'_>,
    project: &CaseworkProject,
    record: &ReviewRequestRecord,
    policy: &ReviewPolicyClosure,
) -> Result<DateTime<Utc>, ReviewRuntimeError> {
    let producer = project
        .trusted_producers
        .iter()
        .find(|producer| producer.id == record.producer_id)
        .ok_or(ReviewRuntimeError::Invalid)?;
    ensure_review_producer_access(record, producer).map_err(|_| ReviewRuntimeError::Invalid)?;
    let Some(ReviewContext::Submitted { snapshot: display }) = &record.context else {
        return Err(ReviewRuntimeError::Corrupt);
    };
    Evidence {
        policy,
        producer,
        subject: &record.subject,
        initiator: record
            .initiator
            .as_ref()
            .ok_or(ReviewRuntimeError::Corrupt)?,
        first_submitted_at: record.first_submitted_at,
        display,
        answers: &record.answer_references,
    }
    .verify(tx)
    .await
}
