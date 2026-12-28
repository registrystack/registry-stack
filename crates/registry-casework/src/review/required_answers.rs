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
    let proof: ReviewAnswerSubmission = serde_json::from_value(value.clone())
        .map_err(|_may_quote_answer| ReviewRuntimeError::Invalid)?;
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
    pub filing_time: FilingTime,
    pub display: &'a Value,
    pub answers: &'a References,
}

impl Evidence<'_> {
    /// Return the earliest end of retention. The caller compares it to the
    /// owner's clock at the same point it starts or settles the review timer.
    pub async fn verify(&self, tx: &Transaction<'_>) -> Result<DateTime<Utc>, ReviewRuntimeError> {
        if !self.policy.required_answers.keys().eq(self.answers.keys()) {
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
            let source = requirement.from.as_ref();
            let target = source.map_or(id.as_str(), |s| s.policy.as_str());
            // Serialise each named answer check with admission of newer
            // work, even between an approval request and its final signature.
            // Only approval policies can require answers, so the shared
            // answer lock does not introduce a cycle of dependencies.
            if source.is_some() {
                let key = subject_lock_key(&self.producer.id, self.subject, target);
                tx.query_one(
                    "SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))",
                    &[&key],
                )
                .await?;
            }
            let row = tx
                .query_opt(
                    &request_query(
                        "producer_id=$1 AND request_id=$2 AND policy_id=$3
                    AND work_id='00000000-0000-0000-0000-000000000000' AND lifecycle='answered' AND result_erased_at IS NULL FOR SHARE",
                    ),
                    &[&self.producer.id, &proof.request_id, &target],
                )
                .await?
                .ok_or(ReviewRuntimeError::Invalid)?;
            // The predecessor row is locked FOR SHARE. A material correction
            // must lock it FOR UPDATE before linking the new request. Query in
            // a separate statement so a correction committed while this read
            // waited is visible. This applies to legacy whole-policy proofs too.
            if tx
                .query_opt(
                    "SELECT 1 FROM casework_review_successors WHERE previous_request_id=$1",
                    &[&proof.request_id],
                )
                .await?
                .is_some()
            {
                return Err(ReviewRuntimeError::Invalid);
            }
            if let Some(source) = source {
                if row.get::<_,String>("work_procedure") != source.procedure.as_str()
                    || row.get::<_,String>("work_step") != source.step.as_str()
                    || tx.query_opt(
                    "SELECT 1 FROM casework_review_requests
                     WHERE producer_id=$1 AND producer_issuer=$2 AND producer_subject=$3
                       AND source_namespace=$4 AND subject_source=$4 AND subject_type=$5 AND subject_id=$6
                       AND policy_id=$7 AND work_procedure=$8 AND work_step=$9 AND work_id='00000000-0000-0000-0000-000000000000'
                       AND CASE
                         WHEN subject_version=$10 THEN work_round>$11 OR subject_digest<>$12
                         WHEN subject_version ~ '^[1-9][0-9]{0,19}$' AND $10 ~ '^[1-9][0-9]{0,19}$'
                         THEN subject_version::numeric > $10::text::numeric
                         ELSE TRUE
                       END LIMIT 1",
                    &[&self.producer.id, &self.producer.issuer,&self.producer.subject,&self.subject.source,
                      &self.subject.subject_type, &self.subject.id,&target,&source.procedure.as_str(),
                      &source.step.as_str(),&self.subject.version,&row.get::<_,i64>("work_round"), &self.subject.digest.as_str()],
                    ).await?.is_some()
                {
                    return Err(ReviewRuntimeError::Invalid);
                }
            }
            let answer = request_from_row(&row)?;
            ensure_review_producer_access(&answer, self.producer)
                .map_err(|_concealed_answer| ReviewRuntimeError::Invalid)?;
            let policy = answer.policy.closure()?;
            let Some(ReviewContext::Submitted { snapshot: question }) = &answer.context else {
                return Err(ReviewRuntimeError::Invalid);
            };
            let interval_matches = match answer.timed_binding() {
                Some(accepted) => requirement
                    .expires_after_seconds
                    .iter()
                    .any(|s| accepted.check_duration(*s).is_ok()),
                None => source.is_some_and(|s| s.untimed),
            };
            if policy.purpose != ReviewPurpose::Answer
                || policy.identity.version != requirement.version
                || policy.identity.digest != requirement.digest
                || &answer.subject != self.subject
                || answer.initiator.as_ref() != Some(self.initiator)
                || !answer.filing_time(tx).await?.matches(self.filing_time)
                || answer.submission_digest != proof.submission_digest
                || !interval_matches
                || !self.includes(question, source.map(|s| &s.question))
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
                    .is_some_and(|facts| self.includes(facts, source.map(|s| &s.result)))
                || answer.result_available_until != Some(result.available_until)
            {
                return Err(ReviewRuntimeError::Invalid);
            }
            until = until.min(result.available_until);
        }
        Ok(until)
    }

    fn includes(
        &self,
        facts: &Value,
        mapping: Option<
            &BTreeMap<registry_platform_yaml::ExternalId, registry_platform_yaml::ExternalId>,
        >,
    ) -> bool {
        if let Some(mapping) = mapping {
            return mapping.iter().all(|(source, target)| {
                facts
                    .get(source.as_str())
                    .is_some_and(|value| self.display.get(target.as_str()) == Some(value))
            });
        }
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
    ensure_review_producer_access(record, producer)
        .map_err(|_concealed_answer| ReviewRuntimeError::Invalid)?;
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
        filing_time: record.filing_time(tx).await?,
        display,
        answers: &record.answer_references,
    }
    .verify(tx)
    .await
}
