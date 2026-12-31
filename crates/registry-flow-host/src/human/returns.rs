// SPDX-License-Identifier: Apache-2.0
//! A corrected filing opens one new round of the original work. The marker
//! is protected evidence. Casework independently checks the live case.
use super::*;
use chrono::{DateTime, Utc};
use registry_flow::{Predecessor, VerifiedEvent};
use registry_review_protocol::{ReviewReturnProof, ReviewReturnSnapshot};
use uuid::Uuid;

impl Config {
    pub(crate) fn preflight_problem(
        &self,
        operation: &str,
    ) -> Option<registry_platform_yaml::Diagnostic> {
        let (alias, name) = operation.split_once('.')?;
        let path = format!("/providers/{alias}/operations/{name}");
        if self.subject.is_none() {
            return Some(registry_platform_yaml::Diagnostic::error(
                "flow.review.case-unavailable",
                path,
                "The host could not verify that the office takes a case that names nobody who asked.",
                "Ask Casework whether a stage of this policy has excludeInitiator: true. Remove it there, or read a filed record first and name the person who filed it. If no stage has it, compare the outcomes, results and public reasons of the policy with the contract of this operation, and ask Casework to check the policy version, the producer's access to this policy and its retention.",
            ));
        }
        self.formal_return().then(|| registry_platform_yaml::Diagnostic::error(
            "flow.review.return-unavailable",
            path,
            "The host could not verify the formal return binding.",
            "Ask Casework to check the pinned return policy, producer access and receipt and result retention against this operation's evidence window.",
        ))
    }
}

// Only this office can resolve the stored acceptance. Neither this pointer
// nor a matching local fingerprint can authorize another round.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PredecessorProof {
    operation_key: String,
    requester_reference: String,
    work_id: Uuid,
    work: ReviewWork,
    initiator_digest: ContentDigest,
    first_submitted_at: DateTime<Utc>,
    pub(super) receipt: ReviewAcceptance,
    result_id: Uuid,
    result_digest: ContentDigest,
    available_until: DateTime<Utc>,
}

impl PredecessorProof {
    fn matches(
        &self,
        config: &Config,
        work: &ReviewWorkSubmission,
        key: &str,
        previous: &ReviewReturnProof,
    ) -> Result<()> {
        let next = &work.request;
        let name = next.work.as_ref().ok_or(Error::Invalid)?;
        let accepted = &self.receipt.accepted;
        self.receipt.check().map_err(crate::invalid_review)?;
        match (work.expires_after_seconds, self.receipt.timed_binding()) {
            (Some(seconds), Some(timed)) => timed
                .check_duration(seconds)
                .map_err(crate::invalid_review)?,
            (None, None) => (),
            _ => return Err(Error::Invalid),
        }
        require(
            !self.operation_key.is_empty()
                && self.operation_key != key
                && (self.work.round == 1) == (self.operation_key == self.requester_reference)
                && self.work_id == work.work_id
                && !self.work.step.is_empty()
                && self.work.procedure == name.procedure
                && self.work.round.checked_add(1) == Some(name.round)
                && self.requester_reference == next.requester_reference
                && Some(self.first_submitted_at) == next.first_submitted_at
                && self.initiator_digest == digest(next.initiator.as_ref().ok_or(Error::Invalid)?)?
                && accepted.policy == config.binding()?
                && accepted.request_id == previous.request_id
                && accepted.subject == previous.subject
                && accepted.submission_digest == previous.submission_digest
                && self.result_id == previous.result_id,
        )
    }

    pub(super) fn release<S: Copy + Serialize + Into<TimedReviewResultStatus>>(
        &self,
        config: &Config,
        policy: &ReviewPolicyClosure,
        result: &ReviewResult<S>,
        now: DateTime<Utc>,
    ) -> Result<()> {
        dispatch::verify_release(policy, &self.receipt, result)?;
        require(
            result.result_id == self.result_id
                && result.status.into() == ReviewResultStatus::ChangesRequested
                && result.available_until == self.available_until
                && now < self.available_until
                && digest(result)? == self.result_digest,
        )?;
        config.project(result, &registry_flow_core::Fields::new())?;
        Ok(())
    }
}

pub(super) fn identity(
    work: &ReviewWorkSubmission,
    proof: &Value,
    key: &str,
) -> Result<ReviewReturnSnapshot> {
    let request = &work.request;
    let name = request.work.as_ref().ok_or(Error::Invalid)?;
    let snapshot = ReviewReturnSnapshot::read(request).map_err(crate::invalid_review)?;
    require(
        !key.is_empty()
            && !work.work_id.is_nil()
            && proof["workId"] == json!(work.work_id)
            && proof["procedure"] == name.procedure
            && proof["occurrence"]["step"] == name.step
            && proof["round"] == name.round
            && proof["returnReview"] == json!(snapshot.return_review)
            && proof["requesterReference"] == request.requester_reference
            && (name.round == 1) == (key == request.requester_reference)
            && request
                .first_submitted_at
                .is_some_and(|at| at.timestamp_subsec_nanos().is_multiple_of(1000)),
    )?;
    Ok(snapshot)
}

pub(super) fn bind(
    config: &Config,
    work: &mut ReviewWorkSubmission,
    proof: &Value,
    evidence: &Value,
    key: &str,
) -> Result<()> {
    let request = &mut work.request;
    request.requester_reference = serde_json::from_value(proof["requesterReference"].clone())?;
    request.work.as_mut().ok_or(Error::Invalid)?.round =
        serde_json::from_value(proof["round"].clone())?;
    let ReviewContext::Submitted { snapshot } = &mut request.context else {
        return Err(Error::Invalid);
    };
    *snapshot = json!(ReviewReturnSnapshot {
        display: snapshot.take(),
        return_review: serde_json::from_value(proof["returnReview"].clone())?,
    });
    let snapshot = identity(work, proof, key)?;
    let event: VerifiedEvent = serde_json::from_value(proof["producer"].clone())?;
    let subject = &work.request.subject;
    let facts = &evidence["facts"];
    let revision = evidence["revision"].as_u64().ok_or(Error::Invalid)?;
    require(
        evidence.get("proposalId").is_none()
            && evidence["filingDigest"]
                .as_str()
                .is_some_and(|d| ContentDigest::parse(d).is_ok())
            && subject.digest == crate::register::subject_digest(&subject.id, revision, facts)?
            && event.action_id.is_none()
            && event.object_type == subject.subject_type
            && u64::try_from(event.revision).ok() == Some(revision)
            && snapshot.display.as_object().is_some_and(|fields| {
                fields
                    .iter()
                    .all(|(name, value)| facts.get(name) == Some(value))
            }),
    )?;
    match (
        event.predecessor,
        &snapshot.return_review.previous,
        proof.get("returnPredecessor"),
    ) {
        (Predecessor::FirstSubmission, None, None) => Ok(()),
        (Predecessor::Revision(revision), Some(previous), Some(prior))
            if previous.subject.version == revision.to_string() =>
        {
            successor(config, work, key, previous, prior)
        }
        _ => Err(Error::Invalid),
    }
}

fn terminal(prior: &Value) -> Result<(ReviewAcceptance, ReviewResult<TimedReviewResultStatus>)> {
    Ok((
        serde_json::from_value(prior["acceptance"]["binding"]["receipt"].clone())?,
        serde_json::from_value(prior["evidence"]["result"].clone())?,
    ))
}

fn successor(
    config: &Config,
    work: &ReviewWorkSubmission,
    key: &str,
    previous: &ReviewReturnProof,
    prior: &Value,
) -> Result<()> {
    if prior.get("receipt").is_some() {
        let lookup: PredecessorProof = serde_json::from_value(prior.clone())?;
        return lookup.matches(config, work, key, previous);
    }
    // Already frozen invocations still bind the full legacy submission.
    let body = Body::prior(prior)?;
    let Body::Work(old) = &body else {
        return Err(Error::Invalid);
    };
    let (receipt, result) = terminal(prior)?;
    body.check(config, &receipt)?;
    check_result(&receipt, &result)?;
    let before = old.request.work.as_ref().ok_or(Error::Invalid)?;
    let after = work.request.work.as_ref().ok_or(Error::Invalid)?;
    require(
        prior.get("returnReview").is_some()
            && prior["operationKey"] != key
            && old.work_id == work.work_id
            && before.procedure == after.procedure
            && before.round.checked_add(1) == Some(after.round)
            && old.expires_after_seconds == work.expires_after_seconds
            && old.request.requester_reference == work.request.requester_reference
            && old.request.initiator == work.request.initiator
            && old.request.first_submitted_at == work.request.first_submitted_at
            && result.status == ReviewResultStatus::ChangesRequested
            && result.request_id == previous.request_id
            && result.result_id == previous.result_id
            && result.submission_digest == previous.submission_digest
            && result.subject == previous.subject,
    )?;
    // Changes requested releases only the signed outcome. There are no
    // reviewer fields to grant or forward into a successor request.
    config.project(&result, &registry_flow_core::Fields::new())?;
    Ok(())
}

/// Check the display and any legacy inline evidence. A protected lookup
/// is resolved separately before a fresh dispatch, never to recover a send.
pub(super) fn validate(policy: &ReviewPolicyClosure, body: &Body, protected: &Value) -> Result<()> {
    let request = body.request();
    let name = request.work.as_ref().ok_or(Error::Invalid)?;
    let office = policy.office_controls().ok_or(Error::Invalid)?;
    let rules = office.formal_return.ok_or(Error::Invalid)?;
    let snapshot = ReviewReturnSnapshot::read(request).map_err(crate::invalid_review)?;
    policy
        .validate_display(&snapshot.display)
        .map_err(|_display_outside_policy| Error::Invalid)?;
    require(
        office.procedure.as_str() == name.procedure
            && (name.round > 1 || office.step.as_str() == name.step)
            && snapshot
                .display
                .get(rules.replacement_field.as_str())
                .is_none()
            && rules
                .codes
                .values()
                .all(|rule| snapshot.display.get(rule.input.as_str()).is_some()),
    )?;
    if name.round > 1 && protected["returnPredecessor"].get("receipt").is_none() {
        let (receipt, result) = terminal(&protected["returnPredecessor"])?;
        dispatch::verify_release(policy, &receipt, &result)?;
    }
    Ok(())
}
