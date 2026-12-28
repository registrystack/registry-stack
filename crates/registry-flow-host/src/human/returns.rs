// SPDX-License-Identifier: Apache-2.0
//! A corrected filing opens one new round of the original work. The marker
//! is protected evidence. Casework independently checks the live case.
use super::*;
use registry_flow::{Predecessor, VerifiedEvent};
use registry_review_protocol::{ReviewReturnProof, ReviewReturnSnapshot};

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

/// Check the exact signed release again before sending a successor. Only
/// the proof travels to the owner, never the prior instructions or answers.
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
    if name.round > 1 {
        let (receipt, result) = terminal(&protected["returnPredecessor"])?;
        dispatch::verify_release(policy, &receipt, &result)?;
    }
    Ok(())
}
