// SPDX-License-Identifier: Apache-2.0
//! Resolve the requested submission, never the latest submission. The
//! retained submission pins the frozen effect, the resource pins the
//! revision, and BReg alone attests disposition and ask visibility.
//! Reconcile again if those reads span a transition.
use super::*;
use registry_breg_client::{
    BRegApplicationRecoveryHint as Recovery, BRegProposalApplicationMode as Mode,
    BRegProposalApplicationState as Application, BRegProposalAskState as Ask,
    BRegProposalDisposition as Disposition, BRegProposalObservation, BRegProposalState as State,
    BRegProposalSubmission,
};
use registry_flow_core::{
    proposal::{Until, Wait, PUBLIC_REASON},
    Fields,
};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Resolution {
    Pending,
    Blocked,
    HandoffRefused,
    Done(&'static str, Option<String>),
}

pub(super) fn ready(item: &BRegProposal) -> bool {
    item.state() == State::Submitted
        && item.blocked_reason().is_none()
        && item.handoff_refusal().is_none()
        && item
            .application_status()
            .is_some_and(|s| s.mode == Mode::Manual && s.state == Application::Pending)
        && item
            .link("apply")
            .and_then(|l| l.availability())
            .is_some_and(|a| a.available && a.observed_revision == item.revision())
}

pub(super) fn classify(
    wait: Wait,
    held: &Handle,
    item: &BRegProposal,
    submission: &BRegProposalSubmission,
) -> Result<Resolution> {
    use Resolution::*;
    let effect = held.effect.as_ref().ok_or(Error::Invalid)?.as_str();
    require(
        item.id() == held.id
            && item.revision() >= held.revision
            && submission.id == held.id
            && submission.submission_version == held.version
            && submission.action_id == item.action_id()
            && submission.acting_for.is_none()
            && submission.effect_digest == effect
            && item.submission_version() >= held.version,
    )?;
    if submission.current != (item.submission_version() == held.version) {
        return Err(Error::Unavailable);
    }
    let review = submission.review.as_ref().map(|r| r.state.as_str());
    let application = submission.application.as_ref();
    if !submission.current {
        // A successor's state, revision, review and application are not
        // evidence for this version. Prefer its own retained outcome.
        require(item.revision() > held.revision)?;
        return Ok(match (application, review) {
            (Some(app), _) if app.state == Application::Applied && app.application_id.is_some() => {
                Done("applied", None)
            }
            (Some(app), _) if app.state == Application::Cancelled => Done("cancelled", None),
            (Some(app), _) if app.state == Application::Rejected => Done("rejected", None),
            (_, Some("changes-requested")) => Done("changes-requested", None),
            (_, Some("rejected")) => Done("rejected", None),
            (_, Some("expired")) => Blocked,
            // Repair hints and failed handoffs describe an older round.
            // Only BReg's explicit Superseded disposition can settle it.
            _ => Done("superseded", None),
        });
    }
    require(item.effect_digest() == Some(effect))?;
    let status = item.application_status().ok_or(Error::Invalid)?;
    let app = application.ok_or(Error::Invalid)?;
    let mode = match wait.application_mode {
        ApplicationMode::Automatic => Mode::Automatic,
        ApplicationMode::Manual => Mode::Manual,
    };
    require(status.mode == mode && app.mode.is_none_or(|m| m == mode))?;
    if status.state != app.state
        || status.reason != app.reason
        || status.recovery != app.recovery
        || item.handoff_refusal() != submission.handoff_refusal()
    {
        return Err(Error::Unavailable);
    }
    match (item.state(), app.state) {
        (State::Applied, Application::Applied) => {
            let receipt = item.application().ok_or(Error::Invalid)?;
            require(
                app.application_id.as_ref() == Some(&receipt.application_id)
                    && receipt.effect_digest == effect
                    && receipt.submission_version == held.version,
            )?;
            return Ok(Done("applied", None));
        }
        (State::Cancelled, Application::Cancelled) => return Ok(Done("cancelled", None)),
        (State::Rejected, Application::Rejected) => return Ok(Done("rejected", None)),
        (
            State::Submitted,
            Application::Pending
            | Application::Applying
            | Application::AwaitingReview
            | Application::Blocked,
        ) => {}
        _ => return Err(Error::Invalid),
    }
    if submission.handoff_refusal().is_some() {
        return Ok(HandoffRefused);
    }
    match review {
        Some("changes-requested") => return Ok(Done("changes-requested", None)),
        Some("rejected") => return Ok(Done("rejected", None)),
        // A review ending or expiring is not a cancellation of a Proposal.
        Some("cancelled" | "superseded" | "expired" | "answered") => return Ok(Blocked),
        _ => {}
    }
    if app.state == Application::Blocked {
        return Ok(
            if matches!(app.recovery, Some(Recovery::Revise | Recovery::Rebase)) {
                Done("needs-resubmission", None)
            } else {
                Blocked
            },
        );
    }
    if wait.until == Until::AskOrResolution {
        let mut open = item.asks().iter().filter(|a| a.state == Ask::Open);
        if let Some(ask) = open.next() {
            require(open.next().is_none() && ask.answer.is_none())?;
            check_id(&ask.id)?;
            return Ok(Done("ask-open", Some(ask.id.clone())));
        }
    }
    if wait.allows_ready() && ready(item) && matches!(review, None | Some("approved")) {
        return Ok(Done("ready-to-apply", None));
    }
    Ok(Pending)
}

/// The locked observation pins the previously read resource revision even for
/// a historical submission. Never use a later draft to infer a prior result.
pub(super) fn check_observation(
    held: &Handle,
    item: &BRegProposal,
    proof: &BRegProposalObservation,
) -> Result<()> {
    require(
        proof.id == held.id
            && proof.id == item.id()
            && proof.action_id == item.action_id()
            && proof.action_revision == item.action_revision()
            && proof.submission_version == held.version
            && Some(proof.effect_digest.as_str())
                == held.effect.as_ref().map(ContentDigest::as_str),
    )?;
    if proof.revision != item.revision() {
        return Err(Error::Unavailable);
    }
    Ok(())
}

/// Review alone is insufficient. A current link can still be ineligible if
/// an external check is unavailable or the frozen targets have changed.
pub(super) fn reconcile(
    wait: Wait,
    candidate: Resolution,
    status: Disposition,
    ask_id: Option<&str>,
) -> Result<Resolution> {
    use Resolution::*;
    match (status, &candidate) {
        (Disposition::Blocked, HandoffRefused) => Ok(HandoffRefused),
        (Disposition::Blocked, _) => Ok(Blocked),
        (Disposition::Pending, Pending | Done("ready-to-apply" | "ask-open", _)) => Ok(Pending),
        (Disposition::OpenAsk, Pending) if wait.until != Until::AskOrResolution => Ok(Pending),
        (Disposition::OpenAsk, Done("ask-open", Some(id))) if ask_id == Some(id.as_str()) => {
            Ok(candidate)
        }
        (Disposition::ReadyToApply, Pending)
            if wait.until == Until::Settlement
                && wait.application_mode == ApplicationMode::Manual =>
        {
            Ok(Pending)
        }
        (Disposition::ReadyToApply, Done("ready-to-apply", None)) if wait.allows_ready() => {
            Ok(candidate)
        }
        (
            Disposition::NeedsResubmission,
            Blocked | Pending | Done("ready-to-apply" | "needs-resubmission", None),
        ) => Ok(Done("needs-resubmission", None)),
        (Disposition::Applied, Done("applied", None))
        | (Disposition::ChangesRequested, Done("changes-requested", None))
        | (Disposition::Cancelled, Done("cancelled", None))
        | (Disposition::Rejected, Done("rejected", None))
        | (Disposition::Superseded, Done("superseded", None)) => Ok(candidate),
        _ => Err(Error::Unavailable),
    }
}

/// The reviewer's words for the person who asked. The client accepts a decision
/// only beside the outcome it states, and only text that its owner may release.
pub(super) fn public_reason<'a>(
    outputs: &Fields,
    proof: &'a BRegProposalObservation,
) -> Option<&'a str> {
    let decision = proof.decision.as_ref()?;
    outputs.get(PUBLIC_REASON)?;
    decision.public_reason.as_deref()
}

pub(super) fn remaining(limit: u64, used: Option<usize>) -> Result<u64> {
    limit
        .checked_sub(used.ok_or(Error::Invalid)? as u64)
        .filter(|n| *n > 0)
        .ok_or(Error::Invalid)
}

impl Commands {
    pub(super) async fn observe_wait(
        &self,
        request: &Invocation,
        wait: Wait,
        held: &Handle,
        auth: &Authority,
    ) -> Result<Observation> {
        let limit = u64::from(self.config.maximum_bytes.get());
        let client = auth
            .client
            .with_maximum_response_bytes(limit)
            .map_err(|_invalid_retained_byte_limit| Error::Invalid)?;
        let retained = client
            .read_proposal_submission_by_id(
                &auth.get,
                self.config.action.as_str(),
                &held.id,
                held.version,
            )
            .await
            .map_err(breg_error)?;
        let after_retained = remaining(limit, retained.metadata.response_bytes())?;
        let current = client
            .with_maximum_response_bytes(after_retained)
            .map_err(|_invalid_current_byte_limit| Error::Invalid)?
            .get_proposal(&auth.get, &held.id)
            .await
            .map_err(breg_error)?;
        let after_current = remaining(after_retained, current.metadata.response_bytes())?;
        let item = current.value;
        self.check_owner(&item)?;
        let submission = retained.value;
        let candidate = classify(wait, held, &item, &submission)?;
        let observed = client
            .with_maximum_response_bytes(after_current)
            .map_err(|_invalid_observation_byte_limit| Error::Invalid)?
            .observe_proposal_submission(
                &auth.get,
                self.config.action.as_str(),
                &held.id,
                held.version,
            )
            .await
            .map_err(breg_error)?;
        let proof = observed.value;
        check_observation(held, &item, &proof)?;
        match reconcile(wait, candidate, proof.disposition, proof.ask_id.as_deref())? {
            Resolution::Pending => Ok(Observation::Pending),
            Resolution::Blocked => Ok(Observation::Invalid),
            Resolution::HandoffRefused => Ok(Observation::Denied),
            Resolution::Done(status, ask) => {
                let revision = if submission.current {
                    item.revision()
                } else {
                    held.revision
                };
                let mut output = json!({"status":status,"proposalId":held.id,
                    "revision":revision,"submissionVersion":held.version});
                if let Some(id) = ask {
                    output["askId"] = json!(id);
                }
                if let Some(reason) = public_reason(&self.export.outputs, &proof) {
                    output[PUBLIC_REASON] = json!(reason);
                }
                let mut evidence = json!({"effectDigest":held.effect,"current":submission.current});
                if status == "applied" {
                    evidence["applicationId"] =
                        json!(submission.application.and_then(|app| app.application_id));
                }
                self.confirm(request, output, evidence)
            }
        }
    }
}
