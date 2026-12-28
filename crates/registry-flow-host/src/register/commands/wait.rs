// SPDX-License-Identifier: Apache-2.0
//! Resolve the requested submission, never the latest submission. The
//! resource and retained submission are separate authenticated reads. If a
//! change races those reads, retry observation instead of joining snapshots.
use super::*;
use registry_breg_client::{
    BRegApplicationRecoveryHint as Recovery, BRegProposalApplicationMode as Mode,
    BRegProposalApplicationState as Application, BRegProposalAskState as Ask,
    BRegProposalState as State, BRegProposalSubmission,
};
use registry_flow_core::proposal::{Until, Wait};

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
            _ if submission.handoff_refusal().is_some() => HandoffRefused,
            (Some(app), _)
                if app.state == Application::Blocked
                    && matches!(app.recovery, Some(Recovery::Revise | Recovery::Rebase)) =>
            {
                Done("needs-resubmission", None)
            }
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
            .map_err(|_| Error::Invalid)?;
        let retained = client
            .read_proposal_submission_by_id(
                &auth.get,
                self.config.action.as_str(),
                &held.id,
                held.version,
            )
            .await
            .map_err(breg_error)?;
        let remaining = limit
            .checked_sub(retained.metadata.response_bytes().ok_or(Error::Invalid)? as u64)
            .filter(|n| *n > 0)
            .ok_or(Error::Invalid)?;
        let item = client
            .with_maximum_response_bytes(remaining)
            .map_err(|_| Error::Invalid)?
            .get_proposal(&auth.get, &held.id)
            .await
            .map_err(breg_error)?
            .value;
        self.check_owner(&item)?;
        let submission = retained.value;
        match classify(wait, held, &item, &submission)? {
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
