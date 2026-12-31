// SPDX-License-Identifier: Apache-2.0
use super::call::{digest, proof, require, Issue, ACTION, REVIEW};
use super::register::{breg_error, Change, Submission};
use super::round::Round;
use super::*;
use registry_breg_client::{
    BRegActionBinding, BRegActionInvocationRequest, BRegActionMode, BRegActionReceipt,
    BRegActionTargetConditionsRequest, BRegIdempotencyKey, BRegPreparedAction, BRegProblemCode,
    BaseRegistryClientError, TransportKind,
};
use registry_review_protocol::{ContentDigest, ReviewResult, ReviewResultStatus};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Decision {
    pub round: Round,
    pub result: ReviewResult,
    pub replacement: Option<Value>,
}

pub(super) struct Command {
    pub original: Submission,
    key: BRegIdempotencyKey,
    pub inputs: Map<String, Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum Preparation {
    Action {
        scope: ContentDigest,
        action: String,
    },
    Superseded {
        scope: ContentDigest,
        evidence: Value,
    },
    Withdrawn {
        scope: ContentDigest,
        evidence: Value,
    },
}

impl PermitOwner {
    pub(super) fn command(&self, request: &Invocation, input: &Issue) -> Result<Command> {
        let original = self.submission(request, &input.application)?;
        let decision = self.decision(request, &original, &input.band, input.limits.as_ref())?;
        let round = decision.round;
        let result = decision.result;
        require(
            result.status == ReviewResultStatus::Approved
                && result.outcome.as_deref() == Some("approved")
                && input.approval == result.result_id.to_string()
                && result.public_reason.is_none()
                && result.result.is_none(),
        )?;

        let key = BRegIdempotencyKey::parse(&request.operation_key)
            .map_err(|registry_breg_client::BRegIdempotencyKeyError| Error::Invalid)?;
        let mut inputs = Map::from_iter([
            ("applicationId".into(), json!(original.subject.id)),
            ("band".into(), json!(input.band)),
            ("approvalRequestId".into(), json!(result.request_id)),
            ("approvalResultId".into(), json!(result.result_id)),
            (
                "approvalSubmission".into(),
                Value::String(serde_json::to_string(&round.submission)?),
            ),
        ]);
        if let Some(limits) = &input.limits {
            require(
                original
                    .attendance
                    .is_some_and(|count| count <= limits.capacity),
            )?;
            inputs.extend(serde_json::from_value::<Map<String, Value>>(
                serde_json::to_value(limits)?,
            )?);
        }
        Ok(Command {
            original,
            key,
            inputs,
        })
    }

    pub(super) fn decision(
        &self,
        request: &Invocation,
        original: &Submission,
        band: &str,
        limits: Option<&super::limits::Limits>,
    ) -> Result<Decision> {
        let (step, prior) = proof(request, REVIEW)?;
        let decision: Decision = serde_json::from_value(prior["evidence"].clone())?;
        let round = &decision.round;
        round.check(&self.config)?;
        round.check_result(&decision.result)?;
        require(
            decision.replacement.is_none()
                && round.correlation.is_none()
                && round.scope == self.scope(request, step)?
                && prior["acceptance"] == serde_json::to_value(round.acceptance()?)?
                && (original.attendance.is_none() || round.receipt.due_at.is_none())
                && round.submission.request()
                    == &self.create_request(
                        request,
                        original,
                        band,
                        &round.submission.request().requester_reference,
                        limits,
                    )?,
        )?;
        Ok(decision)
    }

    pub(super) async fn action_binding(&self) -> Result<BRegActionBinding> {
        let c = &self.config;
        let metadata = self
            .issue
            .registry_contract(Some(&c.issue_profile))
            .await
            .map_err(breg_error)?
            .value;
        let action = metadata
            .select_action(ACTION, &c.issue_profile)
            .map_err(crate::no_register_grant)?;
        let effects = action.result_effects();
        if metadata.registry_identifier() != c.source
            || action.mode() != BRegActionMode::Immediate
            || action.is_handler()
            || action.target_conditions_path().is_none()
            || action.required_condition_keys().len() != 1
            || !action.required_condition_keys().contains("applicationId")
            || !action
                .reference_inputs()
                .iter()
                .any(|r| r.api_name() == "applicationId" && r.target_record_type() == c.record_type)
            || effects.get("application") != Some(&c.record_type)
            || effects.get("permit").map(String::as_str) != Some("permit")
            || effects.len() != 2
        {
            return Err(Error::Denied);
        }
        Ok(action)
    }

    fn reservation_scope(&self, request: &Invocation) -> Result<ContentDigest> {
        digest(&json!({"origin":self.scope(request, &request.step)?,
            "destination":request.destination,"audience":request.audience,
            "key":request.operation_key,"call":request.call}))
    }

    pub(super) async fn prepare_action(
        &self,
        request: &Invocation,
        input: &Issue,
    ) -> Result<Value> {
        require(request.protected.get("prepared").is_none())?;
        let command = self.command(request, input)?;
        let scope = self.reservation_scope(request)?;
        let action = self.action_binding().await?;
        BRegActionInvocationRequest::validate_inputs(&action, &command.inputs)
            .map_err(crate::invalid_action)?;
        let target = BRegActionTargetConditionsRequest::new(
            &action,
            Map::from_iter([("applicationId".into(), json!(command.original.subject.id))]),
        )
        .map_err(crate::invalid_action)?;
        let conditions = self.issue.action_target_conditions(&action, &target).await;
        // The condition is opaque. Read *after* obtaining it. A monotonic
        // revision still equal to the one reviewed proves no replacement won
        // before the condition was frozen. A later change fails BReg's CAS.
        if let Some(change) = self.change(request, &command.original).await? {
            return Ok(serde_json::to_value(match change {
                Change::Superseded(evidence) => Preparation::Superseded { scope, evidence },
                Change::Withdrawn(evidence) => Preparation::Withdrawn { scope, evidence },
            })?);
        }
        let conditions = conditions.map_err(breg_error)?.value;
        let invocation =
            BRegActionInvocationRequest::new(&action, command.inputs, Some(&conditions))
                .map_err(crate::invalid_action)?;
        let prepared = self
            .issue
            .prepare_action(&action, &invocation, &command.key)
            .map_err(breg_error)?;
        // JSONB can reorder object keys. Preserve the client's exact bytes
        // inside a string, without parsing or reconstructing the condition.
        let action = std::str::from_utf8(prepared.as_bytes())
            .map_err(|_non_utf8_action| Error::Invalid)?
            .to_owned();
        Ok(serde_json::to_value(Preparation::Action { scope, action })?)
    }

    pub(super) async fn observe_action(
        &self,
        request: &Invocation,
        input: &Issue,
        mode: Mode,
    ) -> Result<Observation> {
        let command = self.command(request, input)?;
        let reservation: Preparation =
            serde_json::from_value(request.protected["prepared"].clone())?;
        let expected = self.reservation_scope(request)?;
        let withdrawn = matches!(&reservation, Preparation::Withdrawn { .. });
        let prepared = match reservation {
            Preparation::Superseded { scope, evidence }
            | Preparation::Withdrawn { scope, evidence } => {
                require(
                    scope == expected
                        && evidence["recordId"] == command.original.subject.id
                        && evidence["reviewedRevision"] == command.original.input()?.revision,
                )?;
                self.action_binding().await?;
                let change = self
                    .change(request, &command.original)
                    .await?
                    .ok_or(Error::Invalid)?;
                require(match &change {
                    Change::Superseded(_) => !withdrawn,
                    Change::Withdrawn(current) => withdrawn && *current == evidence,
                })?;
                return Ok(change.confirmed());
            }
            Preparation::Action { scope, action } => {
                require(scope == expected)?;
                BRegPreparedAction::from_slice(action.as_bytes())
                    .map_err(|_invalid_prepared_action| Error::Invalid)?
            }
        };
        let action = match self.action_binding().await {
            Err(Error::Unavailable) if mode == Mode::Dispatch => {
                return Ok(Observation::NotDispatched)
            }
            Err(Error::Unavailable) => return Ok(Observation::Pending),
            other => other?,
        };
        // Require the exact original registry and Action, including on lookup.
        let recovered = self
            .issue
            .recover_action(&action, &prepared, &command.inputs, &command.key)
            .map_err(|_unverified_action_replay| Error::Invalid)?;
        let response = match mode {
            Mode::Dispatch => {
                self.issue
                    .invoke_action(&action, &recovered, &command.key)
                    .await
            }
            Mode::Lookup => {
                self.issue
                    .lookup_action_receipt(&action, &prepared, &command.inputs, &command.key)
                    .await
            }
            Mode::Close | Mode::ResumeUpload => return Err(Error::Invalid),
        };
        match response {
            Ok(answer) => {
                let observation = confirmed(&self.config, &command.original, answer.value)?;
                if self.with_attendance() {
                    self.read_creation(request, &command, observation).await
                } else {
                    Ok(observation)
                }
            }
            Err(error)
                if matches!(
                    error.problem_code(),
                    Some(BRegProblemCode::PreconditionFailed | BRegProblemCode::MutationConflict)
                ) =>
            {
                // Receipt absence or a failed condition alone is insufficient.
                // A verified, newer submission rules out an earlier commit
                // under the owner's atomic state transition.
                if let Some(change) = self.change(request, &command.original).await? {
                    return Ok(change.confirmed());
                }
                Ok(failure(&error, mode))
            }
            Err(error) => Ok(failure(&error, mode)),
        }
    }
}

fn confirmed(
    c: &PermitInstallation,
    original: &Submission,
    receipt: BRegActionReceipt,
) -> Result<Observation> {
    let application = receipt.results().get("application").ok_or(Error::Invalid)?;
    let permit = receipt.results().get("permit").ok_or(Error::Invalid)?;
    require(
        receipt.action_identifier() == ACTION
            && receipt.acting_for().is_none()
            && !receipt.application_identifier().is_nil()
            && receipt.results().len() == 2
            && application.record_type_identifier() == c.record_type
            && application.record_identifier().to_string() == original.subject.id
            && application.revision() == original.input()?.revision + 1
            && permit.record_type_identifier() == "permit"
            && !permit.record_identifier().is_nil()
            && permit.revision() == 1,
    )?;
    Ok(Observation::Confirmed {
        output: json!({"status":"committed","permit":permit.record_identifier()}),
        evidence: serde_json::to_value(receipt)?,
        completed_at: None,
    })
}

pub(crate) fn failure(error: &BaseRegistryClientError, mode: Mode) -> Observation {
    // A limit asks to wait, and says nothing about an earlier send.
    let open = crate::register::foreign(error) || error.status() == Some(429);
    // The client gets its token and its connection before it sends anything.
    let connect = match error {
        BaseRegistryClientError::Token(missing) => {
            if crate::no_token(*missing) == Error::Denied {
                return Observation::Denied;
            }
            true
        }
        BaseRegistryClientError::Transport { kind } => *kind == TransportKind::Connect,
        _ => false,
    };
    if matches!(error.status(), Some(401 | 403)) && !open {
        return Observation::Denied;
    }
    if mode == Mode::Lookup
        && (error.is_outcome_unknown()
            || open
            || connect
            || error.problem_code() == Some(BRegProblemCode::MutationConflict))
    {
        return Observation::Pending;
    }
    if connect {
        return Observation::NotDispatched;
    }
    if error.is_outcome_unknown() || open {
        return Observation::Unknown;
    }
    Observation::Invalid
}
