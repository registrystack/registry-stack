// SPDX-License-Identifier: Apache-2.0
//! Bind a checked returned finding to its original office work. The
//! office independently checks the exact set and owns the decision.

use super::*;
use registry_flow_core::{
    export::{AnswerRole, Cardinality},
    Index,
};
use registry_review_protocol::{
    ReviewAnswerProof, ReviewBoundAnswer, ReviewGroupSnapshot, ReviewGroupWork, ReviewRoleAnswers,
};

pub(super) enum Group {
    Question {
        decision_policy: PolicyBinding,
        role: String,
    },
    Decision(Index<AnswerRole>),
}

impl Group {
    pub(super) fn selected(ctx: &Context<'_>) -> Result<Option<Self>> {
        if let Some(roles) = ctx
            .operation
            .native
            .as_ref()
            .and_then(|n| n.answer_roles.as_ref())
        {
            return Ok(Some(Self::Decision(roles.clone())));
        }
        if ctx.operation.activity != Activity::AskAnOffice || ctx.plan.composition.is_none() {
            return Ok(None);
        }
        let mut selected = None;
        for parent in ctx.plan.processes.values() {
            for step in parent.steps.values().filter(|s| !s.source_names.is_empty()) {
                let op = ctx.plan.operation(step).ok_or(Error::Incompatible)?;
                let native = op.native.as_ref().ok_or(Error::Incompatible)?;
                for (role, rule) in native.answer_roles.as_ref().ok_or(Error::Incompatible)? {
                    if rule.procedure.as_str() != ctx.process.id
                        || rule.step.as_str() != ctx.step.id
                    {
                        continue;
                    }
                    // The checker has followed this exact role through every
                    // return and compared the producing procedure, step, alias
                    // and policy pin. Never choose between competing consumers.
                    let decision_policy = PolicyBinding {
                        id: step
                            .settings
                            .get("policy")
                            .ok_or(Error::Incompatible)?
                            .clone(),
                        version: step
                            .settings
                            .get("version")
                            .ok_or(Error::Incompatible)?
                            .clone(),
                        digest: ContentDigest::parse(native.revision.as_str())
                            .map_err(|_| Error::Incompatible)?,
                    };
                    if let Some(Self::Question {
                        decision_policy: ref old,
                        role: ref name,
                    }) = selected
                    {
                        if old != &decision_policy || name != role {
                            return Err(Error::Incompatible);
                        }
                    } else {
                        selected = Some(Self::Question {
                            decision_policy,
                            role: role.clone(),
                        });
                    }
                }
            }
        }
        Ok(selected)
    }

    pub(super) fn bind(&self, mut body: Body, cfg: &Config, protected: &Value) -> Result<Body> {
        let Body::Work(work) = &mut body else {
            return Err(Error::Invalid);
        };
        let (decision_policy, action) = match self {
            Self::Question {
                decision_policy,
                role,
            } => (
                decision_policy.clone(),
                ReviewGroupWork::Answer {
                    role: role.clone(),
                    item: None,
                    previous: None,
                },
            ),
            Self::Decision(roles) => {
                let policy = cfg.binding()?;
                let supplied = protected["findings"].as_object().ok_or(Error::Invalid)?;
                require(supplied.len() == roles.len())?;
                let mut answers = BTreeMap::new();
                for (role, rule) in roles {
                    let [prior] = supplied
                        .get(role)
                        .and_then(Value::as_array)
                        .ok_or(Error::Invalid)?
                        .as_slice()
                    else {
                        return Err(Error::Invalid);
                    };
                    require(rule.cardinality == Cardinality::One)?;
                    let proof = answer_proof(prior, role, rule, cfg, &policy, work)?;
                    answers.insert(
                        role.clone(),
                        ReviewRoleAnswers {
                            relationship: None,
                            entries: vec![ReviewBoundAnswer { item: None, proof }],
                        },
                    );
                }
                (policy, ReviewGroupWork::Decision { answers })
            }
        };
        let ReviewContext::Submitted { snapshot } = &mut work.request.context else {
            return Err(Error::Invalid);
        };
        let context = ReviewGroupSnapshot {
            display: snapshot.take(),
            decision_policy,
            work: action,
        };
        *snapshot = serde_json::to_value(context)?;
        ReviewGroupSnapshot::read(snapshot).map_err(|_| Error::Invalid)?;
        body.digest(cfg)?;
        Ok(body)
    }
}

fn answer_proof(
    prior: &Value,
    role: &str,
    rule: &AnswerRole,
    cfg: &Config,
    policy: &PolicyBinding,
    decision: &ReviewWorkSubmission,
) -> Result<ReviewAnswerProof> {
    let body = Body::prior(prior)?;
    let Body::Work(answer) = &body else {
        return Err(Error::Invalid);
    };
    let request = &answer.request;
    let ReviewContext::Submitted { snapshot } = &request.context else {
        return Err(Error::Invalid);
    };
    let context = ReviewGroupSnapshot::read(snapshot).map_err(|_| Error::Invalid)?;
    let ReviewGroupWork::Answer {
        role: name,
        item: None,
        previous: None,
    } = context.work
    else {
        return Err(Error::Invalid);
    };
    let receipt: ReviewAcceptance =
        serde_json::from_value(prior["acceptance"]["binding"]["receipt"].clone())?;
    let result: ReviewResult<TimedReviewResultStatus> =
        serde_json::from_value(prior["evidence"]["result"].clone())?;
    let accepted = &receipt.accepted;
    body.check_time(&receipt)?;
    check_result(&receipt, &result)?;
    require(
        name == role
            && context.decision_policy == *policy
            && answer.work_id != decision.work_id
            && request.work.as_ref().is_some_and(|w| {
                w.procedure == rule.procedure.as_str() && w.step == rule.step.as_str()
            })
            && request.subject == decision.request.subject
            && accepted.subject == request.subject
            && request.initiator == decision.request.initiator
            && request.first_submitted_at == decision.request.first_submitted_at
            && request.policy == accepted.policy.clone().into()
            && json!(accepted.policy) == json!(rule.policy)
            && accepted.submission_digest == body.digest(cfg)?
            && result.status == ReviewResultStatus::Answered
            && result
                .outcome
                .as_ref()
                .is_some_and(|o| rule.outcomes.iter().any(|allowed| allowed.as_str() == o)),
    )?;
    Ok(ReviewAnswerProof {
        work_id: answer.work_id,
        round: 1,
        request_id: result.request_id,
        result_id: result.result_id,
        submission_digest: result.submission_digest,
    })
}
