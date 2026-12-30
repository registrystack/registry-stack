// SPDX-License-Identifier: Apache-2.0
//! Deliver the public release of one verified formal return. The office
//! already checked the wording and codes against this exact policy revision.
use super::*;
use crate::human::{check_result, Body};
use registry_flow::{Predecessor, VerifiedEvent};
use registry_flow_core::{Method, Protection, Settlement};
use registry_review_protocol::{
    ContentDigest, PolicyBinding as ReviewPolicy, ReviewAcceptance, ReviewCorrections,
    ReviewResult, ReviewResultStatus,
};

#[cfg(test)]
mod tests;

pub(super) struct Correction {
    filing: Source,
    decision: Source,
    initiator: String,
    policy: ReviewPolicy,
}

impl Correction {
    pub(super) fn new(ctx: &Context<'_>) -> Result<Self> {
        let op = ctx.operation;
        let filing = Source::new(
            ctx,
            &op.origins["application"].group,
            &[Activity::ReadRecord],
        )?;
        let decision = Source::new(
            ctx,
            &op.origins["reason"].group,
            &[Activity::RequestDecision],
        )?;
        let review = &ctx.process.steps[&decision.step];
        let office = ctx.plan.operation(review).ok_or(Error::Incompatible)?;
        let pin = office.native.as_ref().ok_or(Error::Incompatible)?;
        let (from, field) = review
            .initiator_source()
            .and_then(|path| ctx.process.direct_source(path))
            .and_then(|path| path.split_once('.'))
            .ok_or(Error::Incompatible)?;
        require(
            ctx.plan.composition.is_some()
                && ctx.process.steps[&ctx.process.start].kind == registry_flow_core::Kind::Event
                && from == filing.step
                && office.recovery.settlement == Some(Settlement::ByKey)
                && office.outputs.get("publicReason").is_some_and(|f| {
                    f.kind == Type::String
                        && f.basis == Basis::Confirmed
                        && !f.optional
                        && f.on.len() == 1
                        && f.on[0].as_str() == "changes-requested"
                })
                && ctx.step.roles.len() == 2
                && pin.answer_roles.is_none(),
        )?;
        let policy = ReviewPolicy {
            id: review
                .settings
                .get("policy")
                .ok_or(Error::Incompatible)?
                .clone(),
            version: review
                .settings
                .get("version")
                .ok_or(Error::Incompatible)?
                .clone(),
            digest: ContentDigest::parse(pin.revision.as_str())
                .map_err(|_invalid_policy_digest| Error::Incompatible)?,
        };
        policy
            .check()
            .map_err(|_invalid_policy_pin| Error::Incompatible)?;
        Ok(Self {
            filing,
            decision,
            initiator: field.into(),
            policy,
        })
    }

    pub(super) fn project(&self, r: &Invocation, target: &directory::Entry) -> Result<Value> {
        let prior = self.decision.entry(r)?;
        let read = self.filing.entry(r)?;
        let body = Body::prior(prior)?;
        let receipt: ReviewAcceptance =
            serde_json::from_value(prior["acceptance"]["binding"]["receipt"].clone())?;
        let result: ReviewResult = serde_json::from_value(prior["evidence"]["result"].clone())?;
        body.check_time(&receipt)?;
        check_result(&receipt, &result)?;
        let request = body.request();
        let applicant = request.initiator.as_ref().ok_or(Error::Invalid)?;
        let event: VerifiedEvent = serde_json::from_value(r.protected["producer"].clone())?;
        let revision = u64::try_from(event.revision).map_err(|_| Error::Invalid)?;
        let filing = &read["evidence"];
        let subject = &result.subject;
        // The signed event reference is opaque. The record owner binds the
        // actual ID and filing fields, including the first submission time.
        require(
            prior.get("returnReview").is_some()
                && prior["procedure"] == r.protected["process"]
                && prior["occurrence"]["run"] == json!(r.run)
                && read["occurrence"]["run"] == json!(r.run)
                && request.policy == self.policy.clone().into()
                && result.policy == self.policy
                && result.status == ReviewResultStatus::ChangesRequested
                && prior["output"]["status"] == "changes-requested"
                && result.subject == request.subject
                && event.action_id.is_none()
                && event.object_type == subject.subject_type
                && subject.version == revision.to_string()
                && subject.id == text(&r.call["values"], "application")?
                && filing["recordId"] == subject.id
                && filing["recordType"] == subject.subject_type
                && filing["revision"] == revision
                && filing["source"] == subject.source
                && filing["identity"] == self.filing.fields["application"]
                && subject.digest
                    == crate::register::subject_digest(&subject.id, revision, &filing["facts"])?
                && filing["submission"]
                    == json!({"subject":subject,"initiator":applicant,
                "firstSubmittedAt":request.first_submitted_at})
                && read["output"][&self.initiator] == digest(applicant)?
                && target.recipient.as_str() == applicant.subject
                && target.document.is_none(),
        )?;
        match event.predecessor {
            Predecessor::FirstSubmission if prior["returnReview"].get("previous").is_none() => {}
            Predecessor::Revision(n)
                if prior["returnReview"]["previous"]["subject"]["version"].as_str()
                    == Some(n.to_string().as_str()) => {}
            _ => return Err(Error::Denied),
        }
        let reason = result.public_reason.as_deref().ok_or(Error::Invalid)?;
        require(r.call["values"]["reason"] == reason)?;
        let corrections = ReviewCorrections::read(result.result.as_ref().ok_or(Error::Invalid)?)
            .map_err(crate::invalid_review)?;
        let mut words = vec![reason];
        for item in &corrections.corrections {
            words.push(item.instruction.as_str());
            words.extend(item.example.as_deref());
        }
        Ok(json!({"instructions":words.join(" ")}))
    }
}

/// Pure shared target/installation check for the by-key SMS profile.
/// Other delivery channels keep their existing settlement contracts.
/// Delivery may expose only the office's released correction or the
/// revision of the exact applied submission. Neither is a project assertion.
pub(super) enum Notice {
    Correction(Box<Correction>),
    Applied(Source),
}

impl Notice {
    pub(super) fn new(ctx: &Context<'_>) -> Result<Self> {
        if ctx.operation.purpose.as_str() == "correction" {
            return Ok(Self::Correction(Box::new(Correction::new(ctx)?)));
        }
        let source = Source::new(
            ctx,
            &ctx.operation.origins["application"].group,
            &[Activity::AwaitProposal],
        )?;
        let wait = ctx
            .plan
            .operation(&ctx.process.steps[&source.step])
            .ok_or(Error::Incompatible)?;
        require(
            ctx.plan.composition.is_some()
                && wait.purpose == ctx.operation.purpose
                && wait.wait.as_ref().is_some_and(|wait| {
                    wait.until == registry_flow_core::proposal::Until::Settlement
                }),
        )?;
        Ok(Self::Applied(source))
    }

    pub(super) fn project(&self, r: &Invocation, target: &directory::Entry) -> Result<Value> {
        let source = match self {
            Self::Correction(c) => return c.project(r, target),
            Self::Applied(s) => s,
        };
        let prior = source.entry(r)?;
        let output = &prior["output"];
        let proof = &prior["evidence"];
        let event = &r.protected["producer"];
        require(
            output["status"] == "applied"
                && proof["projectionDigest"] == digest(output)?
                && proof["bindingRevision"] == r.binding_revision
                && proof["operationKey"] == prior["operationKey"]
                && Digest::new(text(proof, "operationKey")?).is_ok()
                && proof["operationKey"] != r.operation_key
                && ["proposalId", "revision", "submissionVersion"]
                    .iter()
                    .all(|k| !output[*k].is_null() && output[*k] == proof[*k])
                && event["objectType"] == "proposal"
                && event["reference"] == format!("/v1/proposals/{}", text(output, "proposalId")?)
                && event["submissionVersion"] == output["submissionVersion"]
                && event["actionId"] == proof["action"]
                && event["actionRevision"] == proof["actionRevision"]
                && event["effectDigest"] == proof["effectDigest"]
                && Digest::new(text(proof, "effectDigest")?).is_ok(),
        )?;
        Ok(json!({"revision":output["revision"]}))
    }
}

pub(crate) fn check_message(config: &Config, op: &Operation) -> Result<()> {
    let Config::Message {
        transport: Channel::SmsReports,
        data,
        access: None,
        ..
    } = config
    else {
        return Err(Error::Incompatible);
    };
    let data = install::named(op, data)?;
    let origin = |name: &str| {
        op.origins
            .get(name)
            .filter(|o| o.provider.is_some() && o.operation.is_some())
            .ok_or(Error::Incompatible)
    };
    let filing = origin("application")?;
    require(
        op.activity == Activity::SendMessage
            && op
                .settings
                .get("selector")
                .is_some_and(|s| s == op.recipient.as_str())
            && op
                .settings
                .get("evidence")
                .is_some_and(|s| s == "delivered")
            && op.recovery.settlement == Some(Settlement::ByKey)
            && op.recovery.method == Method::Lookup
            && op.recovery.protection == Protection::None
            && op.recovery.maximum_attempts.get() == 1
            && data.len() == 1
            && op.requires.is_empty()
            && op.origins.len() == 2
            && op.inputs.len() == 2,
    )?;
    let value = if op.purpose.as_str() == "correction" {
        let release = origin("reason")?;
        require(
            op.recipient.as_str() == "initiator"
                && data.iter().all(|(template, source)| {
                    template.as_str() == "instructions" && source.as_str() == "reason"
                })
                && release.field == "publicReason"
                && release.group != filing.group,
        )?;
        ("reason", Type::String)
    } else {
        let revision = origin("revision")?;
        require(
            filing.field == "proposalId"
                && revision.field == "revision"
                && revision.group == filing.group
                && revision.provider == filing.provider
                && revision.operation == filing.operation
                && revision.settings == filing.settings
                && data.iter().all(|(template, source)| {
                    template.as_str() == "revision" && source.as_str() == "revision"
                }),
        )?;
        ("revision", Type::Integer)
    };
    require(
        [("application", Type::Reference), value]
            .iter()
            .all(|(k, ty)| {
                op.inputs.get(*k).is_some_and(|v| {
                    v.kind == *ty && v.basis == Basis::Confirmed && !v.optional && !v.constant
                })
            }),
    )
}
