// SPDX-License-Identifier: Apache-2.0
//! Project the worker's protected history for one checked owner call. Never
//! rewrite the persisted request or let an adapter select by completion order.

use registry_flow::{Error, Invocation, Result};
use registry_flow_core::{Call, Kind, Occurrence, Plan, Process, Step};
use registry_review_protocol::ReviewAcceptance;
use serde_json::Value;

mod occurrence;
pub(crate) use occurrence::check_dependency;

/// A producer may be outside the consumer's round. Bind the receipt to
/// the exact visit selected for this role by the checked process.
pub(crate) fn role_occurrence(request: &Invocation, role: &str, step: &str) -> Result<Occurrence> {
    let protected = &request.protected;
    let source: Occurrence =
        serde_json::from_value(protected["steps"][step]["occurrence"].clone())?;
    let key = source.key().map_err(|_invalid_visit| Error::Invalid)?;
    if source.run != request.run.to_string()
        || source.step != step
        || protected["occurrenceRoles"][role] != serde_json::json!([key])
    {
        return Err(Error::Invalid);
    }
    Ok(source)
}

fn check_review(process: &Process, step: &Step, prior: &Value, legacy: bool) -> Result<()> {
    let receipt: ReviewAcceptance =
        serde_json::from_value(prior["acceptance"]["binding"]["receipt"].clone())?;
    receipt.check().map_err(crate::invalid_review)?;
    let policy = &receipt.accepted.policy;
    if step.settings.get("policy") != Some(&policy.id)
        || step
            .settings
            .get("version")
            .map(String::as_str)
            .or(legacy.then_some("1"))
            != Some(policy.version.as_str())
    {
        return Err(Error::Invalid);
    }
    match (process.timers.get(&step.id), receipt.timed_binding()) {
        (None, None) => Ok(()),
        (Some(timer), Some(binding)) => binding
            .check_duration(
                timer
                    .seconds
                    .try_into()
                    .map_err(|_deadline_out_of_range| Error::Invalid)?,
            )
            .map_err(crate::invalid_review),
        _ => Err(Error::Invalid),
    }
}

pub(crate) fn select(plan: &Plan, request: &Invocation) -> Result<Invocation> {
    let projected;
    let request = if plan.composition.is_some() {
        projected = occurrence::project(plan, request)?;
        &projected
    } else {
        request
    };
    let call = Call {
        step: request.step.clone(),
        operation: request.operation.clone(),
        policy: request
            .call
            .get("policy")
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()?,
        values: request.call["values"].clone(),
        initiator: request
            .protected
            .get("initiator")
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()?,
        deadline_seconds: request
            .deadline_seconds
            .map(u64::try_from)
            .transpose()
            .map_err(|_negative_deadline| Error::Invalid)?,
    };
    let id = request.protected["process"]
        .as_str()
        .ok_or(Error::Invalid)?;
    let process = plan.processes.get(id).ok_or(Error::Invalid)?;
    if plan
        .invocation(id, &call)
        .map_err(|_call_outside_plan| Error::Invalid)?
        != request.call
    {
        return Err(Error::Invalid);
    }
    if plan.capability_version.is_some()
        && request.protected["roles"] != serde_json::json!(process.steps[&request.step].roles)
    {
        return Err(Error::Invalid);
    }
    let sources = process
        .receipt_sources(&request.step)
        .ok_or(Error::Invalid)?;
    let mut selected = request.clone();
    let steps = selected
        .protected
        .get_mut("steps")
        .and_then(Value::as_object_mut)
        .ok_or(Error::Invalid)?;
    for (id, prior) in steps.iter() {
        let step = process.steps.get(id).ok_or(Error::Invalid)?;
        let op = plan.operation(step).ok_or(Error::Invalid)?;
        // A confirmed exclusive effect cannot disappear on a refusal path.
        if prior["operation"] != step.reference
            || (plan.capability_version.is_none()
                && op.exclusive_key.is_some()
                && !sources.contains_key(id.as_str()))
        {
            return Err(Error::Invalid);
        }
    }
    for (id, producer) in &sources {
        let prior = steps.get(*id).ok_or(Error::Invalid)?;
        if !prior["output"].is_object() || !prior["evidence"].is_object() {
            return Err(Error::Invalid);
        }
        if producer.kind == Kind::User {
            check_review(process, producer, prior, plan.capability_version.is_none())?;
        }
    }
    steps.retain(|id, _| sources.contains_key(id.as_str()));
    Ok(selected)
}

#[cfg(test)]
mod tests;
