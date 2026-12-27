// SPDX-License-Identifier: Apache-2.0
//! Translate one immutable occurrence to the local identifiers used by
//! installed adapters. Resolve each checked role by its exact producing
//! occurrence before exposing any evidence to an owner.

use super::*;
use registry_flow_core::{Frame, Occurrence};
use serde_json::json;

pub(super) fn project(plan: &Plan, request: &Invocation) -> Result<Invocation> {
    let checked = plan.composition.as_ref().ok_or(Error::Invalid)?;
    let frozen = &request.protected;
    let current: Occurrence = serde_json::from_value(frozen["occurrence"].clone())?;
    if current.run != request.run.to_string()
        || current.key().map_err(|_| Error::Invalid)? != request.step
        || frozen["step"] != current.step
        || request.call["step"] != current.step
    {
        return Err(Error::Invalid);
    }
    let root = frozen["process"].as_str().ok_or(Error::Invalid)?;
    if plan.callable(root).is_some() {
        return Err(Error::Invalid);
    }
    let mut process = plan.processes.get(root).ok_or(Error::Invalid)?;
    for frame in &current.scope {
        let Frame::Call {
            site,
            target,
            digest,
        } = frame
        else {
            return Err(Error::Incompatible);
        };
        if !process
            .steps
            .get(site)
            .is_some_and(|s| s.kind == Kind::Call && &s.reference == target)
            || checked.definitions.get(target) != Some(digest)
            || plan.callable(target).is_none()
        {
            return Err(Error::Invalid);
        }
        process = plan.processes.get(target).ok_or(Error::Invalid)?;
    }
    if frozen["procedure"] != process.id {
        return Err(Error::Invalid);
    }
    let consumer = process.steps.get(&current.step).ok_or(Error::Invalid)?;
    if request.operation != consumer.reference {
        return Err(Error::Invalid);
    }
    let sources = process
        .receipt_sources(&current.step)
        .ok_or(Error::Invalid)?;
    let proofs = frozen["steps"].as_object().ok_or(Error::Invalid)?;
    let mut steps = json!({});
    let mut expected = json!({});
    for (name, producer) in sources {
        let origin = Occurrence {
            step: name.to_owned(),
            ..current.clone()
        };
        let key = origin.key().map_err(|_| Error::Invalid)?;
        let prior = proofs.get(&key).ok_or(Error::Invalid)?;
        if prior["occurrence"] != json!(origin)
            || prior["procedure"] != process.id
            || prior["operation"] != producer.reference
            || prior["operationKey"].as_str().is_none_or(str::is_empty)
        {
            return Err(Error::Invalid);
        }
        for (role, source) in &consumer.roles {
            if source.split_once('.').is_some_and(|(id, _)| id == name) {
                expected[role] = json!([key]);
            }
        }
        steps[name] = prior.clone();
    }
    if frozen["roles"] != expected || !consumer.source_names.is_empty() {
        return Err(Error::Invalid);
    }
    let mut selected = request.clone();
    selected.step = current.step;
    selected.protected["process"] = json!(process.id);
    selected.protected["root"] = json!(root);
    selected.protected["steps"] = steps;
    selected.protected["occurrenceRoles"] = expected;
    selected.protected["roles"] = json!(consumer.roles);
    Ok(selected)
}
