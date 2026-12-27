// SPDX-License-Identifier: Apache-2.0
//! Translate one immutable occurrence to the local identifiers used by
//! installed adapters. Resolve each checked role by its exact producing
//! occurrence before exposing any evidence to an owner.

use super::*;
use registry_flow_core::{Frame, Mapping, Occurrence};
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
    let mut lineage = Vec::new();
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
        lineage.push((process, &process.steps[site]));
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
    // A child's start is a namespace for arguments, not a local business
    // effect. Walk the checked call sites, retaining the exact scope prefix.
    let mut ancestors = json!({});
    if !lineage.is_empty() {
        let operation = plan.operation(consumer).ok_or(Error::Invalid)?;
        for (role, address) in &consumer.roles {
            let Some(mut field) = address.strip_prefix("start.") else {
                continue;
            };
            if !operation
                .origins
                .values()
                .chain(&operation.requires)
                .chain(&operation.initiator)
                .any(|o| o.group.as_str() == role && o.operation.is_some())
            {
                continue;
            }
            for (depth, (parent, site)) in lineage.iter().enumerate().rev() {
                let Some(Mapping::From(input)) = site.inputs.get(field) else {
                    return Err(Error::Invalid);
                };
                let (name, port) = parent
                    .direct_source(input)
                    .and_then(|path| path.split_once('.'))
                    .ok_or(Error::Invalid)?;
                if name == "start" && depth > 0 {
                    field = port;
                    continue;
                }
                let step = parent.steps.get(name).ok_or(Error::Invalid)?;
                let origin = Occurrence {
                    run: current.run.clone(),
                    scope: current.scope[..depth].to_vec(),
                    step: name.to_owned(),
                };
                let key = origin.key().map_err(|_| Error::Invalid)?;
                let prior = proofs.get(&key).ok_or(Error::Invalid)?;
                if !matches!(step.kind, Kind::Service | Kind::User)
                    || prior["occurrence"] != json!(origin)
                    || prior["procedure"] != parent.id
                    || prior["operation"] != step.reference
                    || prior["operationKey"].as_str().is_none_or(str::is_empty)
                    || prior["output"].get(port).is_none()
                    || !prior["evidence"].is_object()
                {
                    return Err(Error::Invalid);
                }
                if step.kind == Kind::User {
                    check_review(parent, step, prior, false)?;
                }
                expected[role] = json!([key]);
                ancestors[role] = prior.clone();
                break;
            }
            if ancestors.get(role).is_none() {
                return Err(Error::Invalid);
            }
        }
    }
    let mut findings = json!({});
    if !consumer.source_names.is_empty() {
        let roles = plan
            .operation(consumer)
            .and_then(|op| op.native.as_ref())
            .and_then(|n| n.answer_roles.as_ref())
            .ok_or(Error::Invalid)?;
        for (role, rule) in roles {
            let name = consumer.source_names.get(role).ok_or(Error::Invalid)?;
            let site = consumer
                .sources
                .get(role)
                .and_then(|s| process.steps.get(s))
                .ok_or(Error::Invalid)?;
            let [key] = frozen["roles"][role]
                .as_array()
                .ok_or(Error::Invalid)?
                .as_slice()
            else {
                return Err(Error::Invalid);
            };
            let prior = proofs
                .get(key.as_str().ok_or(Error::Invalid)?)
                .ok_or(Error::Invalid)?;
            let actual: Occurrence = serde_json::from_value(prior["occurrence"].clone())?;
            if actual.run != current.run
                || actual.key().map_err(|_| Error::Invalid)? != *key
                || !actual.scope.starts_with(&current.scope)
                || !prior["output"].is_object()
                || !prior["evidence"].is_object()
                || prior["operationKey"].as_str().is_none_or(str::is_empty)
            {
                return Err(Error::Invalid);
            }
            let (_, child, producer) = rule
                .outcomes
                .iter()
                .filter_map(|code| plan.finding_path(site, name, code))
                .find(|(path, p, s)| {
                    actual.scope[current.scope.len()..] == path[..]
                        && actual.step == s.id
                        && prior["procedure"] == p.id
                        && prior["operation"] == s.reference
                })
                .ok_or(Error::Invalid)?;
            check_review(child, producer, prior, false)?;
            if prior["acceptance"]["binding"]["receipt"]["accepted"]["policy"] != json!(rule.policy)
            {
                return Err(Error::Invalid);
            }
            expected[role] = json!([key]);
            findings[role] = json!([prior]);
        }
    }
    if frozen["roles"] != expected {
        return Err(Error::Invalid);
    }
    let mut selected = request.clone();
    selected.step = current.step;
    selected.protected["process"] = json!(process.id);
    selected.protected["root"] = json!(root);
    selected.protected["steps"] = steps;
    selected.protected["ancestorProofs"] = ancestors;
    selected.protected["findings"] = findings;
    selected.protected["occurrenceRoles"] = expected;
    selected.protected["roles"] = json!(consumer.roles);
    Ok(selected)
}
