// SPDX-License-Identifier: Apache-2.0
//! Translate one immutable occurrence to the local identifiers used by
//! installed adapters. Resolve each checked role by its exact producing
//! occurrence before exposing any evidence to an owner.

use super::*;
use registry_flow_core::{export::Cardinality, Activity, Control, Frame, Mapping, Occurrence};
use registry_review_protocol::{canonical_bytes, ContentDigest, ReviewMember};
use serde_json::{json, Map};

type History = Map<String, Value>;

// Walk the checked forward graph. A producer in an enclosing round shares
// that pass with the consumer, but a filing read before the merge has none.
// Closed forks and rounds do not contribute frames to the selected step.
fn local_path(p: &Process, step: &Step, scope: &[Frame]) -> Result<Vec<Frame>> {
    let mut at = step;
    let mut path = Vec::new();
    for _ in 0..=p.steps.len() {
        if at.id == p.start {
            path.reverse();
            return Ok(path);
        }
        if at.kind == Kind::Join {
            at = p.steps.get(&at.reference).ok_or(Error::Invalid)?;
            continue;
        }
        if matches!(at.kind, Kind::Timer | Kind::Recheck) {
            at = p.guarded(&at.id).ok_or(Error::Invalid)?;
            continue;
        }
        let rounds = p.rounds.get(&at.id);
        if let Some(rule) = rounds.filter(|r| r.members.contains(&step.id)) {
            let frame = scope
                .iter()
                .take_while(|f| matches!(f, Frame::Pass { .. }))
                .find(|f| {
                    matches!(f, Frame::Pass { site, pass }
                    if site == &at.id && (1..=rule.maximum_rounds).contains(pass))
                })
                .ok_or(Error::Invalid)?;
            path.push(frame.clone());
        }
        let edge = at
            .incoming
            .iter()
            .find(|e| rounds.is_none_or(|r| !r.back.contains(*e)))
            .and_then(|e| p.routes.get(e))
            .ok_or(Error::Invalid)?;
        at = p.steps.get(&edge.source).ok_or(Error::Invalid)?;
        if at.kind == Kind::Fork {
            path.push(Frame::Branch {
                site: at.id.clone(),
                edge: edge.id.clone(),
            });
        }
    }
    Err(Error::Invalid)
}

// After an ordinary exit only the frozen causes carry the closed pass.
// They must agree on one visit to each enclosing merge in this call.
// An open round always takes its pass from the consumer.
fn source_path(
    history: &History,
    current: &Occurrence,
    base: usize,
    process: &Process,
    step: &Step,
) -> Result<Vec<Frame>> {
    let local = &current.scope[base..];
    if let Ok(path) = local_path(process, step, local) {
        return Ok(path);
    }
    let mut passes = std::collections::BTreeMap::new();
    for prior in history.values() {
        let visit: Occurrence = serde_json::from_value(prior["occurrence"].clone())?;
        if visit.run != current.run || !visit.scope.starts_with(&current.scope[..base]) {
            continue;
        }
        for frame in &visit.scope[base..] {
            let Frame::Pass { site, pass } = frame else {
                break;
            };
            if process
                .rounds
                .get(site)
                .is_some_and(|rule| rule.members.contains(&step.id))
                && passes
                    .insert(site.clone(), *pass)
                    .is_some_and(|other| other != *pass)
            {
                return Err(Error::Invalid);
            }
        }
    }
    let mut frames: Vec<_> = local
        .iter()
        .take_while(|f| matches!(f, Frame::Pass { .. }))
        .cloned()
        .collect();
    frames.extend(
        passes
            .into_iter()
            .map(|(site, pass)| Frame::Pass { site, pass }),
    );
    local_path(process, step, &frames)
}

fn roles_for<'a>(consumer: &'a Step, source: &'a str) -> impl Iterator<Item = &'a String> {
    consumer.roles.iter().filter_map(move |(role, address)| {
        address
            .split_once('.')
            .filter(|(id, _)| *id == source)
            .map(|_| role)
    })
}

/// Check the visit against the operation that used it and any direct
/// roles the final consumer holds for the same dependency.
pub(crate) fn check_dependency(
    process: &Process,
    step: &Step,
    consumer: &Occurrence,
    selected: &Invocation,
) -> Result<()> {
    let steps = selected.protected["steps"]
        .as_object()
        .ok_or(Error::Invalid)?;
    let source: Occurrence =
        serde_json::from_value(selected.protected["steps"][&step.id]["occurrence"].clone())?;
    let base = consumer
        .scope
        .iter()
        .rposition(|f| matches!(f, Frame::Call { .. }))
        .map_or(0, |i| i + 1);
    if source.run != consumer.run
        || source.step != step.id
        || !source.scope.starts_with(&consumer.scope[..base])
        || source.scope[base..] != source_path(steps, consumer, base, process, step)?
    {
        return Err(Error::Invalid);
    }
    let target = process.steps.get(&selected.step).ok_or(Error::Invalid)?;
    for role in roles_for(target, &step.id) {
        role_occurrence(selected, role, &step.id)?;
    }
    Ok(())
}

struct Caller<'a> {
    parent: &'a Process,
    site: &'a Step,
    base: usize,
    decoration: Option<&'a Frame>,
}

fn lineage<'a>(
    plan: &'a Plan,
    root: &str,
    occ: &'a Occurrence,
) -> Result<(Vec<Caller<'a>>, &'a Process, usize)> {
    let checked = plan.composition.as_ref().ok_or(Error::Invalid)?;
    let mut process = plan.processes.get(root).ok_or(Error::Invalid)?;
    let mut chain = Vec::new();
    let mut base = 0;
    for (index, frame) in occ.scope.iter().enumerate() {
        let Frame::Call {
            site,
            target,
            digest,
        } = frame
        else {
            continue;
        };
        let call = process.steps.get(site).ok_or(Error::Invalid)?;
        let frames = &occ.scope[base..index];
        let prefix = frames
            .strip_prefix(local_path(process, call, frames)?.as_slice())
            .ok_or(Error::Invalid)?;
        let decoration = match (&call.control, prefix) {
            (None, []) => None,
            (Some(Control::Items { .. }), [f @ Frame::Item { site: id, key }])
                if id == site && !key.is_empty() =>
            {
                Some(f)
            }
            (Some(Control::Repeat { maximum, .. }), [f @ Frame::Pass { site: id, pass }])
                if id == site && (1..=*maximum).contains(pass) =>
            {
                Some(f)
            }
            _ => return Err(Error::Invalid),
        };
        if call.kind != Kind::Call
            || &call.reference != target
            || checked.definitions.get(target) != Some(digest)
            || plan.callable(target).is_none()
        {
            return Err(Error::Invalid);
        }
        chain.push(Caller {
            parent: process,
            site: call,
            base,
            decoration,
        });
        base = index + 1;
        process = plan.processes.get(target).ok_or(Error::Invalid)?;
    }
    // A repeated read belongs to the step that waits for its answer. It runs
    // in the scope of that step, and only as the read which that step names.
    let (path, step) = match occ.scope[base..].split_last() {
        Some((Frame::Recheck { site }, path)) => {
            if process
                .rechecks
                .get(site)
                .is_none_or(|recheck| recheck.step() != occ.step)
            {
                return Err(Error::Invalid);
            }
            (path, site)
        }
        _ => (&occ.scope[base..], &occ.step),
    };
    if path
        != local_path(
            process,
            process.steps.get(step).ok_or(Error::Invalid)?,
            path,
        )?
    {
        return Err(Error::Invalid);
    }
    Ok((chain, process, base))
}

fn lookup<'a>(
    history: &'a History,
    current: &Occurrence,
    base: usize,
    p: &Process,
    step: &Step,
) -> Result<(String, &'a Value)> {
    let mut scope = current.scope[..base].to_vec();
    scope.extend(source_path(history, current, base, p, step)?);
    let origin = Occurrence {
        run: current.run.clone(),
        scope,
        step: step.id.clone(),
    };
    let key = origin
        .key()
        .map_err(|_invalid_origin_occurrence| Error::Invalid)?;
    let prior = history.get(&key).ok_or(Error::Invalid)?;
    if prior["occurrence"] != json!(origin)
        || prior["procedure"] != p.id
        || prior["operation"] != step.reference
        || prior["operationKey"].as_str().is_none_or(str::is_empty)
        || !prior["output"].is_object()
        || !prior["evidence"].is_object()
    {
        return Err(Error::Invalid);
    }
    if step.kind == Kind::User {
        check_review(p, step, prior, false)?;
    }
    Ok((key, prior))
}

// Membership comes only from the read's private original evidence. The
// order, revision and complete projected list must agree, even if a digest
// or a field on the consumer looks valid by itself.
fn membership<'a>(
    history: &'a History,
    current: &Occurrence,
    base: usize,
    p: &Process,
    call: &Step,
    relationship: Option<&str>,
) -> Result<Vec<(ReviewMember, &'a Value)>> {
    let Some(Control::Items { source, .. }) = &call.control else {
        return Err(Error::Invalid);
    };
    let (id, port) = p
        .direct_source(source)
        .and_then(|s| s.split_once('.'))
        .ok_or(Error::Invalid)?;
    let producer = p.steps.get(id).ok_or(Error::Invalid)?;
    let (_, prior) = lookup(history, current, base, p, producer)?;
    let rows = prior["output"][port].as_array().ok_or(Error::Invalid)?;
    let evidence = &prior["evidence"];
    let members = evidence["members"].as_array().ok_or(Error::Invalid)?;
    if rows.len() != members.len()
        || rows.is_empty()
        || relationship.is_some_and(|path| evidence["relationship"] != path)
        || evidence["projectionDigest"]
            != json!(ContentDigest::for_bytes(
                &canonical_bytes(rows).map_err(crate::invalid_review)?
            ))
    {
        return Err(Error::Invalid);
    }
    let identity = call.item_identity().ok_or(Error::Invalid)?;
    let mut result = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (row, member) in rows.iter().zip(members) {
        let key: uuid::Uuid = serde_json::from_value(member["recordId"].clone())?;
        let version = member["revision"].as_u64().ok_or(Error::Invalid)?;
        if key.is_nil() || version == 0 || row[identity] != json!(key) || !seen.insert(key) {
            return Err(Error::Invalid);
        }
        result.push((ReviewMember { key, version }, row));
    }
    Ok(result)
}

pub(super) fn project(plan: &Plan, request: &Invocation) -> Result<Invocation> {
    let frozen = &request.protected;
    let current: Occurrence = serde_json::from_value(frozen["occurrence"].clone())?;
    if current.run != request.run.to_string()
        || current
            .key()
            .map_err(|_invalid_current_occurrence| Error::Invalid)?
            != request.step
        || frozen["step"] != current.step
        || request.call["step"] != current.step
    {
        return Err(Error::Invalid);
    }
    let root = frozen["process"].as_str().ok_or(Error::Invalid)?;
    if plan.callable(root).is_some() {
        return Err(Error::Invalid);
    }
    let (chain, process, base) = lineage(plan, root, &current)?;
    let consumer = process.steps.get(&current.step).ok_or(Error::Invalid)?;
    if frozen["procedure"] != process.id || request.operation != consumer.reference {
        return Err(Error::Invalid);
    }
    let proofs = frozen["steps"].as_object().ok_or(Error::Invalid)?;
    let mut steps = json!({});
    let mut expected = json!({});
    let mut protected = frozen.clone();
    for field in ["member", "previous", "findingMembers"] {
        protected
            .as_object_mut()
            .ok_or(Error::Invalid)?
            .remove(field);
    }
    for (name, producer) in process
        .receipt_sources(&current.step)
        .ok_or(Error::Invalid)?
    {
        let (key, prior) = lookup(proofs, &current, base, process, producer)?;
        for role in roles_for(consumer, name) {
            expected[role] = json!([key]);
        }
        steps[name] = prior.clone();
    }
    let operation = plan.operation(consumer).ok_or(Error::Invalid)?;
    let mut ancestors = json!({});
    for (role, address) in &consumer.roles {
        let Some(mut field) = address.strip_prefix("start.") else {
            continue;
        };
        if chain.is_empty()
            || !operation
                .origins
                .values()
                .chain(&operation.requires)
                .chain(&operation.initiator)
                .any(|o| o.group.as_str() == role && o.operation.is_some())
        {
            continue;
        }
        for caller in chain.iter().rev() {
            let Some(Mapping::From(input)) = caller.site.inputs.get(field) else {
                return Err(Error::Invalid);
            };
            let item = match &caller.site.control {
                Some(Control::Items { source, item, .. })
                    if input.split_once('.').is_some_and(|(id, _)| id == item) =>
                {
                    Some(source.as_str())
                }
                _ => None,
            };
            let (name, port) = caller
                .parent
                .direct_source(item.unwrap_or(input))
                .and_then(|s| s.split_once('.'))
                .ok_or(Error::Invalid)?;
            if name == "start" && caller.base > 0 {
                field = port;
                continue;
            }
            let step = caller.parent.steps.get(name).ok_or(Error::Invalid)?;
            let (key, prior) = lookup(proofs, &current, caller.base, caller.parent, step)?;
            if !matches!(step.kind, Kind::Service | Kind::User)
                || prior["output"].get(port).is_none()
            {
                return Err(Error::Invalid);
            }
            expected[role] = json!([key]);
            ancestors[role] = prior.clone();
            if item.is_some() {
                let Some(Frame::Item { key, .. }) = caller.decoration else {
                    return Err(Error::Invalid);
                };
                let (_, row) = membership(
                    proofs,
                    &current,
                    caller.base,
                    caller.parent,
                    caller.site,
                    None,
                )?
                .into_iter()
                .find(|(member, _)| member.key.to_string() == *key)
                .ok_or(Error::Invalid)?;
                ancestors[role]["output"] = row.clone();
            }
            break;
        }
        if ancestors.get(role).is_none() {
            return Err(Error::Invalid);
        }
    }
    if operation.activity == Activity::AskAnOffice {
        for caller in &chain {
            match caller.decoration {
                Some(Frame::Item { key, .. }) => {
                    if let Some(role) = plan
                        .processes
                        .values()
                        .flat_map(|p| p.steps.values())
                        .filter_map(|s| plan.operation(s)?.native.as_ref()?.answer_roles.as_ref())
                        .flat_map(|rs| rs.values())
                        .find(|r| {
                            r.procedure.as_str() == process.id
                                && r.step.as_str() == current.step
                                && r.cardinality == Cardinality::Each
                        })
                    {
                        let (member, _) = membership(
                            proofs,
                            &current,
                            caller.base,
                            caller.parent,
                            caller.site,
                            role.relationship.as_ref().map(|n| n.as_str()),
                        )?
                        .into_iter()
                        .find(|(member, _)| member.key.to_string() == *key)
                        .ok_or(Error::Invalid)?;
                        if protected.get("member").is_some() {
                            return Err(Error::Invalid);
                        }
                        protected["member"] = json!(member);
                    }
                }
                Some(Frame::Pass { pass, .. }) if *pass > 1 => {
                    let mut previous = current.clone();
                    let index = caller.base
                        + local_path(caller.parent, caller.site, &current.scope[caller.base..])?
                            .len();
                    let Frame::Pass { pass, .. } = &mut previous.scope[index] else {
                        return Err(Error::Invalid);
                    };
                    *pass -= 1;
                    let key = previous
                        .key()
                        .map_err(|_invalid_previous_occurrence| Error::Invalid)?;
                    let prior = proofs.get(&key).ok_or(Error::Invalid)?;
                    if prior["occurrence"] != json!(previous)
                        || prior["procedure"] != process.id
                        || prior["operation"] != consumer.reference
                        || protected.get("previous").is_some()
                    {
                        return Err(Error::Invalid);
                    }
                    check_review(process, consumer, prior, false)?;
                    protected["previous"] = prior.clone();
                    expected["@previous"] = json!([key]);
                }
                _ => {}
            }
        }
    }

    let mut findings = json!({});
    if !consumer.source_names.is_empty() {
        let roles = operation
            .native
            .as_ref()
            .and_then(|n| n.answer_roles.as_ref())
            .ok_or(Error::Invalid)?;
        for (role, rule) in roles {
            let name = consumer.source_names.get(role).ok_or(Error::Invalid)?;
            let site = consumer
                .sources
                .get(role)
                .and_then(|id| process.steps.get(id))
                .ok_or(Error::Invalid)?;
            let keys = frozen["roles"][role].as_array().ok_or(Error::Invalid)?;
            let site_path = source_path(proofs, &current, base, process, site)?;
            let members = match rule.cardinality {
                Cardinality::One => vec![None],
                Cardinality::Each => membership(
                    proofs,
                    &current,
                    base,
                    process,
                    site,
                    rule.relationship.as_ref().map(|id| id.as_str()),
                )?
                .into_iter()
                .map(|(m, _)| Some(m))
                .collect(),
            };
            if keys.len() != members.len()
                || keys.len() > rule.maximum_items.map_or(1, |v| v.get() as usize)
            {
                return Err(Error::Invalid);
            }
            let mut selected = Vec::new();
            for (key, member) in keys.iter().zip(&members) {
                let prior = proofs
                    .get(key.as_str().ok_or(Error::Invalid)?)
                    .ok_or(Error::Invalid)?;
                let actual: Occurrence = serde_json::from_value(prior["occurrence"].clone())?;
                let (ancestors, child, _) = lineage(plan, root, &actual)?;
                let producer = child.steps.get(&actual.step).ok_or(Error::Invalid)?;
                let suffix = ancestors.get(chain.len()..).ok_or(Error::Invalid)?;
                if actual.run != current.run
                    || actual
                        .key()
                        .map_err(|_invalid_evidence_occurrence| Error::Invalid)?
                        != *key
                    || !actual.scope.starts_with(&current.scope[..base])
                    || !actual.scope[base..].starts_with(&site_path)
                    || suffix.first().is_none_or(|first| first.base != base)
                    || prior["procedure"] != child.id
                    || prior["operation"] != producer.reference
                    || prior["operationKey"].as_str().is_none_or(str::is_empty)
                    || !prior["output"].is_object()
                    || !prior["evidence"].is_object()
                {
                    return Err(Error::Invalid);
                }
                let path = suffix
                    .iter()
                    .map(|caller| &caller.site.id)
                    .collect::<Vec<_>>();
                let authorized = rule.outcomes.iter().any(|code| {
                    plan.finding_path(site, name, code)
                        .is_some_and(|(expected, p, s)| {
                            child.id == p.id
                                && producer.id == s.id
                                && expected
                                    .iter()
                                    .filter_map(|f| {
                                        if let Frame::Call { site, .. } = f {
                                            Some(site)
                                        } else {
                                            None
                                        }
                                    })
                                    .eq(path.iter().copied())
                        })
                });
                if !authorized {
                    return Err(Error::Invalid);
                }
                let mut items = suffix.iter().filter_map(|caller| {
                    if let Some(Frame::Item { key, .. }) = caller.decoration {
                        Some(key.as_str())
                    } else {
                        None
                    }
                });
                if items.next() != member.as_ref().map(|m| m.key.to_string()).as_deref()
                    || items.next().is_some()
                {
                    return Err(Error::Invalid);
                }
                check_review(child, producer, prior, false)?;
                if prior["acceptance"]["binding"]["receipt"]["accepted"]["policy"]
                    != json!(rule.policy)
                {
                    return Err(Error::Invalid);
                }
                // A request to revisit is never a final finding, even if its
                // occurrence and a different end share the same policy.
                if rule.revisit.is_some()
                    && !rule
                        .outcomes
                        .iter()
                        .any(|allowed| prior["evidence"]["result"]["outcome"] == allowed.as_str())
                {
                    return Err(Error::Invalid);
                }
                selected.push(prior);
            }
            expected[role] = json!(keys);
            findings[role] = json!(selected);
            if rule.cardinality == Cardinality::Each {
                protected["findingMembers"][role] = json!(members);
            }
        }
    }
    if frozen["roles"] != expected {
        return Err(Error::Invalid);
    }
    let mut selected = request.clone();
    selected.step = current.step.clone();
    protected["process"] = json!(process.id);
    protected["root"] = json!(root);
    protected["steps"] = steps;
    protected["ancestorProofs"] = ancestors;
    protected["findings"] = findings;
    protected["occurrenceRoles"] = expected;
    protected["roles"] = json!(consumer.roles);
    selected.protected = protected;
    Ok(selected)
}
