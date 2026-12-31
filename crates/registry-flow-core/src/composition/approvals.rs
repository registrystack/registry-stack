// SPDX-License-Identifier: Apache-2.0
//! Track decisions separately from business keys. A proposal has no exclusive
//! key, and a decision can reach a change through a condition alone.
use super::*;
use crate::{check::Forward, Activity, Control};

type Sources = BTreeSet<String>;

// A caller's condition is an implicit argument. Named start fields stay
// symbolic until bound by a call. No expansion of nested calls or rounds.
const GUARD: &str = "start.";

#[derive(Default)]
pub(super) struct Uses {
    writes: Sources,
    repeats: Sources,
    // Arguments used by separate changes must still be distinct after
    // binding. A confirmed retry must still refer to the reviewed fields.
    separate: Index<Sources>,
    retry: Index<Sources>,
    returns: Sources,
    returns_round: bool,
    returns_spent: bool,
}

#[derive(Default)]
struct Path {
    last_round: Option<usize>,
    guards: Sources,
    spent: Index<String>,
}

impl Uses {
    /// Resolve only the inputs consumed by the child. An internal question
    /// that affects a return is identified by this particular call site.
    fn bind(&self, step: &Step, guards: &Sources, trace: impl Fn(&str) -> Sources) -> Self {
        let parameter = |arg: &str| step.inputs.get(arg.strip_prefix(GUARD)?)?.source();
        let bind = |args: &Sources| {
            let mut origins = Sources::new();
            for arg in args {
                if arg == GUARD {
                    origins.extend(guards.iter().cloned());
                } else if arg.starts_with(GUARD) {
                    origins.extend(parameter(arg).into_iter().flat_map(&trace));
                } else {
                    origins.insert(step.id.clone());
                }
            }
            if !args.is_empty() {
                if let Some(Control::Items { source, .. }) = &step.control {
                    origins.extend(trace(source));
                }
            }
            origins
        };
        let mut used = Self {
            writes: bind(&self.writes),
            repeats: bind(&self.repeats),
            returns: bind(&self.returns),
            returns_round: self.returns_round,
            returns_spent: self.returns_spent,
            ..Self::default()
        };
        for (arg, others) in &self.separate {
            let peers = bind(others);
            for ask in bind(&Sources::from([arg.clone()])) {
                let bound = used.separate.entry(ask).or_default();
                bound.extend(peers.iter().cloned());
            }
        }
        if step.control.is_some() {
            for ask in &used.writes {
                let peers = used.separate.entry(ask.clone()).or_default();
                peers.insert(ask.clone());
            }
        }
        for (arg, fields) in &self.retry {
            for ask in bind(&Sources::from([arg.clone()])) {
                for field in fields {
                    if let Some(value) = parameter(field) {
                        let inputs = used.retry.entry(ask.clone()).or_default();
                        inputs.insert(value.into());
                    } else {
                        used.repeats.insert(ask.clone());
                    }
                }
            }
        }
        used
    }

    fn separate(&mut self, a: &str, b: &str, from_round: &Sources, step: &str) -> Checked<()> {
        if a == b && from_round.contains(a) {
            return Err(reuse(a, step));
        }
        if a.starts_with(GUARD) && b.starts_with(GUARD) {
            self.separate.entry(a.into()).or_default().insert(b.into());
        }
        Ok(())
    }
}

fn reuse(ask: &str, step: &str) -> Diagnostic {
    problem(
        "round.approval",
        step,
        &format!(r#"The approval from "{ask}" cannot authorize another change at "{step}"."#),
        "Request a new decision before this change on every path. Bind its receipt, decision code or required proof to this change alone.",
    )
}

fn sources(p: &Process, values: &Index<Sources>, path: &str) -> Sources {
    let source = p.direct_source(path).unwrap_or(path);
    match source.split_once('.') {
        Some(("start", _)) if p.steps[&p.start].kind == Kind::Callable => {
            Sources::from([source.to_owned()])
        }
        Some((id, _)) => values.get(id).cloned().unwrap_or_default(),
        None => Sources::new(),
    }
}

impl Plan {
    fn same_filing(&self, p: &Process, ask: &str, fields: &Sources) -> bool {
        let Some(question) = p.source_step(ask) else {
            return false;
        };
        if question.kind == Kind::Call {
            return false;
        }
        let reviewed: BTreeSet<_> = question
            .inputs
            .values()
            .filter_map(Mapping::source)
            .filter_map(|s| p.direct_source(s))
            .collect();
        fields.iter().all(|field| {
            let source = field.as_str();
            let Some((id, field)) = source.split_once('.') else {
                return false;
            };
            if id == ask || reviewed.contains(source) {
                return true;
            }
            // A native read can carry its identity and revision implicitly.
            // A projected business field must itself have been reviewed.
            reviewed
                .iter()
                .any(|s| s.split_once('.').is_some_and(|(owner, _)| owner == id))
                && p.source_step(id)
                    .and_then(|s| self.operation(s))
                    .is_some_and(|read| {
                        read.activity == Activity::ReadRecord
                            && read.native.as_ref().is_some_and(|pin| {
                                pin.record_type.is_some() && !pin.outputs.contains_key(field)
                            })
                            && read.outputs.get(field).is_some_and(|f| {
                                f.basis == Basis::Confirmed
                                    && matches!(f.kind, Type::Reference | Type::Integer)
                            })
                    })
        })
    }

    // Only the same protected write, conclusively refused on every return,
    // can use the earlier decision. Check its fields again at the caller.
    fn retry_fields(
        &self,
        p: &Process,
        step: &Step,
        rule: &crate::Rounds,
        forward: &Forward,
    ) -> Option<Sources> {
        let op = self.operation(step)?;
        if op.exclusive_key.is_none()
            || op.recovery.settlement != Some(crate::Settlement::ByKey)
            || op.recovery.protection != crate::Protection::BusinessKey
            || op.recovery.method != crate::Method::Lookup
            || !step.inputs.keys().all(|port| op.origins.contains_key(port))
            || !rule
                .back
                .iter()
                .all(|e| forward.refusals[e].contains(&step.id))
        {
            return None;
        }
        step.sources()
            .map(|f| {
                p.direct_source(f)
                    .filter(|s| !rule.owns(s))
                    .map(str::to_owned)
            })
            .collect()
    }

    pub(super) fn check_round_approvals(
        &self,
        p: &Process,
        forward: Forward,
        start_inputs: &Index<crate::Origin>,
        children: &Index<Uses>,
    ) -> Checked<Uses> {
        let mut result = Uses::default();
        let mut paths = Index::<Path>::new();
        let mut values = Index::<Sources>::new();
        let mut from_round = Sources::new();
        let mut changes = Index::<Uses>::new();
        let mut returns = Index::<Sources>::new();
        let mut decisions = Index::new();
        for (position, id) in forward.order.iter().enumerate() {
            let step = &p.steps[id];
            let mut path = paths.remove(id).unwrap_or_default();
            if p.rounds.contains_key(id) {
                path.last_round = Some(position);
            }
            if step.kind == Kind::Callable {
                path.guards.insert(GUARD.into());
            }
            let trace = |field: &str| sources(p, &values, field);
            let mut uses_guards = false;
            let mut used = if step.kind == Kind::Call {
                let child = &children[&step.reference];
                uses_guards = child.writes.contains(GUARD);
                child.bind(step, &path.guards, trace)
            } else {
                let mut local = Uses::default();
                local.returns.extend(step.sources().flat_map(trace));
                if let Some(op) = self.operation(step) {
                    if op.activity == Activity::RequestDecision {
                        decisions.insert(id.clone(), position);
                        local.returns.insert(id.clone());
                    } else if op.activity.changes_register() {
                        // Only a contract binding can supersede route conditions,
                        // including those on a later return to this round.
                        let kinds = &[Type::Reference, Type::Code];
                        for (origin, field) in step.approval_sources(op, kinds) {
                            let Some((ask, _)) =
                                p.direct_source(field).and_then(|s| s.split_once('.'))
                            else {
                                continue;
                            };
                            if decisions.contains_key(ask) || self.decision_origin(origin) {
                                local.writes.insert(ask.to_owned());
                            }
                        }
                        let fresh = |ask: &String| match (decisions.get(ask), path.last_round) {
                            (Some(pos), Some(start)) => *pos > start,
                            (Some(_), None) => p.steps[&p.start].kind == Kind::Callable,
                            _ => false,
                        };
                        uses_guards = local.writes.is_empty() || !local.writes.iter().all(fresh);
                        if uses_guards {
                            local.writes.clone_from(&local.returns);
                            local.writes.extend(path.guards.iter().cloned());
                        } else {
                            from_round.extend(local.writes.iter().cloned());
                        }
                    }
                }
                local
            };
            used.returns.extend(path.guards.iter().cloned());
            if used.returns_round
                || used.returns.contains(id) && p.rounds.values().any(|r| r.members.contains(id))
            {
                from_round.insert(id.clone());
            }
            if used.returns_spent {
                path.spent.insert(id.clone(), id.clone());
            }
            for ask in &used.writes {
                let peers = used.separate.get(ask).into_iter().flatten();
                for other in path.spent.keys().chain(peers) {
                    result.separate(ask, other, &from_round, id)?;
                }
            }
            for ask in &used.writes {
                path.spent.insert(ask.clone(), id.clone());
            }

            // All alternatives, including the default, depend on the split.
            for edge in &step.outgoing {
                if let Some(c) = &p.routes[edge].condition {
                    path.guards.extend(trace(&c.field));
                }
            }
            for edge in step.outgoing.iter().filter(|e| p.returning(e)) {
                let site = &p.routes[edge].target;
                let guards = returns.entry(site.clone()).or_default();
                guards.extend(path.guards.iter().cloned());
            }
            if step.kind == Kind::End {
                if let Some(c) = self.callable(&p.id) {
                    let inputs = &mut used.returns;
                    let ret =
                        &c.returns[&LocalId::new(id).map_err(|_invalid_end_id| invalid(id))?];
                    inputs.extend(ret.fields.values().flat_map(|f| trace(&f.from)));
                    for source in ret.sources.values() {
                        if let Some(origins) = values.get(source.step.as_str()) {
                            inputs.extend(origins.iter().cloned());
                        }
                    }
                    result.returns_round |= !inputs.is_disjoint(&from_round);
                    result.returns_spent |= inputs
                        .iter()
                        .any(|a| !a.starts_with(GUARD) && path.spent.contains_key(a));
                    result.returns.extend(inputs.iter().cloned());
                }
            }
            values.insert(id.clone(), std::mem::take(&mut used.returns));
            if uses_guards {
                changes.insert(id.clone(), used);
            }
            let next = step
                .outgoing
                .iter()
                .filter(|e| !p.returning(e))
                .map(|e| &p.routes[e].target);
            for target in next.chain(p.events(id)) {
                let arrival = paths.entry(target.clone()).or_default();
                // Use the latest possible round start across incoming paths.
                arrival.last_round = arrival.last_round.max(path.last_round);
                arrival.guards.extend(path.guards.iter().cloned());
                if p.steps[target].kind == Kind::Join {
                    for (ask, write) in &path.spent {
                        for (other, prior) in &arrival.spent {
                            if prior != write {
                                result.separate(ask, other, &from_round, write)?;
                            }
                        }
                    }
                }
                arrival.spent.extend(path.spent.clone());
            }
        }
        // A return predicate can authorize the next visit even when the
        // change precedes the split. Local decisions expire at the merge.
        for (id, mut used) in changes {
            let step = &p.steps[&id];
            let enclosing = p
                .rounds
                .iter()
                .filter(|(_, rule)| rule.members.contains(&id));
            for (site, rule) in enclosing.clone() {
                let external = returns[site].difference(&rule.members);
                used.writes.extend(external.cloned());
            }
            for (_, rule) in enclosing {
                let fields = self.retry_fields(p, step, rule, &forward);
                for ask in used.writes.difference(&rule.members) {
                    if let Some(fields) = &fields {
                        let inputs = used.retry.entry(ask.clone()).or_default();
                        inputs.extend(fields.iter().cloned());
                    } else {
                        used.repeats.insert(ask.clone());
                    }
                }
            }
            for ask in &used.writes {
                let argument = ask.strip_prefix(GUARD);
                let producer = if argument.is_some() { "start" } else { ask };
                let fields = used.retry.remove(ask).unwrap_or_default();
                let fields = fields
                    .iter()
                    .map(|s| p.direct_source(s).map(str::to_owned))
                    .collect::<Option<Sources>>();
                let unsafe_return = used.repeats.contains(ask)
                    || fields.as_ref().is_none_or(|fields| {
                        !fields.is_empty() && !self.same_filing(p, producer, fields)
                    });
                if let Some(field) = argument {
                    result.writes.insert(ask.clone());
                    if unsafe_return {
                        if start_inputs
                            .get(field)
                            .is_some_and(|o| self.decision_origin(o))
                        {
                            return Err(reuse(ask, &id));
                        }
                        result.repeats.insert(ask.clone());
                    } else if let Some(fields) = fields.filter(|f| !f.is_empty()) {
                        result.retry.entry(ask.clone()).or_default().extend(fields);
                    }
                } else if unsafe_return {
                    return Err(reuse(ask, &id));
                }
            }
        }
        Ok(result)
    }
}
