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
    twice: Sources,
    returns: Sources,
    returns_round: bool,
    returns_spent: bool,
}

#[derive(Default)]
struct Path {
    guards: Sources,
    spent: Index<String>,
}

impl Uses {
    /// Resolve only the inputs consumed by the child. An internal question
    /// that affects a return is identified by this particular call site.
    fn bind(&self, step: &Step, guards: &Sources, trace: impl Fn(&str) -> Sources) -> Self {
        let bind = |args: &Sources| {
            let mut origins = Sources::new();
            for arg in args {
                if arg == GUARD {
                    origins.extend(guards.iter().cloned());
                } else if let Some(name) = arg.strip_prefix(GUARD) {
                    if let Some(source) = step.inputs.get(name).and_then(Mapping::source) {
                        origins.extend(trace(source));
                    }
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
        let writes = bind(&self.writes);
        let twice = if step.control.is_some() {
            writes.clone()
        } else {
            bind(&self.twice)
        };
        Self {
            writes,
            twice,
            repeats: bind(&self.repeats),
            returns: bind(&self.returns),
            returns_round: self.returns_round,
            returns_spent: self.returns_spent,
        }
    }
}

fn reuse(ask: &str, step: &str) -> Diagnostic {
    problem(
        "round.approval",
        step,
        &format!(r#"The approval from "{ask}" cannot authorize another change at "{step}"."#),
        &format!(
            r#"Ask "{ask}" again in this round. Only a confirmed refusal with the same record, revision and values permits reuse."#
        ),
    )
}

fn sources(p: &Process, values: &Index<Sources>, path: &str) -> Sources {
    let source = p.direct_source(path).unwrap_or(path);
    let Some((id, _)) = source.split_once('.') else {
        return Sources::new();
    };
    if id == "start" && p.steps[&p.start].kind == Kind::Callable {
        return Sources::from([source.to_owned()]);
    }
    values.get(id).cloned().unwrap_or_default()
}

impl Plan {
    fn same_filing(&self, p: &Process, write: &Step, ask: &str, rule: &crate::Rounds) -> bool {
        let (Some(op), Some(question)) = (self.operation(write), p.source_step(ask)) else {
            return false;
        };
        if question.kind == Kind::Call
            || op.exclusive_key.is_none()
            || op.recovery.settlement != Some(crate::Settlement::ByKey)
            || op.recovery.protection != crate::Protection::BusinessKey
            || op.recovery.method != crate::Method::Lookup
        {
            return false;
        }
        let reviewed: BTreeSet<_> = question
            .inputs
            .values()
            .filter_map(Mapping::source)
            .filter_map(|s| p.direct_source(s))
            .collect();
        let unchanged = |path| {
            let Some(source) = p.direct_source(path).filter(|s| !rule.owns(s)) else {
                return false;
            };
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
        };
        write
            .inputs
            .keys()
            .all(|port| op.origins.contains_key(port))
            && write.sources().all(unchanged)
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
        for id in forward.order {
            let step = &p.steps[&id];
            let mut path = paths.remove(&id).unwrap_or_default();
            if step.kind == Kind::Callable {
                path.guards.insert(GUARD.into());
            }
            let trace = |field: &str| sources(p, &values, field);
            let mut used = if step.kind == Kind::Call {
                children[&step.reference].bind(step, &path.guards, trace)
            } else {
                let mut local = Uses::default();
                local.returns.extend(step.sources().flat_map(trace));
                if let Some(op) = self.operation(step) {
                    if op.activity == Activity::RequestDecision {
                        local.returns.insert(id.clone());
                    } else if op.activity.changes_register() {
                        local.writes.clone_from(&local.returns);
                        local.writes.extend(path.guards.iter().cloned());
                    }
                }
                local
            };
            used.returns.extend(path.guards.iter().cloned());
            if used.returns_round
                || used.returns.contains(&id) && p.rounds.values().any(|r| r.members.contains(&id))
            {
                from_round.insert(id.clone());
            }
            if used.returns_spent {
                path.spent.insert(id.clone(), id.clone());
            }
            for ask in &used.writes {
                let argument = ask.strip_prefix(GUARD);
                let producer = if argument.is_some() { "start" } else { ask };
                let unsafe_return = used.repeats.contains(ask)
                    || p.rounds.values().any(|r| {
                        r.members.contains(&id)
                            && !r.members.contains(producer)
                            && (!r
                                .back
                                .iter()
                                .all(|edge| forward.refusals[edge].contains(&id))
                                || !self.same_filing(p, step, producer, r))
                    });
                let duplicate = path.spent.insert(ask.clone(), id.clone()).is_some()
                    || used.twice.contains(ask);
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
                    }
                    if duplicate {
                        result.twice.insert(ask.clone());
                    }
                } else if unsafe_return || duplicate && from_round.contains(ask) {
                    return Err(reuse(ask, &id));
                }
            }

            // All alternatives, including the default, depend on the split.
            for edge in &step.outgoing {
                if let Some(c) = &p.routes[edge].condition {
                    path.guards.extend(trace(&c.field));
                }
            }
            if step.kind == Kind::End {
                if let Some(c) = self.callable(&p.id) {
                    let inputs = &mut used.returns;
                    let ret = &c.returns[&LocalId::new(&id).map_err(|_| invalid(&id))?];
                    inputs.extend(ret.fields.values().flat_map(|f| trace(&f.from)));
                    for source in ret.sources.values() {
                        if let Some(origins) = values.get(source.step.as_str()) {
                            inputs.extend(origins.iter().cloned());
                        }
                    }
                    result.returns_round |= inputs.iter().any(|a| from_round.contains(a));
                    result.returns_spent |= inputs
                        .iter()
                        .any(|a| !a.starts_with(GUARD) && path.spent.contains_key(a));
                    result.returns.extend(inputs.iter().cloned());
                }
            }
            values.insert(id.clone(), used.returns);
            let next = step
                .outgoing
                .iter()
                .filter(|e| !p.returning(e))
                .map(|e| &p.routes[e].target);
            for target in next.chain(p.events(&id)) {
                let arrival = paths.entry(target.clone()).or_default();
                arrival.guards.extend(path.guards.iter().cloned());
                for (ask, write) in &path.spent {
                    if arrival
                        .spent
                        .insert(ask.clone(), write.clone())
                        .is_some_and(|other| other != *write)
                        && p.steps[target].kind == Kind::Join
                    {
                        if from_round.contains(ask) {
                            return Err(reuse(ask, write));
                        }
                        if ask.starts_with(GUARD) {
                            result.twice.insert(ask.clone());
                        }
                    }
                }
            }
        }
        Ok(result)
    }
}
