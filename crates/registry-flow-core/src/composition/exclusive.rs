// SPDX-License-Identifier: Apache-2.0
//! Resolve exclusive commands against checked source fields before any arm
//! starts. Keys and approval references never enter the serialized plan.
use super::*;
use crate::{Activity, Control, Frame, Occurrence};

type Target = (String, String); // provider and native action

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Claim {
    target: Target,
    // None means a future reply local to a child, not an available input.
    source: Option<String>,
    per_item: bool,
}

#[derive(Clone, Debug)]
struct Command {
    frames: Vec<Frame>,
    procedure: String,
    step: String,
    member: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Summary {
    // At most one entry per distinct source, even if a called definition
    // occurs on many exclusive paths. Only unconditional paths can preclaim.
    claims: BTreeMap<Claim, Option<Command>>,
    approvals: BTreeSet<String>,
    groups: Index<Vec<(String, Command)>>,
}

#[derive(Default)]
struct Fork {
    keys: BTreeMap<Target, Index<BTreeSet<Option<String>>>>,
    approvals: Index<String>,
}

fn conflict(step: &Step) -> Diagnostic {
    problem("exclusive.conflict", &step.id,
        "These calls may spend the same business key or approval.",
        "Use independent confirmed keys and approvals in parallel arms. For item writes bind the original member identity to a per-item action approved by the owner.")
}

// The checked graph has exactly one enclosing arm at every step. Skip
// closed regions and never predict a choice, timeout or future reply.
fn regions<'a>(p: &'a Process, mut step: &'a Step) -> (Vec<(&'a str, &'a str, bool)>, bool) {
    let mut arms = Vec::new();
    let mut direct = true;
    while step.id != p.start {
        if step.kind == Kind::Join {
            step = &p.steps[&step.reference];
            continue;
        }
        if matches!(step.kind, Kind::Timer | Kind::Recheck) {
            direct = false;
            step = p.guarded(&step.id).unwrap();
            continue;
        }
        if p.rounds.contains_key(&step.id) {
            direct = false;
        }
        let edge = &p.routes[step.incoming.iter().find(|e| !p.returning(e)).unwrap()];
        step = &p.steps[&edge.source];
        if step.kind == Kind::Fork {
            arms.push((step.id.as_str(), edge.id.as_str(), direct));
        }
        if step.kind == Kind::Split || p.events(&step.id).next().is_some() {
            direct = false;
        }
    }
    (arms, direct)
}

fn argument<'a>(step: &'a Step, field: &str) -> Option<&'a str> {
    step.inputs.get(field.strip_prefix("start.")?)?.source()
}

impl Plan {
    fn exclusive_uses(&self, p: &Process, step: &Step) -> Checked<Summary> {
        let mut uses = Summary::default();
        let error = || conflict(step);
        if step.kind == Kind::Call {
            let c = self.composition.as_ref().unwrap();
            let child = &c.exclusive[&step.reference];
            for claim in &child.approvals {
                if let Some(input) = argument(step, claim).and_then(|a| p.direct_source(a)) {
                    uses.approvals.insert(input.to_owned());
                }
            }
            for (claim, command) in &child.claims {
                let mut claim = claim.clone();
                let mut command = command.clone();
                let mapped = claim.source.as_deref().and_then(|s| argument(step, s));
                if let Some(Control::Items { item, source, .. }) = &step.control {
                    let identity = step.item_identity().ok_or_else(error)?;
                    if !claim.per_item
                        || !child.approvals.is_empty()
                        || mapped.and_then(|m| m.split_once('.')) != Some((item.as_str(), identity))
                    {
                        return Err(error());
                    }
                    // One grant is for the original member, not the outer
                    // identity of another collection or a flattened path.
                    claim.per_item = false;
                    claim.source = p.direct_source(source).map(str::to_owned);
                    if let Some(cmd) = &mut command {
                        cmd.member = Some(identity.to_owned());
                        cmd.frames.insert(
                            0,
                            Frame::Item {
                                site: step.id.clone(),
                                key: String::new(),
                            },
                        );
                    }
                } else {
                    claim.source = mapped.and_then(|s| p.direct_source(s)).map(str::to_owned);
                }
                if let Some(cmd) = &mut command {
                    cmd.frames.insert(
                        usize::from(cmd.member.is_some()),
                        Frame::Call {
                            site: step.id.clone(),
                            target: step.reference.clone(),
                            digest: c.definitions[&step.reference].clone(),
                        },
                    );
                }
                uses.claims.insert(claim, command);
            }
        } else if let Some(op) = self.operation(step) {
            let Some(key) = &op.exclusive_key else {
                return Ok(uses);
            };
            let (alias, _) = step.reference.split_once('.').ok_or_else(error)?;
            let target = (
                self.contracts[alias].provider.clone(),
                op.settings.get("action").ok_or_else(error)?.clone(),
            );
            let source = step
                .inputs
                .get(key)
                .and_then(Mapping::source)
                .and_then(|s| p.direct_source(s))
                .ok_or_else(error)?;
            uses.claims.insert(
                Claim {
                    target,
                    source: Some(source.into()),
                    per_item: op.per_item,
                },
                Some(Command {
                    frames: Vec::new(),
                    procedure: p.id.clone(),
                    step: step.id.clone(),
                    member: None,
                }),
            );
            // Authority may be a required proof that is never disclosed
            // to the recipient, as well as a mapped approval reference.
            let inputs = op.origins.iter().filter_map(|(port, origin)| {
                let path = step.inputs.get(port)?.source()?;
                (op.inputs[port].kind == Type::Reference).then_some((origin, path))
            });
            let required = op
                .requires
                .iter()
                .zip(step.evidence_sources().iter().map(String::as_str));
            for (origin, path) in inputs.chain(required) {
                let source = p.direct_source(path).ok_or_else(error)?;
                let Some((id, _)) = source.split_once('.') else {
                    continue;
                };
                let producer = p.source_step(id).ok_or_else(error)?;
                if self
                    .operation(producer)
                    .is_some_and(|o| o.activity == Activity::RequestDecision)
                    || producer.kind == Kind::Callable
                        && self.contracts.values().any(|owner| {
                            origin.provider.as_ref() == Some(&owner.provider)
                                && origin
                                    .operation
                                    .as_ref()
                                    .and_then(|name| owner.operations.get(name.as_str()))
                                    .is_some_and(|variants| {
                                        variants
                                            .iter()
                                            .any(|o| o.activity == Activity::RequestDecision)
                                    })
                        })
                {
                    uses.approvals.insert(source.to_owned());
                }
            }
        }
        Ok(uses)
    }

    fn same_filing(&self, p: &Process, write: &Step, ask: &str, rule: &crate::Rounds) -> bool {
        let (Some(op), Some(question)) = (self.operation(write), p.source_step(ask)) else {
            return false;
        };
        if op.exclusive_key.is_none()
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

    /// Reusing a decision from outside a round requires a proof on every
    /// return. A conflict changes the revision, so only a settled refusal
    /// of the same write can qualify. Origin groups still bind the read.
    pub(crate) fn check_round_approvals(
        &self,
        p: &Process,
        refusals: &Index<BTreeSet<String>>,
    ) -> Checked<()> {
        for rule in p.rounds.values() {
            for id in &rule.members {
                let step = &p.steps[id];
                if step.kind != Kind::Call
                    && self
                        .operation(step)
                        .is_none_or(|op| op.activity != Activity::RunRegistryAction)
                {
                    continue;
                }
                let mut uses = self.exclusive_uses(p, step)?;
                if step.kind == Kind::Service {
                    // A decision still comes from the officer if a contract
                    // leaves a port unconstrained. Such a port cannot prove
                    // that the inputs are the ones the officer was shown.
                    for source in step.sources().filter_map(|s| p.direct_source(s)) {
                        if source
                            .split_once('.')
                            .and_then(|(id, _)| p.source_step(id))
                            .and_then(|s| self.operation(s))
                            .is_some_and(|o| o.activity == Activity::RequestDecision)
                        {
                            uses.approvals.insert(source.to_owned());
                        }
                    }
                }
                for approval in uses.approvals.iter().filter(|a| !rule.owns(a)) {
                    let ask = approval.split_once('.').ok_or_else(|| conflict(step))?.0;
                    let unchanged = self.same_filing(p, step, ask, rule);
                    if !unchanged || !rule.back.iter().all(|edge| refusals[edge].contains(id)) {
                        return Err(problem(
                            "round.approval",
                            id,
                            &format!(
                                r#"The approval from "{ask}" cannot authorize "{id}" in another round."#
                            ),
                            &format!(
                                r#"Ask "{ask}" again in this round. Only a confirmed refusal with the same record, revision and values permits reuse."#
                            ),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn exclusive_for(&self, p: &Process) -> Checked<Summary> {
        let mut result = Summary::default();
        let mut forks = Index::<Fork>::new();
        for step in p
            .steps
            .values()
            .filter(|s| matches!(s.kind, Kind::Service | Kind::Call))
        {
            let uses = self.exclusive_uses(p, step)?;
            if uses.claims.is_empty() {
                continue;
            }
            let (arms, direct) = regions(p, step);
            for approval in uses.approvals {
                for &(site, edge, _) in &arms {
                    let id = approval.split_once('.').ok_or_else(|| conflict(step))?.0;
                    let producer = if id == "start" { approval.as_str() } else { id };
                    if forks
                        .entry(site.into())
                        .or_default()
                        .approvals
                        .insert(producer.into(), edge.into())
                        .is_some_and(|old| old != edge)
                    {
                        return Err(conflict(step));
                    }
                }
                result.approvals.insert(approval);
            }
            for (claim, mut command) in uses.claims {
                let mut group =
                    matches!(step.control, Some(Control::Items { .. })).then_some(step.id.as_str());
                let source = claim.source.as_deref();
                let producer = source
                    .and_then(|s| s.split_once('.'))
                    .and_then(|(id, _)| p.source_step(id));
                let local = producer
                    .filter(|s| s.id != p.start)
                    .map(|s| regions(p, s).0)
                    .unwrap_or_default();
                for &(site, edge, unconditional) in &arms {
                    let available = unconditional
                        && source.is_some()
                        && command.is_some()
                        && !local.iter().any(|(fork, _, _)| *fork == site);
                    let known = source.filter(|_| available).map(str::to_owned);
                    let peers = forks
                        .entry(site.into())
                        .or_default()
                        .keys
                        .entry(claim.target.clone())
                        .or_default();
                    if peers.iter().any(|(other, keys)| {
                        other != edge
                            && (known.is_none() || keys.contains(&None) || keys.contains(&known))
                    }) {
                        return Err(conflict(step));
                    }
                    peers.entry(edge.into()).or_default().insert(known);
                    if available {
                        group = Some(site);
                        command.as_mut().unwrap().frames.insert(
                            0,
                            Frame::Branch {
                                site: site.into(),
                                edge: edge.into(),
                            },
                        );
                    }
                }
                if let Some(site) = group {
                    if let (Some(key), Some(command)) = (source, command.take()) {
                        result
                            .groups
                            .entry(site.into())
                            .or_default()
                            .push((key.into(), command));
                    }
                }
                if !direct || producer.is_none_or(|s| s.id != p.start) {
                    command = None;
                }
                result
                    .claims
                    .entry(claim)
                    .and_modify(|prior| *prior = None)
                    .or_insert(command);
            }
        }
        Ok(result)
    }

    /// The caller invokes this once at fork or item entry. Unconditional
    /// claims have one group, including across nested calls and forks.
    pub(crate) fn exclusive_group(
        &self,
        process: &Process,
        at: &Occurrence,
        values: &Index<Value>,
    ) -> Checked<Vec<(Occurrence, String, Value)>> {
        let mut claims = Vec::new();
        let checked = &self.composition.as_ref().unwrap().exclusive[&process.id];
        let error = || conflict(&process.steps[&at.step]);
        for (source, command) in checked.groups.get(&at.step).into_iter().flatten() {
            let input = values.get(source).ok_or_else(error)?;
            let mut add = |value: &Value| -> Checked<()> {
                let mut future = at.clone();
                future.step.clone_from(&command.step);
                for frame in &command.frames {
                    let mut frame = frame.clone();
                    if let Frame::Item { key, .. } = &mut frame {
                        *key = value.as_str().ok_or_else(error)?.to_owned();
                    }
                    future.scope.push(frame);
                }
                claims.push((future, command.procedure.clone(), value.clone()));
                Ok(())
            };
            if let Some(member) = &command.member {
                for row in input.as_array().ok_or_else(error)? {
                    add(row.get(member).ok_or_else(error)?)?;
                }
            } else {
                add(input)?;
            }
        }
        Ok(claims)
    }
}
