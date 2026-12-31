// SPDX-License-Identifier: Apache-2.0
//! Remove return arrows from the forward proof. A merge dominates its whole
//! round, so another visit has exactly the same outside inputs as the first.
use super::*;
use crate::{Control, Rounds};

fn invalid(at: &str, step: &str, why: &str, fix: &str) -> Diagnostic {
    problem("route.invalid", at, &format!("At \"{step}\", {why}."), fix)
}

fn entry(site: &str) -> Diagnostic {
    invalid(
        site,
        site,
        "another path enters the middle of a round",
        "Take every entry through the same merge. Keep nested rounds wholly inside their parent.",
    )
}

pub(super) fn parallel(site: &str) -> Diagnostic {
    invalid(site, site, "an arrow back would cross an open parallel branch",
        "Join all parallel branches before returning to the merge. Keep both ends outside the branches.")
}

pub(super) fn limit(site: &str) -> Diagnostic {
    invalid(
        site,
        site,
        "the round limit is missing or out of range",
        "Set flow:maximumRounds to a whole number from 2 to 10000, counting the first round.",
    )
}

fn declaration(site: &str, rule: &Rounds, step: &Step) -> Checked<()> {
    if step.outgoing.len() != 2 || !step.outgoing.contains(&rule.exhausted) {
        return Err(invalid(site, site, "the last round has no distinct path",
            "Draw two outgoing arrows. Set flow:exhausted to the arrow to take after the last round."));
    }
    Ok(())
}

impl Process {
    pub(crate) fn returning(&self, edge: &str) -> bool {
        self.rounds
            .get(&self.routes[edge].target)
            .is_some_and(|r| r.back.contains(edge))
    }

    /// Keep a projection only while its producing step belongs to this visit.
    pub(crate) fn leaves<'a>(
        &'a self,
        from: &'a str,
        to: &'a str,
    ) -> impl Iterator<Item = &'a Rounds> {
        self.rounds
            .values()
            .filter(move |r| r.members.contains(from) && !r.members.contains(to))
    }

    pub(super) fn check_rounds(&mut self, errors: &mut Vec<Diagnostic>) -> Checked<()> {
        // Find every edge to an ancestor, including paths via boundary events.
        let exits = |id: &str| {
            self.steps[id]
                .outgoing
                .iter()
                .map(|edge| (Some(edge), self.routes[edge].target.as_str()))
                .chain(self.events(id).map(|event| (None, event.as_str())))
                .collect::<Vec<_>>()
                .into_iter()
        };
        let mut seen = BTreeSet::from([self.start.as_str()]);
        let mut path = vec![(self.start.as_str(), exits(&self.start))];
        let mut backs = Vec::new();
        while let Some((_, left)) = path.last_mut() {
            let Some((arrow, next)) = left.next() else {
                path.pop();
                continue;
            };
            if let Some(edge) = arrow.filter(|_| path.iter().any(|(id, _)| *id == next)) {
                if self.rounds.contains_key(next) {
                    backs.push((next.to_owned(), edge.clone()));
                } else {
                    let fix = if self.steps[next].kind == Kind::Merge {
                        "Set flow:maximumRounds on the merge and name a drawn exit with flow:exhausted in v1alpha2."
                    } else {
                        "Put an exclusive merge before this step and return to it. Set flow:maximumRounds and flow:exhausted in v1alpha2."
                    };
                    errors.push(problem(
                        "route.invalid",
                        edge,
                        &format!("An arrow leads back to \"{next}\" without a bounded merge."),
                        fix,
                    ));
                    if self.steps[next].kind != Kind::Merge {
                        return Err(errors.pop().unwrap());
                    }
                    backs.push((next.to_owned(), edge.clone()));
                }
            } else if seen.insert(next) {
                path.push((next, exits(next)));
            }
        }
        for (id, edge) in backs {
            // Keep checking the forward paths of an incomplete drawing.
            // A missing declaration already has an error and cannot run.
            self.rounds
                .entry(id)
                .or_insert_with(|| Rounds {
                    maximum_rounds: 0,
                    exhausted: String::new(),
                    members: BTreeSet::new(),
                    back: BTreeSet::new(),
                })
                .back
                .insert(edge);
        }
        for (site, rule) in &self.rounds {
            if rule.maximum_rounds == 0 && rule.exhausted.is_empty() {
                continue;
            }
            if let Err(d) = declaration(site, rule, &self.steps[site]) {
                errors.push(d);
            }
        }

        // Natural loop: follow predecessors of every return up to the
        // header. Reaching the start without it proves a second entrance.
        for (site, rule) in &self.rounds {
            if rule.back.is_empty() {
                return Err(invalid(
                    site,
                    site,
                    "no arrow leads back to this merge",
                    "Draw an arrow back, or remove both round attributes and the extra exit.",
                ));
            }
        }
        let mut regions = Index::<BTreeSet<String>>::new();
        for (site, rule) in &self.rounds {
            let mut members = BTreeSet::from([site.clone()]);
            let mut todo: Vec<_> = rule.back.iter().map(|e| &self.routes[e].source).collect();
            while let Some(id) = todo.pop() {
                if id == &self.start {
                    return Err(entry(site));
                }
                if members.insert(id.clone()) {
                    todo.extend(
                        self.steps[id]
                            .incoming
                            .iter()
                            .map(|e| &self.routes[e].source),
                    );
                    if matches!(self.steps[id].kind, Kind::Timer | Kind::Recheck) {
                        todo.push(&self.guarded(id).ok_or_else(|| graph(id))?.id);
                    }
                }
            }
            // A boundary event may be the only return. The guarded step's
            // normal result still belongs to this visit until its split.
            let splits: Vec<_> = members
                .iter()
                .filter(|id| self.events(id).next().is_some())
                .flat_map(|id| &self.steps[id].outgoing)
                .map(|edge| &self.routes[edge].target)
                .filter(|target| self.steps[*target].kind == Kind::Split)
                .cloned()
                .collect();
            members.extend(splits);
            if self.steps[&self.start].kind == Kind::Callable && members.contains("start") {
                return Err(invalid(
                    "start",
                    "start",
                    "this name belongs to the procedure inputs",
                    "Keep start for the procedure inputs and rename this step.",
                ));
            }
            if self
                .routes
                .get(&rule.exhausted)
                .is_some_and(|route| members.contains(&route.target))
                || !members.iter().any(|id| {
                    self.steps[id]
                        .outgoing
                        .iter()
                        .any(|e| e != &rule.exhausted && !members.contains(&self.routes[e].target))
                        || self.events(id).any(|event| !members.contains(event))
                })
            {
                return Err(invalid(
                    site,
                    site,
                    "the round has no ordinary exit",
                    "Draw another way out as well as the path after the last round.",
                ));
            }
            if regions.values().any(|other| {
                !members.is_disjoint(other)
                    && !members.is_subset(other)
                    && !other.is_subset(&members)
            }) {
                return Err(entry(site));
            }
            regions.insert(site.clone(), members);
        }
        for (id, members) in regions {
            self.rounds.get_mut(&id).unwrap().members = members;
        }
        Ok(())
    }
}

impl Rounds {
    pub(crate) fn owns(&self, path: &str) -> bool {
        path.split_once('.')
            .is_some_and(|(id, _)| self.members.contains(id))
    }
}

/// Can this step finish without any request or wait? A list may be empty.
/// A child procedure is already checked when the caller reaches this point.
pub(super) fn automatic(plan: &Plan, step: &Step) -> bool {
    match step.kind {
        Kind::User | Kind::Service | Kind::Wait => false,
        Kind::Call if !matches!(step.control, Some(Control::Items { .. })) => plan
            .processes
            .get(&step.reference)
            .is_none_or(|p| p.automatic),
        _ => true,
    }
}

pub(super) fn automatic_return(site: &str) -> Diagnostic {
    invalid(
        site,
        site,
        "a round can start again without a pause",
        "Put a question, request or wait on every way back to the merge.",
    )
}

pub(super) fn information_field() -> Fields {
    Fields::from([(
        "previousReason".into(),
        Field {
            kind: Type::String,
            maximum_length: Some(registry_platform_yaml::BoundedU32::new(8).unwrap()),
            optional: true,
            basis: Basis::Derived,
            ..Field::default()
        },
    )])
}

/// Only a display port can receive the previous refusal. Checking the first
/// use also rules out laundering it through a local projection or a call.
pub(super) fn information(plan: &Plan, p: &Process, step: &Step) -> Checked<()> {
    let reason = |source: &str| {
        source
            .split_once('.')
            .is_some_and(|(id, field)| field == "previousReason" && p.rounds.contains_key(id))
    };
    let refuse = |at: &str| {
        problem(
            "round.information",
            at,
            &format!(
                "The previous refusal at \"{}\" is information only.",
                step.id
            ),
            "Use previousReason only as an optional display field in a question or message.",
        )
    };
    for (name, value) in &step.inputs {
        if value.source().is_some_and(reason)
            && !plan.operation(step).is_some_and(|op| {
                (op.activity.human() || op.activity == Activity::SendMessage)
                    && !op.origins.contains_key(name)
                    && !op.correlates.values().any(|v| v == name)
                    && op.exclusive_key.as_ref() != Some(name)
            })
        {
            return Err(refuse(&format!("{}.{name}", step.id)));
        }
    }
    if step.outgoing.iter().any(|e| {
        p.routes[e]
            .condition
            .as_ref()
            .is_some_and(|c| reason(&c.field))
    }) || matches!(&step.wait, Some(crate::Wait::Field(path)) if reason(path))
        || matches!(&step.control, Some(Control::Items { source, .. }) if reason(source))
    {
        return Err(refuse(&step.id));
    }
    Ok(())
}
