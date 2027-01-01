// SPDX-License-Identifier: Apache-2.0
//! Which proposed value can decide whether an outside effect happens?
//!
//! Follow each value back through calculations, tables and called procedures,
//! even where the checker calls the result derived. A branch matters to an
//! action when one of its exits always leads there and another can avoid it.
//! This also finds a suggestion that goes around an office check. A confirmed
//! answer ends the search, even if a proposed value selected what was read.
//! Explain only. The checker accepts these routes.
use super::{dispatch, list};
use crate::{
    local::{Local, Transform},
    Basis, Control, Field, Index, Kind, Mapping, Method, Operation, Origin, Plan, Process, Step,
    Type,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

type Names = BTreeSet<String>;
/// The step of this section and the action it runs, here or in a procedure.
type Site = (String, String);

/// Where a value comes from, separately for the members of a collection.
#[derive(Clone, Default)]
struct Trace {
    own: Names,
    members: Index<Names>,
}

impl Trace {
    fn all(&self) -> Names {
        let mut names = self.own.clone();
        names.extend(self.members.values().flatten().cloned());
        names
    }

    fn member(&self, name: &str) -> Names {
        let mut names = self.own.clone();
        names.extend(self.members.get(name).into_iter().flatten().cloned());
        names
    }
}

impl From<Names> for Trace {
    fn from(own: Names) -> Self {
        Self {
            own,
            members: Index::new(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Reason {
    sources: Names,
    process: String,
    at: String,
    how: String,
    again: bool,
    way: Way,
}

/// What lies between a place in the drawing and an action.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Way {
    /// The office questions that are always answered first.
    offices: Rc<Names>,
    /// No further branch can prevent the action.
    certain: bool,
}

impl Way {
    fn then(&self, next: &Self) -> Self {
        let offices = match (self.offices.is_empty(), next.offices.is_empty()) {
            (_, true) => self.offices.clone(),
            (true, _) => next.offices.clone(),
            _ => Rc::new(self.offices.union(&next.offices).cloned().collect()),
        };
        Self {
            offices,
            certain: self.certain && next.certain,
        }
    }

    fn or(&self, other: &Self) -> Self {
        Self {
            offices: Rc::new(self.offices.intersection(&other.offices).cloned().collect()),
            certain: self.certain && other.certain,
        }
    }
}

impl Reason {
    /// Everything that this reason allows was allowed by the earlier one too.
    fn within(&self, earlier: &Self) -> bool {
        self.sources.is_subset(&earlier.sources)
            && (&self.process, &self.at, &self.how, self.again)
                == (&earlier.process, &earlier.at, &earlier.how, earlier.again)
            && self.way.offices.is_superset(&earlier.way.offices)
            && (earlier.way.certain || !self.way.certain)
    }
}

struct Action<'a> {
    provider: &'a str,
    operation: &'a Operation,
    decisions: Vec<String>,
}

#[derive(Default)]
struct Section {
    reasons: BTreeMap<Site, BTreeSet<Reason>>,
    actions: Names,
    fields: Index<Trace>,
    /// The proposed values behind each end.
    outcomes: Index<Names>,
    /// The way from the start to each action.
    ways: Index<Way>,
    /// The office questions on every route through this process.
    offices: Rc<Names>,
}

impl Section {
    /// Two places that run one action keep only what both of them pass.
    fn passes(&mut self, action: &str, way: Way) {
        let way = self.ways.get(action).map_or(way.clone(), |w| w.or(&way));
        self.ways.insert(action.to_owned(), way);
    }

    fn outcome(&self) -> Names {
        self.outcomes.values().flatten().cloned().collect()
    }
}

/// All values that can decide an action, for every section of a review.
pub(super) struct Influences<'a> {
    plan: &'a Plan,
    actions: Index<Action<'a>>,
    sections: Index<Section>,
}

impl<'a> Influences<'a> {
    pub(super) fn of(plan: &'a Plan) -> Self {
        let mut all = Self {
            plan,
            actions: Index::new(),
            sections: Index::new(),
        };
        for id in plan.processes.keys() {
            all.visit(id);
        }
        all
    }

    // The checker has refused recursive calls.
    fn visit(&mut self, id: &str) {
        if self.sections.contains_key(id) {
            return;
        }
        let plan = self.plan;
        let p = &plan.processes[id];
        for step in p.steps.values().filter(|s| s.kind == Kind::Call) {
            self.visit(&step.reference);
        }
        let mut section = Section::default();
        for step in p.steps.values() {
            if let Some((provider, operation)) =
                dispatch(plan, step).filter(|(_, op)| op.recovery.method != Method::Read)
            {
                let key = format!("{id}.{}", step.id);
                let decisions = decisions(plan, step, operation);
                section.actions.insert(key.clone());
                self.actions.insert(
                    key,
                    Action {
                        provider,
                        operation,
                        decisions,
                    },
                );
            } else if step.kind == Kind::Call {
                let child = &self.sections[&step.reference];
                section.actions.extend(child.actions.iter().cloned());
            }
        }
        let mut walk = Walk::new(plan, p, &self.sections);
        walk.reasons(&mut section);
        self.sections.insert(id.to_owned(), section);
    }

    // A procedure that declares an input as confirmed or derived has nothing
    // to explain by itself. Its caller still sees the value it passed.
    fn proposed(&self, name: &str) -> bool {
        let mut parts = name.split('.');
        let (Some(process), Some("start"), Some(field)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return true;
        };
        if self.plan.callable(process).is_none() {
            return true;
        }
        let member = parts.next();
        self.plan.processes[process]
            .input
            .get(field)
            .is_some_and(|f| {
                f.basis == Basis::Proposed
                    || f.items.as_ref().is_some_and(|row| match member {
                        Some(name) => row.get(name).is_some_and(steers),
                        None => false,
                    })
            })
    }

    fn sites(&self, process: &str, step: Option<&str>) -> BTreeMap<&Site, Vec<Reason>> {
        let Some(section) = self.sections.get(process) else {
            return BTreeMap::new();
        };
        section
            .reasons
            .iter()
            .filter(|(site, _)| step.is_none_or(|step| site.0 == step))
            .filter_map(|(site, reasons)| {
                let shown: Vec<_> = reasons
                    .iter()
                    .filter_map(|reason| {
                        let mut reason = reason.clone();
                        reason.sources.retain(|name| self.proposed(name));
                        (!reason.sources.is_empty()).then_some(reason)
                    })
                    .collect();
                (!shown.is_empty()).then_some((site, shown))
            })
            .collect()
    }

    fn what(&self, process: &str, (step, key): &Site, again: bool) -> String {
        let action = &self.actions[key];
        let verb = if action.operation.activity.human() {
            format!("asks staff at {}", action.operation.recipient)
        } else {
            "runs".into()
        };
        let again = if again { " again" } else { "" };
        let from = if *key == format!("{process}.{step}") {
            String::new()
        } else {
            format!(", called from {step}")
        };
        format!("whether {key} {verb}{again}{from}")
    }

    fn sentence(&self, process: &str, site: &Site, reasons: &[Reason]) -> String {
        let action = &self.actions[&site.1];
        let count = reasons
            .iter()
            .flat_map(|r| &r.sources)
            .collect::<BTreeSet<_>>();
        let mut text = format!(
            "{} can decide {}.",
            if count.len() == 1 {
                "A proposed value"
            } else {
                "Proposed values"
            },
            self.what(process, site, reasons.iter().all(|r| r.again))
        );
        for reason in reasons {
            let at = if reason.process == process {
                reason.at.clone()
            } else {
                format!("{}.{}", reason.process, reason.at)
            };
            text.push_str(&format!(
                " {} {} at {at}, {}.",
                list(&reason.sources),
                if reason.sources.len() == 1 {
                    "decides"
                } else {
                    "decide"
                },
                reason.how
            ));
        }
        if !action.operation.activity.human() {
            text.push_str(&if action.decisions.is_empty() {
                format!(
                    " The {} contract requires no office decision.",
                    action.provider
                )
            } else {
                format!(
                    " The {} contract requires the office decision {}.",
                    action.provider,
                    action.decisions.join(" and ")
                )
            });
        }
        text
    }

    /// The sentences about one step, including the work of a called procedure.
    pub(super) fn statements(&self, process: &str, step: &str) -> Vec<String> {
        self.sites(process, Some(step))
            .into_iter()
            .map(|(site, reasons)| self.sentence(process, site, &reasons))
            .collect()
    }

    /// Compare one section with its earlier version. A question to an office
    /// authorizes nothing, so a new influence on it is no risk.
    pub(super) fn changes(&self, old: &Self, process: &str) -> Vec<(bool, String)> {
        let names = |reasons: &[Reason]| {
            reasons
                .iter()
                .flat_map(|r| r.sources.iter().cloned())
                .collect::<Names>()
        };
        let (before, after) = (old.sites(process, None), self.sites(process, None));
        let mut notes = Vec::new();
        for (site, reasons) in &after {
            let human = |all: &Self| {
                let action = all.actions.get(&site.1);
                action.is_some_and(|a| a.operation.activity.human())
            };
            let risk = !human(self);
            // The same step asked an office before, and now it acts.
            let earlier = before
                .get(site)
                .filter(|_| !risk || !human(old))
                .cloned()
                .unwrap_or_default();
            let added: Vec<_> = names(reasons)
                .difference(&names(&earlier))
                .cloned()
                .collect();
            let text = self.sentence(process, site, reasons);
            if !added.is_empty() {
                notes.push((risk, format!("New influence of {}. {text}", list(added))));
                continue;
            }
            let wider: Vec<_> = reasons
                .iter()
                .filter(|now| !earlier.iter().any(|then| now.within(then)))
                .collect();
            if wider.is_empty() {
                continue;
            }
            let values: Names = wider.iter().flat_map(|r| &r.sources).cloned().collect();
            let mut text = format!("Changed influence of {}. {text}", list(values));
            let same = |now: &Reason| {
                let (process, at) = (now.process.clone(), now.at.clone());
                earlier
                    .iter()
                    .filter(move |then| then.process == process && then.at == at)
            };
            let lost: Names = wider
                .iter()
                .flat_map(|now| {
                    same(now).flat_map(|then| then.way.offices.difference(&now.way.offices))
                })
                .cloned()
                .collect();
            if !lost.is_empty() {
                text.push_str(&format!(
                    " {} {} no longer always answered first.",
                    list(&lost),
                    if lost.len() == 1 { "is" } else { "are" }
                ));
            } else if wider
                .iter()
                .any(|now| now.way.certain && same(now).any(|then| !then.way.certain))
            {
                text.push_str(" No further condition follows now.");
            }
            notes.push((risk, text));
        }
        for (site, reasons) in &before {
            let now = after.get(site).map(|r| names(r)).unwrap_or_default();
            let gone: Vec<_> = names(reasons).difference(&now).cloned().collect();
            if !gone.is_empty() {
                notes.push((
                    false,
                    format!(
                        "{} no longer {} {}.",
                        list(&gone),
                        if gone.len() == 1 { "decides" } else { "decide" },
                        old.what(process, site, reasons.iter().all(|r| r.again))
                    ),
                ));
            }
        }
        notes
    }
}

/// An optional input cannot demand anything, so its origin does not count.
fn decisions(plan: &Plan, step: &Step, op: &Operation) -> Vec<String> {
    let inputs = op
        .origins
        .iter()
        .filter(|(port, _)| {
            step.inputs.contains_key(*port) && op.inputs.get(*port).is_some_and(|f| !f.optional)
        })
        .map(|(_, origin)| origin);
    let names: Names = op
        .requires
        .iter()
        .chain(inputs)
        .filter(|origin| plan.decision_origin(origin))
        .map(|origin| {
            let code = match &origin.code {
                Some(code) => format!(", which must be {code}"),
                None if answer(plan, origin) => ", with any answer, also a refusal".into(),
                None => String::new(),
            };
            format!(
                "{}.{}.{}{code}",
                origin.provider.as_deref().unwrap_or_default(),
                origin.operation.as_deref().unwrap_or_default(),
                origin.field
            )
        })
        .collect();
    names.into_iter().collect()
}

/// This field holds the answer itself, not a receipt for it.
fn answer(plan: &Plan, origin: &Origin) -> bool {
    plan.contracts
        .values()
        .filter(|owner| origin.provider.as_ref() == Some(&owner.provider))
        .filter_map(|owner| owner.operations.get(origin.operation.as_deref()?))
        .flatten()
        .filter_map(|op| op.outputs.get(&origin.field))
        .any(|field| field.kind == Type::Code)
}

fn steers(field: &Field) -> bool {
    field.basis == Basis::Proposed
        || field
            .items
            .as_ref()
            .is_some_and(|row| row.values().any(steers))
}

/// One way to leave a step, by its arrow or an event on its edge.
struct Exit<'a> {
    name: &'a str,
    target: &'a str,
    back: bool,
}

struct Walk<'a> {
    plan: &'a Plan,
    p: &'a Process,
    sections: &'a Index<Section>,
    traces: Index<Trace>,
    /// The office questions that each step asks, here or in a procedure.
    offices: Vec<String>,
    asked: BTreeMap<&'a str, Vec<u64>>,
    entries: BTreeMap<&'a str, Vec<(&'a str, bool)>>,
    // Every action and every branch asks for the same few walks again.
    avoided: RefCell<Index<Rc<BTreeSet<&'a str>>>>,
    answered: RefCell<Answered<'a>>,
}

/// One bit for each office question, by the steps of the start.
type Answered<'a> = BTreeMap<BTreeSet<&'a str>, Rc<BTreeMap<&'a str, Vec<u64>>>>;

impl<'a> Walk<'a> {
    fn new(plan: &'a Plan, p: &'a Process, sections: &'a Index<Section>) -> Self {
        let mut walk = Self {
            plan,
            p,
            sections,
            traces: Index::new(),
            offices: Vec::new(),
            asked: BTreeMap::new(),
            entries: BTreeMap::new(),
            avoided: RefCell::default(),
            answered: RefCell::default(),
        };
        let mut asked = BTreeMap::<&str, Names>::new();
        for (id, step) in &p.steps {
            let names = match step.kind {
                // An empty list asks nobody.
                Kind::Call if matches!(step.control, Some(Control::Items { .. })) => Names::new(),
                Kind::Call => sections[&step.reference].offices.as_ref().clone(),
                _ => dispatch(plan, step)
                    .filter(|(_, op)| op.activity.human())
                    .map(|_| [format!("{}.{id}", p.id)].into())
                    .unwrap_or_default(),
            };
            if !names.is_empty() {
                asked.insert(id, names);
            }
            for exit in walk.exits(id) {
                let entry = (id.as_str(), exit.back);
                walk.entries.entry(exit.target).or_default().push(entry);
            }
        }
        let all: Names = asked.values().flatten().cloned().collect();
        walk.offices = all.into_iter().collect();
        for (id, names) in asked {
            let mut bits = vec![0; walk.offices.len().div_ceil(64)];
            for (i, name) in walk.offices.iter().enumerate() {
                bits[i / 64] |= u64::from(names.contains(name)) << (i % 64);
            }
            walk.asked.insert(id, bits);
        }
        walk
    }

    fn exits(&self, step: &str) -> Vec<Exit<'a>> {
        let p = self.p;
        let step = &p.steps[step];
        step.outgoing
            .iter()
            .map(|edge| Exit {
                name: edge,
                target: &p.routes[edge].target,
                back: p.returning(edge),
            })
            .chain(p.events(&step.id).map(|event| Exit {
                name: event,
                target: event,
                back: false,
            }))
            .collect()
    }

    /// The steps from which a run can still reach this one.
    fn leading(&self, target: &str, forward: bool) -> BTreeSet<&'a str> {
        self.backward([target].into(), |back| forward && back, None)
    }

    /// The steps from which a run can finish without this one. Both rounds
    /// and repeated calls are bounded, so each of them also ends.
    fn avoiding(&self, target: &str) -> Rc<BTreeSet<&'a str>> {
        if let Some(known) = self.avoided.borrow().get(target) {
            return known.clone();
        }
        let ends = self
            .p
            .steps
            .values()
            .filter(|s| s.kind == Kind::End && s.id != target)
            .map(|s| s.id.as_str())
            .collect();
        let found = Rc::new(self.backward(ends, |_| false, Some(target)));
        let key = target.to_owned();
        self.avoided.borrow_mut().insert(key, found.clone());
        found
    }

    fn backward(
        &self,
        from: BTreeSet<&str>,
        ignored: impl Fn(bool) -> bool,
        without: Option<&str>,
    ) -> BTreeSet<&'a str> {
        let mut found = BTreeSet::new();
        let mut todo: Vec<&'a str> = self
            .p
            .steps
            .keys()
            .map(String::as_str)
            .filter(|id| from.contains(id))
            .collect();
        while let Some(id) = todo.pop() {
            if Some(id) != without && found.insert(id) {
                let entries = self.entries.get(id).into_iter().flatten();
                todo.extend(
                    entries
                        .filter(|(_, back)| !ignored(*back))
                        .map(|(id, _)| id),
                );
            }
        }
        found
    }

    /// The branches that decide this step, and the branches that decide them.
    fn deciders(
        &self,
        step: &str,
        direct: &mut BTreeMap<&'a str, Vec<&'a str>>,
    ) -> BTreeSet<&'a str> {
        let mut found = BTreeSet::new();
        let Some((step, _)) = self.p.steps.get_key_value(step) else {
            return found;
        };
        let mut todo = vec![step.as_str()];
        while let Some(id) = todo.pop() {
            let branches = direct.entry(id).or_insert_with(|| {
                let avoiding = self.avoiding(id);
                self.p
                    .steps
                    .keys()
                    .filter(|branch| {
                        let exits = self.exits(branch);
                        let avoided = exits.iter().filter(|e| avoiding.contains(e.target)).count();
                        avoided > 0 && avoided < exits.len()
                    })
                    .map(String::as_str)
                    .collect()
            });
            for branch in branches.iter() {
                if found.insert(*branch) {
                    todo.push(branch);
                }
            }
        }
        found
    }

    /// The proposed values behind one branch. A fork takes every arm, a round
    /// counts, and a deadline is confirmed by its owner.
    fn branch(&mut self, step: &str) -> Names {
        let p = self.p;
        let step = &p.steps[step];
        if let Some(recheck) = p.rechecks.get(&step.id) {
            return self.trace(recheck.field()).all();
        }
        let conditions: Vec<_> = step
            .outgoing
            .iter()
            .filter_map(|edge| p.routes[edge].condition.as_ref())
            .collect();
        let Some(first) = conditions.first() else {
            return Names::new();
        };
        self.reached(&first.field, conditions.iter().map(|c| c.code.as_str()))
            .unwrap_or_else(|| self.trace(&first.field).all())
    }

    /// Only the ends that a branch asks about, if it asks for the outcome of
    /// one called procedure. The last pass of a repeated call has no own end.
    fn reached<'c>(&mut self, path: &str, codes: impl Iterator<Item = &'c str>) -> Option<Names> {
        let (id, "outcome") = path.split_once('.')? else {
            return None;
        };
        let step = self.p.source_step(id).filter(|s| s.kind == Kind::Call)?;
        if step.control.is_some() {
            return None;
        }
        let outcomes = &self.sections[&step.reference].outcomes;
        let mut names = Names::new();
        for code in codes {
            names.extend(outcomes.get(code)?.iter().cloned());
        }
        Some(self.received(step, &names))
    }

    /// The office questions that every run has answered on its way from these
    /// steps to each later one. A join waits for all of its arms.
    fn asked_before(&self, from: &BTreeSet<&'a str>) -> Rc<BTreeMap<&'a str, Vec<u64>>> {
        if let Some(known) = self.answered.borrow().get(from) {
            return known.clone();
        }
        let mut entries = BTreeMap::<&str, Vec<(&str, bool)>>::new();
        let mut seen = BTreeSet::new();
        let mut order = Vec::new();
        let mut todo: Vec<_> = from.iter().map(|id| (*id, false)).collect();
        while let Some((id, left)) = todo.pop() {
            if left {
                order.push(id);
            } else if seen.insert(id) {
                todo.push((id, true));
                for exit in self.exits(id) {
                    // An event leaves the question without its answer.
                    let answered = self.p.routes.contains_key(exit.name);
                    entries.entry(exit.target).or_default().push((id, answered));
                    todo.push((exit.target, false));
                }
            }
        }
        // Start with every office and remove what some route leaves out.
        let none = vec![0; self.offices.len().div_ceil(64)];
        let mut before: BTreeMap<&str, Vec<u64>> = order
            .iter()
            .map(|id| (*id, none.iter().map(|_| u64::MAX).collect()))
            .collect();
        for id in from {
            before.insert(id, none.clone());
        }
        let mut stable = none.is_empty();
        while !stable {
            stable = true;
            for id in order.iter().rev().filter(|id| !from.contains(*id)) {
                let join = self.p.steps[*id].kind == Kind::Join;
                let mut names = vec![if join { 0 } else { u64::MAX }; none.len()];
                for (step, answered) in &entries[id] {
                    let asked = self.asked.get(step).filter(|_| *answered).unwrap_or(&none);
                    for ((name, old), new) in names.iter_mut().zip(&before[step]).zip(asked) {
                        *name = if join {
                            *name | old | new
                        } else {
                            *name & (old | new)
                        };
                    }
                }
                if before[id] != names {
                    before.insert(id, names);
                    stable = false;
                }
            }
        }
        let before = Rc::new(before);
        let key = from.clone();
        self.answered.borrow_mut().insert(key, before.clone());
        before
    }

    fn names(&self, answered: &[u64]) -> Names {
        let has = |i: &usize| answered[i / 64] >> (i % 64) & 1 == 1;
        let offices = self.offices.iter().enumerate();
        offices
            .filter(|(i, _)| has(i))
            .map(|(_, name)| name.clone())
            .collect()
    }

    fn way(&self, from: &BTreeSet<&'a str>, action: &str) -> Way {
        let avoiding = self.avoiding(action);
        let answered = self.asked_before(from);
        Way {
            offices: Rc::new(
                answered
                    .get(action)
                    .map(|n| self.names(n))
                    .unwrap_or_default(),
            ),
            certain: from.iter().all(|id| !avoiding.contains(id)),
        }
    }

    fn exit(&self, step: &Step, name: &str) -> String {
        if let Some(route) = self.p.routes.get(name) {
            return match &route.condition {
                Some(c) => format!("if {}", c.description()),
                None if step.kind == Kind::Split => "on the default route".into(),
                None => "unless a repeated read ends the wait".into(),
            };
        }
        self.p
            .rechecks
            .get(&step.id)
            .and_then(|r| r.exits.get(name))
            .map_or_else(
                || "after the deadline".into(),
                |c| format!("if {} during the wait", c.description()),
            )
    }

    fn reason(&self, sources: Names, branch: &str, action: &str) -> Reason {
        let step = &self.p.steps[branch];
        let exits = self.exits(branch);
        let forward = self.leading(action, true);
        let mut open: Vec<_> = exits
            .iter()
            .filter(|e| !e.back && forward.contains(e.target))
            .collect();
        // The action comes first and this branch can lead back to it.
        let again = open.is_empty();
        if again {
            let any = self.leading(action, false);
            open = exits.iter().filter(|e| any.contains(e.target)).collect();
        }
        let way = self.way(&open.iter().map(|e| e.target).collect(), action);
        let describe = |exits: &[&Exit<'_>]| {
            exits
                .iter()
                .map(|e| self.exit(step, e.name))
                .collect::<Vec<_>>()
                .join(" or ")
        };
        let how = if open.len() < exits.len() {
            describe(&open)
        } else {
            let avoiding = self.avoiding(action);
            open.retain(|e| !avoiding.contains(e.target));
            if open.is_empty() {
                "on every route under a further condition".into()
            } else {
                format!(
                    "always {}. Its other routes lead there only after another condition",
                    describe(&open)
                )
            }
        };
        Reason {
            sources,
            process: self.p.id.clone(),
            at: branch.to_owned(),
            how,
            again,
            way,
        }
    }

    fn reasons(&mut self, section: &mut Section) {
        let p = self.p;
        let start = BTreeSet::from([p.start.as_str()]);
        let mut direct = BTreeMap::new();
        let mut branches = Index::<Names>::new();
        for id in p.steps.keys() {
            if self.exits(id).len() > 1 {
                let sources = self.branch(id);
                if !sources.is_empty() {
                    branches.insert(id.clone(), sources);
                }
            }
        }
        for (id, step) in &p.steps {
            let key = format!("{}.{id}", p.id);
            let child = (step.kind == Kind::Call).then(|| &self.sections[&step.reference]);
            let local = section.actions.contains(&key) && child.is_none();
            if !local && child.is_none() && step.kind != Kind::End {
                continue;
            }
            let mut found = BTreeSet::new();
            for branch in self.deciders(id, &mut direct) {
                if let Some(sources) = branches.get(branch) {
                    found.insert(self.reason(sources.clone(), branch, id));
                }
            }
            if step.kind == Kind::End {
                let sources = found.into_iter().flat_map(|r| r.sources).collect();
                section.outcomes.insert(id.clone(), sources);
            } else if let Some(child) = child {
                found.extend(self.repetition(step, child));
                let way = self.way(&start, id);
                self.call(step, child, &way, &found, section);
            } else {
                let way = self.way(&start, id);
                section.passes(&key, way);
                if !found.is_empty() {
                    section.reasons.insert((id.clone(), key), found);
                }
            }
        }
        let answered = self.asked_before(&start);
        let ends = p.steps.values().filter(|s| s.kind == Kind::End);
        section.offices = ends
            .filter_map(|s| answered.get(s.id.as_str()))
            .map(|names| Rc::new(self.names(names)))
            .reduce(|all, names| Rc::new(all.intersection(&names).cloned().collect()))
            .unwrap_or_default();
        self.returns(section);
    }

    /// The rows of a proposed list, or a repeated outcome, count the calls.
    fn repetition(&mut self, step: &Step, child: &Section) -> Option<Reason> {
        let (sources, how, again) = match step.control.as_ref()? {
            Control::Items { source, .. } => (
                self.trace(source).own,
                format!("once for each row of {source}"),
                false,
            ),
            Control::Repeat { while_outcome, .. } => (
                self.received(
                    step,
                    &child
                        .outcomes
                        .get(while_outcome)
                        .cloned()
                        .unwrap_or_default(),
                ),
                format!("while the outcome is {while_outcome}"),
                true,
            ),
        };
        (!sources.is_empty()).then(|| Reason {
            sources,
            process: self.p.id.clone(),
            at: step.id.clone(),
            how,
            again,
            way: Way {
                offices: Rc::default(),
                certain: true,
            },
        })
    }

    fn call(
        &mut self,
        step: &Step,
        child: &Section,
        way: &Way,
        found: &BTreeSet<Reason>,
        section: &mut Section,
    ) {
        for action in &child.actions {
            let inside = &child.ways[action];
            section.passes(action, way.then(inside));
            let mut reasons: BTreeSet<_> = found
                .iter()
                .cloned()
                .map(|reason| Reason {
                    way: reason.way.then(inside),
                    ..reason
                })
                .collect();
            for reason in child
                .reasons
                .iter()
                .filter(|((_, key), _)| key == action)
                .flat_map(|(_, reasons)| reasons)
            {
                // The section of the procedure explains its own values.
                let passed = reason
                    .sources
                    .iter()
                    .filter(|name| argument(&step.reference, name).is_some())
                    .cloned()
                    .collect();
                let sources = self.received(step, &passed);
                if !sources.is_empty() {
                    reasons.insert(Reason {
                        sources,
                        ..reason.clone()
                    });
                }
            }
            if !reasons.is_empty() {
                section
                    .reasons
                    .insert((step.id.clone(), action.clone()), reasons);
            }
        }
    }

    fn returns(&mut self, section: &mut Section) {
        let plan = self.plan;
        let Some(c) = plan.callable(&self.p.id) else {
            return;
        };
        let mut origins = Index::<BTreeSet<&str>>::new();
        for (name, field) in c.returns.values().flat_map(|r| &r.fields) {
            origins.entry(name.clone()).or_default().insert(&field.from);
        }
        for (name, paths) in origins {
            let mut result = Trace::default();
            // Two ends return different values under one name, so the end
            // that was reached is a part of the answer.
            if paths.len() > 1 {
                result.own.extend(section.outcome());
            }
            for path in paths {
                let trace = self.trace(path);
                result.own.extend(trace.own);
                for (member, names) in trace.members {
                    result.members.entry(member).or_default().extend(names);
                }
            }
            section.fields.insert(name, result);
        }
    }

    /// Replace the inputs of a called procedure by what this call passes.
    fn received(&mut self, step: &Step, names: &Names) -> Names {
        let mut found = Names::new();
        for name in names {
            let Some((field, member)) = argument(&step.reference, name) else {
                found.insert(name.clone());
                continue;
            };
            let Some(path) = step.inputs.get(field).and_then(Mapping::source) else {
                continue;
            };
            let passed = match (&step.control, path.split_once('.')) {
                (Some(Control::Items { source, item, .. }), Some((id, column))) if id == item => {
                    self.trace(source).member(column).into()
                }
                _ => self.trace(path),
            };
            found.extend(match member {
                Some(member) => passed.member(member),
                None => passed.own,
            });
        }
        found
    }

    fn trace(&mut self, path: &str) -> Trace {
        if let Some(trace) = self.traces.get(path) {
            return trace.clone();
        }
        let trace = path
            .split_once('.')
            .and_then(|(id, name)| {
                let step = self.p.source_step(id)?;
                Some(self.produced(step, id, name))
            })
            .unwrap_or_default();
        self.traces.insert(path.to_owned(), trace.clone());
        trace
    }

    fn produced(&mut self, step: &'a Step, id: &str, name: &str) -> Trace {
        let plan = self.plan;
        let p = self.p;
        match step.kind {
            Kind::Event | Kind::Request | Kind::Callable => {
                let any = step.kind == Kind::Callable;
                source(p.input.get(name), &format!("{}.{id}.{name}", p.id), any)
            }
            Kind::User | Kind::Service => {
                let field = plan.operation(step).and_then(|op| op.outputs.get(name));
                source(field, &format!("{}.{id}.{name}", p.id), false)
            }
            Kind::Decide => self.inputs(step).into(),
            Kind::Local => self.calculated(step, name),
            Kind::Call => self.answered(step, name),
            _ => Trace::default(),
        }
    }

    fn inputs(&mut self, step: &Step) -> Names {
        step.inputs
            .values()
            .filter_map(Mapping::source)
            .flat_map(|path| self.trace(path).all())
            .collect()
    }

    fn input(&mut self, step: &Step, name: &str) -> Trace {
        step.inputs
            .get(name)
            .and_then(Mapping::source)
            .map(|path| self.trace(path))
            .unwrap_or_default()
    }

    fn calculated(&mut self, step: &Step, name: &str) -> Trace {
        match &step.local {
            Some(Local::Prepare(ops)) => match ops.get(name) {
                Some(Transform::Project(from)) => self.input(step, from),
                Some(Transform::Flatten(f)) => self.input(step, &f.items).member(&f.child).into(),
                Some(op) => {
                    let Some((rows, test)) = op.selection() else {
                        return Trace::default();
                    };
                    let rows = self.input(step, rows);
                    let mut result = Trace::from(rows.own.clone());
                    if let Some(test) = test {
                        result.own.extend(rows.member(test.field()));
                        if let Some(other) = test.input() {
                            result.own.extend(self.input(step, other).all());
                        }
                    }
                    if let Transform::Filter(_, _, keep) = op {
                        result.members = rows
                            .members
                            .into_iter()
                            .filter(|(member, _)| keep.contains(member))
                            .collect();
                    }
                    result
                }
                None => Trace::default(),
            },
            Some(Local::Each {
                item,
                columns,
                projections,
                calculations,
                ..
            }) => {
                let rows = self.input(step, crate::local::ITEMS_INPUT);
                let mut values = Index::<Names>::new();
                for (column, path) in columns {
                    let names = match path.split_once('.') {
                        Some((scope, member)) if scope == item => rows.member(member),
                        Some((_, outer)) => self.input(step, outer).all(),
                        None => Names::new(),
                    };
                    values.insert(column.clone(), names);
                }
                let every: Names = values.values().flatten().cloned().collect();
                let mut result = Trace::from(rows.own);
                for (member, column) in projections {
                    let names = values.get(column).cloned().unwrap_or_default();
                    result.members.insert(member.clone(), names);
                }
                let calculated = calculations.keys().cloned();
                let decided = self
                    .plan
                    .decisions
                    .get(&step.reference)
                    .into_iter()
                    .flat_map(|d| {
                        std::iter::once(d.output.clone())
                            .chain(d.rules.iter().flat_map(|r| r.outputs.keys().cloned()))
                    });
                for member in calculated.chain(decided) {
                    result.members.insert(member, every.clone());
                }
                result
            }
            Some(Local::Script(_)) | None => self.inputs(step).into(),
        }
    }

    fn answered(&mut self, step: &Step, name: &str) -> Trace {
        let sections = self.sections;
        let child = &sections[&step.reference];
        let outcome = self.received(step, &child.outcome());
        let mut field = |trace: &Trace| Trace {
            own: self.received(step, &trace.own),
            members: trace
                .members
                .iter()
                .map(|(member, names)| (member.clone(), self.received(step, names)))
                .collect(),
        };
        match &step.control {
            Some(Control::Items { source, output, .. }) => {
                let mut members = Index::from([("outcome".to_owned(), outcome)]);
                for (member, trace) in &child.fields {
                    members.insert(member.clone(), field(trace).all());
                }
                let own = self.trace(source).own;
                if name == output {
                    Trace { own, members }
                } else {
                    own.into()
                }
            }
            control => {
                let mut result = child.fields.get(name).map(field).unwrap_or_default();
                // A repeated call returns the fields of its last pass.
                if control.is_some() || name == "outcome" {
                    result.own.extend(outcome);
                }
                result
            }
        }
    }
}

/// The input of this procedure, and possibly one member of its rows.
fn argument<'n>(procedure: &str, name: &'n str) -> Option<(&'n str, Option<&'n str>)> {
    let input = name.strip_prefix(procedure)?.strip_prefix(".start.")?;
    Some(match input.split_once('.') {
        Some((field, member)) => (field, Some(member)),
        None => (input, None),
    })
}

/// Name the value itself, or only the proposed members of its rows.
fn source(field: Option<&Field>, name: &str, any: bool) -> Trace {
    let Some(field) = field else {
        return Trace::default();
    };
    let mut trace = Trace::default();
    if any || field.basis == Basis::Proposed {
        trace.own.insert(name.to_owned());
    }
    if field.kind == Type::Collection {
        for (member, f) in field.items.iter().flatten() {
            if any || steers(f) {
                let names = Names::from([format!("{name}.{member}")]);
                trace.members.insert(member.clone(), names);
            }
        }
    }
    trace
}
