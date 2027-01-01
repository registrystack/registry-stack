// SPDX-License-Identifier: Apache-2.0
//! Which proposed value can decide whether an outside effect happens?
//!
//! Follow each value back through calculations, tables and called procedures,
//! even where the checker calls the result derived. A branch matters to an
//! action when one of its exits always leads there and another can avoid it.
//! This also finds a suggestion that goes around an office check. Explain
//! only. The checker accepts these routes.
use super::{dispatch, list};
use crate::{
    local::{Local, Transform},
    Basis, Control, Field, Index, Kind, Mapping, Method, Operation, Plan, Process, Step, Type,
};
use std::collections::{BTreeMap, BTreeSet};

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
    outcome: Names,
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
        let mut walk = Walk {
            plan,
            p,
            sections: &self.sections,
            traces: Index::new(),
        };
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

    fn sites(&self, process: &str) -> BTreeMap<&Site, Vec<Reason>> {
        let Some(section) = self.sections.get(process) else {
            return BTreeMap::new();
        };
        section
            .reasons
            .iter()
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
        self.sites(process)
            .into_iter()
            .filter(|(site, _)| site.0 == step)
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
        let (before, after) = (old.sites(process), self.sites(process));
        let mut notes = Vec::new();
        for (site, reasons) in &after {
            let earlier = before.get(site).map(|r| names(r)).unwrap_or_default();
            let added: Vec<_> = names(reasons).difference(&earlier).cloned().collect();
            if !added.is_empty() {
                notes.push((
                    !self.actions[&site.1].operation.activity.human(),
                    format!(
                        "New influence of {}. {}",
                        list(added),
                        self.sentence(process, site, reasons)
                    ),
                ));
            }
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
            let code = origin
                .code
                .as_ref()
                .map(|code| format!(", which must be {code}"))
                .unwrap_or_default();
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
}

impl<'a> Walk<'a> {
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
        self.backward([target].into(), |exit| forward && exit.back, None)
    }

    /// The steps from which a run can finish without this one. Both rounds
    /// and repeated calls are bounded, so each of them also ends.
    fn avoiding(&self, target: &str) -> BTreeSet<&'a str> {
        let ends = self
            .p
            .steps
            .values()
            .filter(|s| s.kind == Kind::End && s.id != target)
            .map(|s| s.id.as_str())
            .collect();
        self.backward(ends, |_| false, Some(target))
    }

    fn backward(
        &self,
        from: BTreeSet<&str>,
        ignored: impl Fn(&Exit<'a>) -> bool,
        without: Option<&str>,
    ) -> BTreeSet<&'a str> {
        let mut entries = BTreeMap::<&str, Vec<&'a str>>::new();
        for id in self.p.steps.keys() {
            for exit in self.exits(id).iter().filter(|e| !ignored(e)) {
                entries.entry(exit.target).or_default().push(id);
            }
        }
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
                todo.extend(entries.get(id).into_iter().flatten());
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
        let field = if let Some(recheck) = p.rechecks.get(&step.id) {
            Some(recheck.field())
        } else {
            step.outgoing
                .iter()
                .find_map(|edge| p.routes[edge].condition.as_ref())
                .map(|c| c.field.as_str())
        };
        field.map(|path| self.trace(path).all()).unwrap_or_default()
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
        }
    }

    fn reasons(&mut self, section: &mut Section) {
        let p = self.p;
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
                let sources = found.into_iter().flat_map(|r| r.sources);
                section.outcome.extend(sources);
            } else if let Some(child) = child {
                found.extend(self.repetition(step, child));
                self.call(step, child, &found, section);
            } else if !found.is_empty() {
                section.reasons.insert((id.clone(), key), found);
            }
        }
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
                self.received(step, &child.outcome),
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
        })
    }

    fn call(
        &mut self,
        step: &Step,
        child: &Section,
        found: &BTreeSet<Reason>,
        section: &mut Section,
    ) {
        for action in &child.actions {
            let mut reasons = found.clone();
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
                result.own.extend(section.outcome.iter().cloned());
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
        let outcome = self.received(step, &child.outcome);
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
