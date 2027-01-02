// SPDX-License-Identifier: Apache-2.0
//! The office that decides must have seen what the action sends. A value
//! counts as seen if the question took it from the same source. A result of
//! the decision and a value written in the drawing need no showing.
use crate::{problem, Checked, Control, Field, Gate, Kind, Plan, Process, Step, Type};
use std::collections::{BTreeMap, BTreeSet};

/// The columns that a list carries, also inside its rows. Empty for a value.
#[derive(Clone, Debug, Default)]
struct Columns(BTreeMap<String, Columns>);

impl Columns {
    fn of(field: &Field) -> Self {
        let rows = field.items.iter().flatten();
        Self(rows.map(|(id, f)| (id.to_string(), Self::of(f))).collect())
    }

    /// The first of these columns that the shown list lacks.
    fn missing(&self, shown: &Field) -> Option<String> {
        self.0.iter().find_map(|(id, inner)| {
            match shown.items.as_ref().and_then(|row| row.get(id.as_str())) {
                Some(column) => inner.missing(column).map(|rest| format!("{id}.{rest}")),
                None => Some(id.clone()),
            }
        })
    }
}

/// A value that an action sends after a decision. Both stand at the start of
/// this procedure, so only a caller knows whether the office saw the value.
#[derive(Clone, Debug)]
pub(crate) struct ToShow {
    /// Start inputs with the results of the decisions.
    decisions: BTreeSet<String>,
    /// Start input with the value.
    value: String,
    columns: Columns,
    /// The action and its input, for the message.
    action: String,
    port: String,
    provider: String,
}

/// One value on its way to an action, seen from one procedure.
struct Sent<'a> {
    at: String,
    decisions: BTreeSet<&'a str>,
    value: &'a str,
    columns: Columns,
    action: &'a str,
    port: &'a str,
    provider: &'a str,
}

/// The source of a value and the columns taken from it. A member of the row
/// that a call works on comes from the list of that call.
fn origin_of<'a>(p: &'a Process, step: &'a Step, sent: &Sent<'a>) -> (&'a str, Columns) {
    if let Some(Control::Items { item, source, .. }) = &step.control {
        let member = sent
            .value
            .strip_prefix(item.as_str())
            .and_then(|rest| rest.strip_prefix('.'));
        if let Some(member) = member {
            let row = BTreeMap::from([(member.to_owned(), sent.columns.clone())]);
            return (p.direct_source(source).unwrap_or(source), Columns(row));
        }
    }
    let source = p.direct_source(sent.value).unwrap_or(sent.value);
    (source, sent.columns.clone())
}

impl Plan {
    /// Check the actions and calls of one procedure. What only a caller can
    /// answer comes back.
    pub(crate) fn check_shown(&self, p: &Process) -> Checked<Vec<ToShow>> {
        let mut open = Vec::new();
        for step in p.steps.values() {
            match step.kind {
                Kind::Service => self.action_shown(p, step, &mut open)?,
                Kind::Call => self.call_shown(p, step, &mut open)?,
                _ => {}
            }
        }
        Ok(open)
    }

    fn action_shown(&self, p: &Process, step: &Step, open: &mut Vec<ToShow>) -> Checked<()> {
        let Some(op) = self
            .operation(step)
            .filter(|op| op.decision == Some(Gate::Required))
        else {
            return Ok(());
        };
        let provider = step
            .reference
            .split_once('.')
            .and_then(|(alias, _)| self.contracts.get(alias))
            .map_or("", |c| c.provider.as_str());
        let required = op
            .requires
            .iter()
            .zip(step.evidence_sources().iter().map(String::as_str));
        let inputs = op
            .origins
            .iter()
            .filter_map(|(port, origin)| Some((origin, step.inputs.get(port)?.source()?)));
        let decisions: BTreeSet<_> = required
            .chain(inputs)
            .filter(|(origin, _)| self.answered(origin))
            .map(|(_, source)| source)
            .collect();
        for (port, mapping) in &step.inputs {
            let Some(value) = mapping.source() else {
                continue;
            };
            if op.not_shown.iter().any(|name| name.as_str() == port) {
                continue;
            }
            let sent = Sent {
                at: format!("{}.{port}", step.id),
                decisions: decisions.clone(),
                value,
                columns: op.inputs.get(port).map(Columns::of).unwrap_or_default(),
                action: &step.reference,
                port,
                provider,
            };
            open.extend(self.shown(p, step, &sent)?);
        }
        Ok(())
    }

    fn call_shown(&self, p: &Process, step: &Step, open: &mut Vec<ToShow>) -> Checked<()> {
        let composition = self.composition.as_ref().expect("checked project");
        let argument = |name: &str| step.inputs.get(name)?.source();
        for child in &composition.to_show[&step.reference] {
            let Some(value) = argument(&child.value) else {
                continue;
            };
            let sent = Sent {
                at: format!("{}.{}", step.id, child.value),
                decisions: child.decisions.iter().filter_map(|d| argument(d)).collect(),
                value,
                columns: child.columns.clone(),
                action: &child.action,
                port: &child.port,
                provider: &child.provider,
            };
            open.extend(self.shown(p, step, &sent)?);
        }
        Ok(())
    }

    /// Nothing if every deciding office saw the value here. The duty of the
    /// caller if the value and a decision come from there.
    fn shown(&self, p: &Process, step: &Step, sent: &Sent) -> Checked<Option<ToShow>> {
        let (path, columns) = origin_of(p, step, sent);
        let mut passed = BTreeSet::new();
        let mut blind = Vec::new();
        let mut asked = false;
        for decision in &sent.decisions {
            let Some(result) = p.direct_source(decision) else {
                continue;
            };
            let Some((producer, field)) = result.split_once('.') else {
                continue;
            };
            if producer == "start" && self.callable(&p.id).is_some() {
                passed.insert(field.to_owned());
                continue;
            }
            let Some(office) = p.source_step(producer) else {
                continue;
            };
            asked = true;
            // The answer and its receipt need no showing. Another result of
            // this office is known here, but not to the other offices.
            let answer = || {
                let output = self.operation(office)?.outputs.get(field)?;
                Some(field == "receipt" || output.kind == Type::Code)
            };
            if path == result && answer() == Some(true) {
                return Ok(None);
            }
            if path.split_once('.').is_some_and(|(id, _)| id == producer) {
                continue;
            }
            if let Some(missing) = self.unseen(p, office, path, &columns) {
                blind.push((office.id.as_str(), missing));
            }
        }
        if blind.is_empty() {
            match path.strip_prefix("start.") {
                _ if asked && passed.is_empty() => return Ok(None),
                Some(value) if !passed.is_empty() => {
                    return Ok(Some(ToShow {
                        decisions: passed,
                        value: value.to_owned(),
                        columns,
                        action: sent.action.to_owned(),
                        port: sent.port.to_owned(),
                        provider: sent.provider.to_owned(),
                    }))
                }
                _ => {}
            }
        }
        let (office, missing) = match blind.first() {
            Some((id, missing)) => (format!("the question {id}"), missing.clone()),
            None if passed.is_empty() => ("the office that decides".to_owned(), None),
            None => ("an office that the caller asked earlier".to_owned(), None),
        };
        let what = match missing {
            Some(column) => format!("the column {column} of {}", sent.value),
            None => format!("the value from {}", sent.value),
        };
        Err(problem(
            "decision.unseen",
            &sent.at,
            &format!(
                "{} sends {} after an office decision, but {office} does not show {what}.",
                sent.action, sent.port
            ),
            &format!(
                "Show this value to every office whose decision the contract demands. Demand only the receipt of the office that decides, not of an earlier check. If no office need see it, name {} under notShown in contracts/providers/{}.json.",
                sent.port, sent.provider
            ),
        ))
    }

    /// Nothing if the question takes this value with all its columns. Else the
    /// missing column, if the question takes the list without it.
    fn unseen(
        &self,
        p: &Process,
        office: &Step,
        path: &str,
        columns: &Columns,
    ) -> Option<Option<String>> {
        let mut missing = None;
        let inputs = self.operation(office).map(|op| &op.inputs);
        for (port, mapping) in &office.inputs {
            let same = mapping
                .source()
                .and_then(|shown| p.direct_source(shown))
                .is_some_and(|shown| shown == path);
            let Some(field) = inputs.and_then(|i| i.get(port)).filter(|_| same) else {
                continue;
            };
            missing = Some(columns.missing(field)?);
        }
        Some(missing)
    }
}
