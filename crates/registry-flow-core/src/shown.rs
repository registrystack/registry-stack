// SPDX-License-Identifier: Apache-2.0
//! The office that decides must have seen what the action sends. A value
//! counts as seen if the question took it from the same source. A result of
//! the decision and a value written in the drawing need no showing.
use crate::{problem, Checked, Control, Gate, Kind, Plan, Process, Step};
use std::collections::BTreeSet;

/// A value that an action sends after a decision. Both stand at the start of
/// this procedure, so only a caller knows whether the office saw the value.
#[derive(Clone, Debug)]
pub(crate) struct ToShow {
    /// Start inputs with the results of the decision.
    decisions: BTreeSet<String>,
    /// Start input with the value.
    value: String,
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
    action: &'a str,
    port: &'a str,
    provider: &'a str,
}

/// Where a value comes from: a field of a step, or a member of its list.
struct Source<'a> {
    path: &'a str,
    member: Option<&'a str>,
}

/// A member of the row that a call works on comes from the list of that call.
fn origin_of<'a>(p: &'a Process, step: &'a Step, value: &'a str) -> Source<'a> {
    if let Some(Control::Items { item, source, .. }) = &step.control {
        let member = value
            .strip_prefix(item.as_str())
            .and_then(|rest| rest.strip_prefix('.'));
        if member.is_some() {
            return Source {
                path: p.direct_source(source).unwrap_or(source),
                member,
            };
        }
    }
    Source {
        path: p.direct_source(value).unwrap_or(value),
        member: None,
    }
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
                action: &child.action,
                port: &child.port,
                provider: &child.provider,
            };
            open.extend(self.shown(p, step, &sent)?);
        }
        Ok(())
    }

    /// Nothing if an office saw the value here. The duty of the caller if the
    /// value and a decision come from there.
    fn shown(&self, p: &Process, step: &Step, sent: &Sent) -> Checked<Option<ToShow>> {
        let source = origin_of(p, step, sent.value);
        let mut passed = BTreeSet::new();
        let mut offices = Vec::new();
        for decision in &sent.decisions {
            let Some((path, (producer, field))) = p
                .direct_source(decision)
                .and_then(|path| Some((path, path.split_once('.')?)))
            else {
                continue;
            };
            if producer == "start" && self.callable(&p.id).is_some() {
                if source.path == path {
                    return Ok(None);
                }
                passed.insert(field.to_owned());
                continue;
            }
            let Some(office) = p.source_step(producer) else {
                continue;
            };
            let result = source
                .path
                .split_once('.')
                .is_some_and(|(id, _)| id == producer);
            if result || self.question_shows(p, office, &source) {
                return Ok(None);
            }
            offices.push(office.id.as_str());
        }
        let start = source.path.strip_prefix("start.");
        if let (Some(value), None, false) = (start, source.member, passed.is_empty()) {
            return Ok(Some(ToShow {
                decisions: passed,
                value: value.to_owned(),
                action: sent.action.to_owned(),
                port: sent.port.to_owned(),
                provider: sent.provider.to_owned(),
            }));
        }
        let office = if offices.is_empty() {
            "the office that decides".to_owned()
        } else {
            format!("the question {}", offices.join(" or "))
        };
        Err(problem(
            "decision.unseen",
            &sent.at,
            &format!(
                "{} sends {} after an office decision, but {office} does not show the value from {}.",
                sent.action, sent.port, sent.value
            ),
            &format!(
                "Show this value to the office that decides. If the office need not see it, name {} under notShown in contracts/providers/{}.json.",
                sent.port, sent.provider
            ),
        ))
    }

    /// Does the question take this value, or a list with this member?
    fn question_shows(&self, p: &Process, office: &Step, source: &Source) -> bool {
        let Some(op) = self.operation(office) else {
            return false;
        };
        office.inputs.iter().any(|(port, mapping)| {
            let same = mapping
                .source()
                .and_then(|shown| p.direct_source(shown))
                .is_some_and(|shown| shown == source.path);
            same && source.member.is_none_or(|member| {
                op.inputs
                    .get(port)
                    .and_then(|field| field.items.as_ref())
                    .is_some_and(|items| items.contains_key(member))
            })
        })
    }
}
