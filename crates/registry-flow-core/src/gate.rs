// SPDX-License-Identifier: Apache-2.0
//! Every action says whether an office must decide first. The word and the
//! rule of the contract must agree, so a forgotten rule stops the check.
use crate::{model::Plan, problem, Activity, Checked, Gate, Method, Operation, Origin, Step, Type};

const CODE: &str = "operation.decision";

/// An action whose contract demands no office decision, for the person who
/// answers for it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Undecided<'a> {
    pub process: &'a str,
    pub step: &'a str,
    pub operation: &'a str,
    pub recipient: &'a str,
    pub purpose: &'a str,
}

impl Operation {
    /// A read changes nothing, and a question to an office is how a decision
    /// starts. Everything else has an effect that an office may have to allow.
    pub fn is_action(&self) -> bool {
        self.recovery.method != Method::Read && !self.activity.human()
    }

    /// The results that this contract demands before the action may run. An
    /// optional input demands nothing, because a step can leave it out.
    fn demands(&self) -> impl Iterator<Item = &Origin> {
        let inputs = self
            .origins
            .iter()
            .filter(|(port, _)| self.inputs.get(*port).is_some_and(|f| !f.optional))
            .map(|(_, origin)| origin);
        self.requires.iter().chain(inputs)
    }
}

/// The part of the rule that one contract shows alone.
pub(crate) fn check(provider: &str, name: &str, op: &Operation) -> Checked<()> {
    if op.decision != Some(Gate::Required) && !op.not_shown.is_empty() {
        return Err(problem(
            CODE,
            name,
            &format!("The operation {name} of {provider} has a notShown list, but no office decides first."),
            "Remove notShown. It names values that the deciding office did not see.",
        ));
    }
    if let Some(port) = op
        .not_shown
        .iter()
        .find(|port| !op.inputs.contains_key(port.as_str()))
    {
        return Err(problem(
            CODE,
            name,
            &format!("The action {name} of {provider} names {port} under notShown, but has no such input."),
            "Name only inputs of this action under notShown.",
        ));
    }
    match (op.is_action(), op.decision) {
        (true, None) => Err(problem(
            CODE,
            name,
            &format!("The action {name} of {provider} does not say whether an office must decide first."),
            "Add \"decision\": \"required\" and the office decision to the contract, or \"decision\": \"none\" if the action may run without one.",
        )),
        (false, Some(_)) => Err(problem(
            CODE,
            name,
            &format!("The operation {name} of {provider} is a read or a question to an office, so it has no such answer."),
            "Remove \"decision\" from this operation.",
        )),
        _ => Ok(()),
    }
}

impl Plan {
    /// The part that needs the contract of the office as well.
    pub(crate) fn check_gates(&self) -> Checked<()> {
        for contract in self.contracts.values() {
            for (name, op) in contract
                .operations
                .iter()
                .flat_map(|(name, ops)| ops.iter().map(move |op| (name, op)))
            {
                let file = format!("contracts/providers/{}.json", contract.provider);
                let (message, fix) = match op.decision {
                    Some(Gate::Required) if !op.demands().any(|o| self.answered(o) || self.unconnected(o)) => (
                        format!("The action {name} of {} says that an office must decide first, but its contract names no answer that the action waits for.", contract.provider),
                        "Name under requires a result that the office gives only with the right answer, such as the receipt of an approval, or its status with that code. If no office decides, write \"decision\": \"none\".",
                    ),
                    Some(Gate::None) if op.demands().any(|o| self.decision_origin(o)) => (
                        format!("The action {name} of {} says that no office decides first, but its contract demands an office decision.", contract.provider),
                        "Write \"decision\": \"required\", or remove the office decision from the contract.",
                    ),
                    _ => continue,
                };
                return Err(problem(CODE, name, &message, fix).at(&file));
            }
        }
        Ok(())
    }

    /// The project lacks this provider, so the check of the step refuses every
    /// use of the action and names the missing source.
    fn unconnected(&self, origin: &Origin) -> bool {
        origin
            .provider
            .as_ref()
            .is_some_and(|name| self.contracts.values().all(|c| &c.provider != name))
    }

    /// The actions of every procedure whose contract demands no office decision.
    pub fn undecided(&self) -> impl Iterator<Item = Undecided<'_>> {
        self.processes.iter().flat_map(move |(process, p)| {
            p.steps.values().filter_map(move |step| {
                let op = self.operation(step)?;
                (op.decision == Some(Gate::None)).then_some(Undecided {
                    process,
                    step: &step.id,
                    operation: &step.reference,
                    recipient: &op.recipient,
                    purpose: &op.purpose,
                })
            })
        })
    }

    /// The office decisions that the contract demands from this step. An
    /// optional input that the drawing leaves out demands nothing.
    pub fn demanded<'a>(&'a self, step: &'a Step) -> impl Iterator<Item = &'a Origin> {
        self.operation(step)
            .filter(|op| op.decision == Some(Gate::Required))
            .into_iter()
            .flat_map(move |op| {
                let inputs = op
                    .origins
                    .iter()
                    .filter(|(port, _)| step.inputs.contains_key(*port))
                    .map(|(_, origin)| origin);
                op.requires.iter().chain(inputs)
            })
            .filter(|origin| self.answered(origin))
    }

    /// The wrong answer must not release the action. So the contract names the
    /// code, or the office gives this result only with one of its answers. A
    /// notice after a refusal waits for its answer in the same way.
    pub(crate) fn answered(&self, origin: &Origin) -> bool {
        let mut offices = self
            .contracts
            .values()
            .filter(|c| origin.provider.as_ref() == Some(&c.provider))
            .filter_map(|c| c.operations.get(origin.operation.as_deref()?))
            .flatten()
            .filter(|op| {
                op.activity == Activity::RequestDecision
                    && (op.settings == origin.settings
                        || origin
                            .alternative_settings
                            .iter()
                            .flat_map(|all| all.iter())
                            .any(|other| *other == op.settings))
            })
            .peekable();
        offices.peek().is_some()
            && offices.all(|op| {
                op.outputs.get(&origin.field).is_some_and(|field| {
                    if field.kind == Type::Code {
                        origin.code.is_some()
                    } else {
                        let answers = op.outputs.get("status").map_or(0, |s| s.codes.len());
                        field.on.len() == 1 || answers == 1
                    }
                })
            })
    }
}
