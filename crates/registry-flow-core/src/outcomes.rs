// SPDX-License-Identifier: Apache-2.0
//! Advice on the results of a register action that a process leaves to a
//! person. A correct project can keep every one of these warnings.
use crate::{xml, Activity, Diagnostic, Errors, Finding, Operation, Process, Project, Step, Type};

/// How long a register keeps its answer, unless its operator says otherwise.
const RECEIPT_SECONDS: u32 = 7 * 24 * 60 * 60;

impl Operation {
    fn changes_a_register(&self) -> bool {
        self.activity == Activity::RunRegistryAction && self.native.is_some()
    }

    fn reports(&self, result: &str) -> bool {
        self.outputs
            .get("status")
            .is_some_and(|f| f.codes.iter().any(|code| code.as_str() == result))
    }

    /// A business key can be held and a named record can have changed. The
    /// contract does not say which values of a new record must be unique.
    fn can_conflict(&self) -> bool {
        self.exclusive_key.is_some() || self.inputs.values().any(|f| f.kind == Type::Reference)
    }
}

fn without_path(process: &Process, step: &Step, result: &str, event: &str) -> Diagnostic {
    let name = if step.label.is_empty() {
        &step.id
    } else {
        &step.label
    };
    let finding = Finding::warning(
        format!("flow.action.{result}-without-path"),
        format!("/{}", step.id),
        format!("{event} in the step {name}, and the process has no path for that. The run then stops and a person has to end it."),
        format!("Add {result} to the status codes of this action, use by-key settlement, give the other outputs only on committed, and draw the path. Keep the warning if a person shall decide each case."),
    )
    .into_advisory();
    let mut advice = Diagnostic::from(finding);
    advice.object_id = step.id.clone();
    advice.field = step.id.clone();
    advice.at(&process.definition.file)
}

impl Project {
    /// What a person will have to do at a register action of this project.
    pub fn register_advice(&self) -> Errors {
        let mut found = Errors::new();
        for process in self.plan.processes.values() {
            let source = self
                .sources
                .get(&process.definition.file)
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .unwrap_or_default();
            for step in process.steps.values() {
                let Some(op) = self.plan.operation(step).filter(|o| o.changes_a_register()) else {
                    continue;
                };
                let refused = ("refused", "The register can refuse the change");
                let conflict = ("conflict", "The change can meet a conflict");
                for (result, event) in [Some(refused), op.can_conflict().then_some(conflict)]
                    .into_iter()
                    .flatten()
                    .filter(|(result, _)| !op.reports(result))
                {
                    let advice = without_path(process, step, result, event);
                    found.push(xml::locate(advice, source));
                }
            }
        }
        for contract in self.plan.contracts.values() {
            let file = format!("contracts/providers/{}.json", contract.provider);
            for (name, variants) in &contract.operations {
                for (i, op) in variants.iter().enumerate() {
                    let seconds = op.recovery.evidence_seconds.get();
                    if !op.changes_a_register() || seconds <= RECEIPT_SECONDS {
                        continue;
                    }
                    let finding = Finding::warning(
                        "flow.action.evidence-outlives-receipt",
                        format!("/operations/{name}/{i}/recovery/evidenceSeconds"),
                        format!("Flow counts on the answer of the register for {seconds} seconds. A register keeps it for 7 days, unless its operator sets another time."),
                        "Use at most 604800 seconds, or let the operator of the register keep its receipts for that long.",
                    )
                    .into_advisory();
                    found.push(Diagnostic::from(finding).at(&file));
                }
            }
        }
        found
    }
}
