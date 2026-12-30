// SPDX-License-Identifier: Apache-2.0
//! Connect a guard to the actual recipient's display before opening work.
//! A matching title, value or policy name cannot substitute for the producer.
use super::Site;
use crate::components::Variant;
use crate::delivery::Config as Delivery;
use registry_flow::{Error, Result};
use registry_flow_core::{Activity, Mapping, Plan, Process, Step};
use std::collections::BTreeSet;

fn from<'a>(process: &'a Process, step: &'a Step, input: &str) -> Result<&'a str> {
    let Some(Mapping::From(value)) = step.inputs.get(input) else {
        return Err(Error::Incompatible);
    };
    process.direct_source(value).ok_or(Error::Incompatible)
}

fn source<'a>(process: &'a Process, step: &'a Step, input: &str) -> Result<(&'a Step, &'a str)> {
    let (id, name) = from(process, step, input)?
        .split_once('.')
        .ok_or(Error::Incompatible)?;
    Ok((process.steps.get(id).ok_or(Error::Incompatible)?, name))
}

fn check(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(Error::Incompatible)
}

impl Site {
    fn choice<'a>(&'a self, plan: &Plan, step: &Step) -> Result<&'a Variant> {
        self.grant(&step.reference)?
            .selection(plan.operation(step).ok_or(Error::Incompatible)?)
    }

    pub(super) fn check_reviewed(
        &self,
        plan: &Plan,
        process: &Process,
        step: &Step,
        selection: &Variant,
    ) -> Result<()> {
        if let Some(delivery) = &selection.delivery {
            if let Delivery::Store {
                file_field: Some(field),
                ..
            } = delivery
            {
                let (producer, name) = source(process, step, "content")?;
                let office = self
                    .choice(plan, producer)?
                    .human
                    .as_ref()
                    .ok_or(Error::Incompatible)?;
                check(
                    office
                        .file_versions
                        .iter()
                        .any(|(output, slot)| output.as_str() == name && slot.field == *field),
                )?;
            }
            // The grant and any notice must agree with the exact ready version's
            // producer before the process can perform an earlier business write.
            if let Some((policy, custodian)) = delivery.linked_custody() {
                let (producer, _) = source(process, step, "document")?;
                check(matches!(
                    self.choice(plan, producer)?.delivery.as_ref(),
                    Some(Delivery::Store { policy: bound, custodian: owner, .. })
                        if bound == policy && owner == custodian
                ))?;
            } else if matches!(delivery, Delivery::Grant { .. }) {
                // A pre-existing version uses an independent authorization. It
                // cannot silently replace a required link to a prior store.
                for field in ["document", "version"] {
                    if let Ok((producer, _)) = source(process, step, field) {
                        check(
                            !plan
                                .operation(producer)
                                .is_some_and(|op| op.activity == Activity::StoreDocument),
                        )?;
                    }
                }
            }
        }
        if let Some(human) = &selection.human {
            let operation = plan.operation(step).ok_or(Error::Incompatible)?;
            for shown in human.shown_files.values() {
                let input = shown.input.as_str();
                let (producer, name) = source(process, step, input)?;
                let origin = operation.origins.get(input).ok_or(Error::Incompatible)?;
                let question = self
                    .choice(plan, producer)?
                    .human
                    .as_ref()
                    .ok_or(Error::Incompatible)?;
                let file = question
                    .file_versions
                    .iter()
                    .find_map(|(key, value)| (key.as_str() == name).then_some(value))
                    .ok_or(Error::Incompatible)?;
                check(
                    plan.operation(producer)
                        .is_some_and(|op| op.activity == Activity::AskAnOffice)
                        && question.source == human.source
                        && question.producer_id == human.producer_id
                        && human.answers.get(&shown.role) == Some(&origin.group)
                        && file.field == shown.source.field
                        && file.index == shown.source.index,
                )?;
            }
        }
        let Some(register) = &selection.register else {
            return Ok(());
        };
        let Some(action) = &register.action else {
            return Ok(());
        };
        let Some(guard) = &action.approval else {
            return Ok(());
        };
        let (decision, receipt) = source(process, step, guard.receipt.as_str())?;
        let office = self
            .choice(plan, decision)?
            .human
            .as_ref()
            .ok_or(Error::Incompatible)?;
        // The register compares the decision with the filed record.
        let subject = office.subject.as_ref().ok_or(Error::Incompatible)?;
        let (read_step, _) = source(process, step, guard.subject.as_str())?;
        let read = self
            .choice(plan, read_step)?
            .register
            .as_ref()
            .and_then(|owner| owner.read.as_ref())
            .ok_or(Error::Incompatible)?;
        let decision_op = plan.operation(decision).ok_or(Error::Incompatible)?;
        let display = guard
            .context_fields
            .iter()
            .chain(&guard.context_inputs)
            .collect::<BTreeSet<_>>();
        check(
            office.producer_id == guard.producer
                && office.source == register.source
                && office.policy.id == guard.policy.id
                && office.policy.version == guard.policy.version
                && office.policy.digest == guard.policy.digest
                && office
                    .receipt
                    .as_ref()
                    .is_some_and(|name| name.as_str() == receipt)
                && office.answers.keys().eq(guard.answers.keys())
                && office.display.keys().eq(display)
                && office.shown_files.len() == guard.context_files.len()
                && office
                    .shown_files
                    .keys()
                    .all(|n| guard.context_files.contains(n))
                && office.approval_form
                    == (!guard.result_fields.is_empty() || !guard.result_files.is_empty())
                && from(process, decision, subject.as_str())?
                    == from(process, step, guard.subject.as_str())?,
        )?;
        for (api, name) in &office.display {
            let flow = name.as_str();
            let mapped = from(process, decision, flow)?;
            check(decision_op.inputs.get(flow).is_some_and(|f| !f.optional))?;
            if guard.context_fields.contains(api) {
                let (producer, field) = source(process, decision, flow)?;
                check(
                    producer.id == read_step.id
                        && read
                            .fields
                            .iter()
                            .any(|(out, field_name)| out.as_str() == field && field_name == api),
                )?;
            } else {
                let argument = action.inputs.get(api).ok_or(Error::Incompatible)?;
                check(mapped == from(process, step, argument.as_str())?)?;
            }
        }
        for file in office.shown_files.values() {
            check(
                decision_op
                    .inputs
                    .get(file.input.as_str())
                    .is_some_and(|f| !f.optional),
            )?;
        }
        Ok(())
    }
}
