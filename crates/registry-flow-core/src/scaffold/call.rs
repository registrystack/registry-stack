// SPDX-License-Identifier: Apache-2.0
use super::{field_name, local, Deadline, Draft, Impact, Outcome, Place, Port};
use crate::{xml, Index, Kind, Operation, Step};
use registry_platform_yaml::BoundedU32;
use std::collections::BTreeSet;
use std::fmt::Write;

impl Impact {
    fn new(op: &Operation, disclosures: Vec<String>, checked: bool) -> Self {
        Self {
            activity: op.activity,
            recipient: op.recipient.clone(),
            purpose: op.purpose.clone(),
            effects: op
                .native
                .as_ref()
                .map(|n| n.effects.to_vec())
                .unwrap_or_default(),
            disclosures,
            requires_initiator: op.initiator.is_some(),
            verified_initiator: checked && op.initiator.is_some(),
        }
    }
}

pub(super) fn path(s: &str) -> bool {
    s.split_once('.')
        .is_some_and(|(id, key)| local(id) && field_name(key))
}

impl Draft {
    fn mappings(
        &mut self,
        op: &Operation,
        step: Option<&Step>,
        verified: &Index<Vec<String>>,
        combined: bool,
    ) {
        let mut actual = Vec::new();
        for (name, field) in &op.inputs {
            let mut port = Port::new(name, field);
            port.role = op.origins.get(name).map(|origin| origin.group.clone());
            if let Some(options) = verified.get(name) {
                port.choices = options.clone();
                port.choices.sort();
                port.choices.dedup();
            }
            let existing = step.and_then(|s| s.inputs.get(name));
            // Never substitute the first alternative or add an optional disclosure.
            if let Some(old) = existing
                .and_then(|m| m.source())
                .filter(|s| port.choices.iter().any(|v| v == s))
            {
                port.from = Some(old.into());
            } else if existing.is_some() {
                self.questions.push(format!("Review the existing flow:input {name} privately. Which checked source should its from attribute retain?"));
            } else if !field.optional {
                if let (true, [one]) = (combined, port.choices.as_slice()) {
                    port.from = Some(one.clone());
                } else {
                    self.questions.push(format!(
                        "Which checked field supplies from on the required flow:input {name}?"
                    ));
                }
            }
            if port.from.is_some() {
                actual.push(name.clone())
            }
            self.inputs.push(port);
        }
        if !combined {
            self.questions.push("Check the complete mandatory mapping together with the required producer roles and origins.".into());
            if let Some(origin) = &op.initiator {
                self.questions.push(format!(
                    "Which checked producer supplies the required initiator for role {}?",
                    origin.group
                ));
            }
        }
        self.roles = op
            .requires
            .iter()
            .chain(&op.initiator)
            .chain(op.origins.values())
            .map(|o| o.group.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.outputs = op.outputs.iter().map(|(k, f)| Port::new(k, f)).collect();
        self.impact = Some(Impact::new(op, actual, combined));
        if self.previous.is_some() && self.previous != self.impact {
            self.questions.push("Review and approve the changes to purpose, recipient, effects, initiator and disclosed fields.".into());
        }
    }

    pub(super) fn call(
        &mut self,
        place: &mut Place<'_>,
        op: &Operation,
        verified: &Index<Vec<String>>,
        combined: bool,
    ) {
        let file = place.file;
        let (alias, name) = self.reference.split_once('.').unwrap();
        let id = place
            .step
            .map(|s| s.id.clone())
            .unwrap_or_else(|| place.ids.next(name));
        let tag = if op.activity.human() {
            "userTask"
        } else {
            "serviceTask"
        };
        self.element = Some(tag.into());
        self.settings = op.settings.clone();
        self.as_service = place.process.and_then(|p| p.definition.as_service.clone());
        let callable = place
            .process
            .zip(place.project)
            .is_some_and(|(p, project)| project.plan.callable(&p.id).is_some());
        if callable
            || self
                .as_service
                .as_ref()
                .is_none_or(|s| !s.products.iter().any(|a| a.as_str() == alias))
        {
            let where_to = if callable {
                "each invoking entry process"
            } else {
                place.process.map_or("the entry process", |p| &p.id)
            };
            let action=format!("Check asService.role and asService.products for {alias} in {where_to}. Obtain approval separately before changing any grants.");
            self.edit("flow.yaml", "processes", &action);
            self.questions.push(action);
        }
        if let (Some(step), Some(project)) = (place.step, place.project) {
            self.previous = project.plan.operation(step).map(|prior| {
                Impact::new(
                    prior,
                    step.inputs.keys().cloned().collect(),
                    step.initiator_source().is_some(),
                )
            });
        }
        self.mappings(op, place.step, verified, combined);
        let mut attrs = format!("ref=\"{}\"", self.reference);
        for (k, v) in &op.settings {
            write!(attrs, " {k}=\"{v}\"").unwrap();
        }
        let mut call = format!("<flow:call {attrs}>");
        for input in &self.inputs {
            if input.optional && input.from.is_none() {
                continue;
            }
            write!(call, "\n      <flow:input name=\"{}\"", input.name).unwrap();
            if let Some(source) = &input.from {
                write!(call, " from=\"{source}\"").unwrap();
            }
            call.push_str("/>");
        }
        if let Some(step) = place.step {
            for (role, source) in &step.sources {
                if step.reference != self.reference || step.settings != self.settings {
                    self.edit(file, &id, &format!(
                        "Remove the old flow:source for role {role} when replacing this call. Check the new operation's required evidence separately."
                    ));
                    self.questions.push(format!(
                        "Who approves removing the existing evidence binding for role {role}?"
                    ));
                    continue;
                }
                // Only the public role and producer are useful here. The source
                // name, if any, stays on the original, untouched call.
                if step.source_names.contains_key(role) {
                    self.edit(file,&id,&format!("Retain the existing private source for role {role} on its original call."));
                } else {
                    write!(
                        call,
                        "\n      <flow:source role=\"{role}\" step=\"{source}\"/>"
                    )
                    .unwrap();
                }
            }
        }
        call.push_str("\n    </flow:call>");
        let mut task = format!(
            "<{tag} id=\"{id}\">\n  <extensionElements>\n    {call}\n  </extensionElements>"
        );
        if let Some(node) = place.node(&id) {
            for c in xml::children(node) {
                let dir = c.tag_name().name();
                if matches!(dir, "incoming" | "outgoing") {
                    if let Some(edge) = c.text().map(str::trim).filter(|s| local(s)) {
                        write!(task, "\n  <{dir}>{edge}</{dir}>").unwrap();
                    }
                }
            }
        }
        write!(task, "\n</{tag}>").unwrap();
        self.fragment(
            file,
            &format!("process, {tag} {id}, retain existing documentation, name and links"),
            task.clone(),
        );
        let follow = self.routing(place, op, &id);
        self.deadline(place, op, &id);
        if let Some(step) = place.step {
            if step.inputs.len() != self.inputs.iter().filter(|p| p.from.is_some()).count()
                || self
                    .inputs
                    .iter()
                    .any(|p| p.from.as_deref() != step.inputs.get(&p.name).and_then(|m| m.source()))
            {
                self.questions.push(
                    "Which changes to the existing mappings and disclosed fields are approved?"
                        .into(),
                );
            }
            if self.questions.is_empty() {
                self.replace_call(place);
            }
        } else if let (Some(edge), Some(link)) = (place.route, follow) {
            if self.questions.is_empty() {
                self.insert(place, edge, &id, &task, &link);
            }
        }
    }
}

impl Draft {
    fn routing(&mut self, place: &mut Place<'_>, op: &Operation, id: &str) -> Option<String> {
        let file = place.file;
        let codes = &op.outputs["status"].codes;
        let mut through = None;
        let mut split = None;
        if let (Some(step), Some(p)) = (place.step, place.process) {
            through = step.outgoing.first().and_then(|e| p.routes.get(e));
            split = through
                .and_then(|edge| p.steps.get(&edge.target))
                .filter(|s| {
                    s.kind == Kind::Split
                        && s.outgoing.iter().any(|e| {
                            p.routes[e]
                                .condition
                                .as_ref()
                                .is_some_and(|c| c.field == format!("{id}.status"))
                        })
                });
        }
        if let Some(edge) = place.route {
            let mut redirect = format!(
                "<sequenceFlow id=\"{}\" sourceRef=\"{}\" targetRef=\"{id}\"",
                edge.id, edge.source
            );
            if let Some(c) = &edge.condition {
                write!(redirect, ">{}</sequenceFlow>", condition(&c.field, &c.code)).unwrap();
            } else {
                redirect.push_str("/>");
            }
            self.fragment(file,&format!("sequenceFlow {}, change only targetRef, retain any condition, name and default",edge.id),redirect);
        }
        // Reuse only this task's own checked split. The default's complete
        // set of codes was computed by the checker when the process loaded.
        if let (Some(gateway), Some(p)) = (split, place.process) {
            self.gateway = Some(gateway.id.clone());
            for code in codes {
                let edge = gateway.outgoing.iter().find(|edge| {
                    gateway
                        .exit_codes
                        .get(*edge)
                        .is_some_and(|v| v.contains(code))
                });
                self.routes.push(Outcome {
                    code: code.to_string(),
                    sequence_flow: edge.cloned(),
                    target: edge.map(|e| p.routes[e].target.clone()),
                    default: edge.is_some() && edge == gateway.default.as_ref(),
                });
            }
            if self.routes.iter().any(|out| out.target.is_none())
                || gateway
                    .exit_codes
                    .values()
                    .flatten()
                    .any(|code| !codes.contains(code))
            {
                self.questions.push(format!("Reconcile all changed status codes with the existing gateway {} and explicitly choose each missing targetRef.",gateway.id));
            }
            return None;
        }
        if codes.len() == 1 {
            let target = place.route.or(through).map(|e| e.target.clone());
            let link = through
                .map(|edge| edge.id.clone())
                .unwrap_or_else(|| place.ids.next("continue_flow"));
            self.routes.push(Outcome {
                code: codes[0].to_string(),
                sequence_flow: Some(link.clone()),
                target: target.clone(),
                default: false,
            });
            if through.is_some() {
                return None;
            }
            let mut outgoing = format!("<sequenceFlow id=\"{link}\" sourceRef=\"{id}\"");
            if let Some(next) = target {
                write!(outgoing, " targetRef=\"{next}\"").unwrap();
                self.edit(file,&next,&format!("Where incoming is explicit, replace the selected edge with {link}. Retain every other incoming edge."));
            } else {
                self.questions.push(format!(
                    "Which original destination belongs in targetRef on {link}?"
                ));
            }
            outgoing.push_str("/>");
            self.fragment(file, "process, after the task", outgoing.clone());
            return Some(outgoing);
        }
        let gateway = place.ids.next("result");
        let link = through
            .map(|edge| edge.id.clone())
            .unwrap_or_else(|| place.ids.next("to_result"));
        self.gateway = Some(gateway.clone());
        let mut routes=format!("<exclusiveGateway id=\"{gateway}\" gatewayDirection=\"Diverging\"/>\n<sequenceFlow id=\"{link}\" sourceRef=\"{id}\" targetRef=\"{gateway}\"/>");
        for code in codes {
            let edge = place.ids.next("outcome");
            write!(
                routes,
                "\n<sequenceFlow id=\"{edge}\" sourceRef=\"{gateway}\">\n  {}\n</sequenceFlow>",
                condition(&format!("{id}.status"), code.as_str())
            )
            .unwrap();
            self.routes.push(Outcome {
                code: code.to_string(),
                sequence_flow: Some(edge),
                target: None,
                default: false,
            });
        }
        self.fragment(
            file,
            "process, connect the task to its status split",
            routes,
        );
        let next=place.route.or(through).map(|e|format!(" Identify the branch continuing to {} and update its explicit incoming reference.",e.target)).unwrap_or_default();
        self.questions.push(format!("Choose targetRef for each status from {gateway}, including every business refusal.{next}"));
        None
    }

    fn deadline(&mut self, place: &mut Place<'_>, op: &Operation, id: &str) {
        let existing = place.process.and_then(|p| p.timers.get(id));
        if !op.enforces_expiry && existing.is_none() {
            return;
        }
        let choices = op
            .permitted_deadline_seconds
            .as_ref()
            .map(|times| times.to_vec())
            .unwrap_or_default();
        let mut deadline = Deadline {
            required: op.deadline_required,
            deadline_seconds: None,
            permitted_deadline_seconds: choices,
            expiry_target: None,
        };
        if let (Some(timer), Some(p)) = (existing, place.process) {
            deadline.deadline_seconds = BoundedU32::new(timer.seconds as u32).ok();
            deadline.expiry_target = p
                .steps
                .get(&timer.id)
                .and_then(|s| s.outgoing.first())
                .and_then(|e| p.routes.get(e))
                .map(|r| r.target.clone());
            if op.wait.is_none()
                && (!op.enforces_expiry
                    || op
                        .permitted_deadline_seconds
                        .as_ref()
                        .is_some_and(|v| !v.iter().any(|t| u64::from(t.get()) == timer.seconds)))
            {
                self.questions.push("The existing timer needs an approved duration and an owner that enforces expiry. Which timer and policy apply?".into());
            }
        } else if op.deadline_required {
            let timer = place.ids.next("expiry");
            let edge = place.ids.next("on_expiry");
            self.fragment(place.file,"process, attach the interrupting timer to the userTask",
                format!("<boundaryEvent id=\"{timer}\" attachedToRef=\"{id}\" cancelActivity=\"true\">\n  <timerEventDefinition><timeDuration/></timerEventDefinition>\n</boundaryEvent>\n<sequenceFlow id=\"{edge}\" sourceRef=\"{timer}\"/>"));
            self.questions.push(format!("Set a permitted elapsed duration in timeDuration on {timer} and choose targetRef on {edge} for owner-confirmed expiry."));
        }
        self.timer = Some(deadline);
    }
}

fn condition(field: &str, code: &str) -> String {
    let value = if code.is_empty() {
        "null".into()
    } else {
        format!("\"{code}\"")
    };
    format!("<conditionExpression xsi:type=\"bpmn:tFormalExpression\">{field} = {value}</conditionExpression>")
}
