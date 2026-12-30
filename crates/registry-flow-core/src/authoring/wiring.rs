// SPDX-License-Identifier: Apache-2.0
//! Draft call facts for one captured BPMN location. These never enter the plan.
use super::{eligible, Authoring, Query, NARROW, TRIALS};
use crate::{Fields, Index, Kind, Mapping, Operation, Plan, Process, Settings, Step};

#[derive(Debug, Default)]
pub struct Wiring {
    pub reference: String,
    pub settings: Settings,
    /// Sources individually verified in context or verified together below.
    pub verified: Index<Vec<String>>,
    /// Shape and origin candidates only. Never copy these into an executable call.
    pub potential: Index<Vec<String>>,
    /// One complete call passed the checker. Installation and routing are separate.
    pub combined: bool,
    /// All input/source pairs for this tuple were examined.
    pub complete: bool,
    pub blockers: Vec<String>,
}

impl Authoring {
    pub fn wiring(&self, reference: &str, settings: &Settings) -> Option<&Wiring> {
        self.wiring
            .iter()
            .find(|w| w.reference == reference && &w.settings == settings)
    }
}

impl Query {
    pub(super) fn wire(
        &mut self,
        plan: &Plan,
        p: &Process,
        id: &str,
        state: &Fields,
        mut potential: Index<Vec<String>>,
    ) {
        let Some(reference) = self.scaffold.take() else {
            return;
        };
        let Some((alias, name)) = reference.split_once('.') else {
            return;
        };
        let Some(variants) = plan
            .contracts
            .get(alias)
            .and_then(|c| c.operations.get(name))
        else {
            return;
        };
        let mut budget = self.remaining(p);
        let mut variants: Vec<_> = variants.iter().collect();
        variants.sort_by_key(|op| &op.settings);
        for op in variants {
            let mut wiring = Wiring {
                reference: reference.clone(),
                settings: op.settings.clone(),
                ..Wiring::default()
            };
            let old = p.steps.get(id);
            let kind = if op.activity.human() {
                Kind::User
            } else {
                Kind::Service
            };
            if old.is_some_and(|s| s.kind != kind) {
                wiring
                    .blockers
                    .push("Select a matching task or one sequence flow for this operation.".into());
                self.facts.wiring.push(wiring);
                continue;
            }
            let unchanged =
                old.is_some_and(|s| s.reference == reference && s.settings == op.settings);
            let mut trial = candidate(id, kind, &reference, op, old);
            if unchanged {
                // Inspection or failed-call repair has already paid for this
                // exact tuple with all the other explicit inputs held fixed.
                if let Some(point) = &self.facts.at {
                    wiring.verified.clone_from(&point.eligible_inputs);
                    wiring.potential = std::mem::take(&mut potential);
                    wiring.complete = point.complete;
                }
            } else {
                (wiring.verified, wiring.complete) = eligible(
                    plan,
                    p,
                    &trial,
                    state,
                    &mut budget,
                    Some(&mut wiring.potential),
                );
            }
            if !wiring.complete {
                self.facts.blocker = Some(NARROW.into());
                wiring.blockers.push(NARROW.into());
            } else if !unchanged && (!trial.sources.is_empty() || !op.requires.is_empty()) {
                wiring.blockers.push(
                    "Confirm the private evidence roles for this operation before wiring it."
                        .into(),
                );
            } else {
                wiring.combine(plan, p, &mut trial, state, op);
            }
            self.facts.wiring.push(wiring);
        }
        self.facts.trials.insert(p.id.clone(), TRIALS - budget);
    }
}

impl Wiring {
    fn combine(
        &mut self,
        plan: &Plan,
        p: &Process,
        trial: &mut Step,
        state: &Fields,
        op: &Operation,
    ) {
        // Fill only missing required inputs. A valid explicit mapping stays
        // fixed even when a different source would also be legal.
        for (name, field) in &op.inputs {
            if field.optional || trial.inputs.contains_key(name) {
                continue;
            }
            let candidates = self.verified.get(name).or_else(|| self.potential.get(name));
            match candidates.map(Vec::as_slice).unwrap_or_default() {
                [key] => {
                    trial.inputs.insert(name.clone(), Mapping::From(key.clone()));
                }
                [] => self.blockers.push(format!("No source for {name} has the required type and origin here. Check the upstream route.")),
                _ => self.blockers.push(format!("Choose one source for {name} before checking the call.")),
            }
        }
        if !self.blockers.is_empty() {
            return;
        }
        if let Err(d) = plan.check_call(p, trial, state) {
            self.blockers.push(match d.code.as_str() {
                "flow.operation.unavailable" => {
                    let alias = self.reference.split_once('.').unwrap().0;
                    format!("Ask the operator for an asService role and include {alias} in asService.products.")
                }
                "flow.timer.required" | "flow.timer.capability" | "flow.timer.selection" => d.suggested_action.clone(),
                _ => "Check the selected inputs, their shared origin and the operation's required evidence together.".into(),
            });
            return;
        }
        self.combined = true;
        for (name, mapping) in &trial.inputs {
            if let Some(key) = mapping.source() {
                self.verified
                    .entry(name.clone())
                    .or_insert_with(|| vec![key.to_owned()]);
            }
        }
    }
}

// For an insertion the sequence-flow ID is a diagnostic anchor only. It
// cannot inherit a task timer, inputs, a private source or a generated ID.
fn candidate(id: &str, kind: Kind, reference: &str, op: &Operation, old: Option<&Step>) -> Step {
    let mut step = Step {
        id: id.into(),
        label: String::new(),
        kind,
        reference: reference.into(),
        settings: op.settings.clone(),
        inputs: Index::new(),
        sources: Index::new(),
        source_names: Index::new(),
        wait: None,
        control: None,
        item_identity: None,
        local: None,
        local_outputs: Index::new(),
        decision_inputs: Index::new(),
        published: Default::default(),
        proposed: Vec::new(),
        roles: Index::new(),
        default: None,
        outgoing: Vec::new(),
        incoming: Vec::new(),
        initiator: None,
        eligible_inputs: Index::new(),
        evidence_sources: Vec::new(),
        exit_codes: Index::new(),
    };
    if let Some(old) = old {
        step.inputs.clone_from(&old.inputs);
        if old.reference != reference || old.settings != op.settings {
            step.inputs.retain(|name, _| op.inputs.contains_key(name));
        } else {
            // Explicit evidence binds this exact call. A replacement must
            // establish its own roles before it can be accepted.
            step.sources.clone_from(&old.sources);
            step.source_names.clone_from(&old.source_names);
        }
    }
    step
}

impl Authoring {
    pub(super) fn render_drafts(
        &self,
        checked: Option<&crate::Project>,
        point: Option<(&str, &str)>,
        reference: &str,
    ) -> Vec<crate::scaffold::Draft> {
        use crate::scaffold::{draft, Variant};
        let process = point.and_then(|(name, _)| checked?.plan.processes.get(name));
        let empty = Index::new();
        let mut drafts = Vec::new();
        for row in self
            .starts
            .iter()
            .chain(&self.activities)
            .filter(|row| row.reference == reference && row.provider.is_some())
        {
            let (variant, wiring) = match (&row.trigger, &row.operation) {
                (Some(t), _) if row.kind == "request" => (Variant::Request(t), None),
                (Some(t), _) => (Variant::Event(t), None),
                (_, Some(op)) => (Variant::Operation(op), self.wiring(reference, &op.settings)),
                _ => continue,
            };
            let mut item = draft(
                checked,
                process,
                point.map(|(_, id)| id),
                reference,
                variant,
                wiring.map_or(&empty, |w| &w.verified),
                checked.is_some() && wiring.is_some_and(|w| w.complete && w.combined),
            );
            if let Some(w) = wiring {
                item.questions.extend(w.blockers.iter().cloned());
                for port in &mut item.inputs {
                    if let Some(keys) = w.potential.get(&port.name) {
                        port.potential = keys
                            .iter()
                            .filter(|k| !port.choices.contains(k))
                            .cloned()
                            .collect();
                    }
                }
            }
            if let Some(project) = checked {
                item.verify_with(project, |files| {
                    crate::load_sources(files).is_ok_and(|candidate| {
                        !candidate.examples.is_empty() && candidate.test().diagnostics.is_empty()
                    })
                });
            }
            // No proposed file bytes need to outlive the in-memory check.
            item.proposed.clear();
            drafts.push(item);
        }
        drafts
    }
}
