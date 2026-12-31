// SPDX-License-Identifier: Apache-2.0
//! Editor and review projections derived from checked objects. These views are
//! never inputs to the interpreter and have no independent storage format.
use crate::{Index, Kind, Process, Project, Step};
use serde_json::{json, Value};
use std::collections::BTreeSet;

impl Step {
    fn decision_dependency(&self) -> Option<&str> {
        (self.kind == Kind::Decide
            || matches!(self.local, Some(crate::local::Local::Each { .. }))
                && !self.reference.is_empty())
        .then_some(self.reference.as_str())
    }
}

impl Process {
    pub(crate) fn invalid_consumers<'a>(
        &'a self,
        alias: &'a str,
        contract: &'a crate::FlowProvider,
    ) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.steps.values().flat_map(move |step| {
            step.inputs.iter().filter_map(move |(port, mapping)| {
                let (id, field) = mapping.source()?.split_once('.')?;
                let producer = self.steps.get(id)?;
                let (owner, operation) = producer.reference.split_once('.')?;
                if alias != owner || !matches!(producer.kind, Kind::Service | Kind::User) {
                    return None;
                }
                let op = contract
                    .operations
                    .get(operation)?
                    .iter()
                    .find(|op| op.settings == producer.settings)?;
                (!op.outputs.get(field)?.well_formed()).then_some((step.id.as_str(), port.as_str()))
            })
        })
    }

    fn producers<'a>(&'a self, step: &'a Step) -> impl Iterator<Item = &'a str> {
        let tests = step.outgoing.iter().filter_map(|edge| {
            self.routes[edge]
                .condition
                .as_ref()
                .map(|c| c.field.as_str())
        });
        step.sources()
            .chain(tests)
            .filter_map(|s| s.split_once('.').map(|(producer, _)| producer))
    }

    /// Keep a reader's ability to trace consumers when a new result makes
    /// checking stop at the very first branch.
    pub(crate) fn affected(&self, object: &str) -> BTreeSet<String> {
        let mut sources = BTreeSet::new();
        if let Some(step) = self.steps.get(object) {
            sources.insert(step.id.as_str());
            if step.kind == Kind::Split {
                sources.extend(self.producers(step));
            }
        }
        let mut consumers = Index::<Vec<&str>>::new();
        for step in self.steps.values() {
            if step.decision_dependency() == Some(object) {
                sources.insert(&step.id);
            }
            for producer in self.producers(step) {
                consumers
                    .entry(producer.to_string())
                    .or_default()
                    .push(&step.id);
            }
        }
        let mut todo: Vec<_> = sources.iter().copied().collect();
        while let Some(step) = todo.pop() {
            if let Some(next) = consumers.remove(step) {
                for id in next {
                    if sources.insert(id) {
                        todo.push(id);
                    }
                }
            }
        }
        sources
            .into_iter()
            .map(|s| format!("{}.{s}", self.id))
            .collect()
    }
}

impl Project {
    /// Project-scoped dependency graph. Each key is stable across a relabel.
    /// Field and evidence references use the checked producer. Copy metadata
    /// does not make an independent copy a live consumer.
    pub fn objects(&self) -> Index<Value> {
        let mut objects = Index::new();
        for (alias, c) in &self.plan.contracts {
            objects.insert(format!("provider/{alias}"),json!({
                "type":"provider","file":format!("contracts/providers/{}.json",c.provider),
                "provider":c.provider,"version":c.version,"digest":self.plan.provider_digests[alias],
                "capabilities":c.operations.keys().collect::<Vec<_>>(),
                "events":c.events.keys().collect::<Vec<_>>(),"requests":c.requests.keys().collect::<Vec<_>>()
            }));
        }
        if let Some(c) = &self.plan.composition {
            for (name, script) in &c.scripts {
                objects.insert(format!("script/{name}"),json!({
                    "type":"script","file":script.file,"runtime":script.runtime,"entry":script.entry,
                    "capabilities":["local-script"],"inputs":script.inputs,"outputs":script.outputs,
                    "pins":c.script_pins[name],
                }));
            }
        }
        for (name, d) in &self.plan.decisions {
            objects.insert(
                format!("decision/{name}"),
                json!({
                    "type":"decision","file":d.file,"label":d.label,"capabilities":["decide"],
                    "inputs":d.inputs,"outputs":d.declared_outputs(),"rules":d.rules
                }),
            );
        }
        for (id, p) in &self.plan.processes {
            let ident = |step: &str| format!("{id}.{step}");
            let outcomes: Vec<_> = p
                .steps
                .values()
                .filter(|s| s.kind == Kind::End)
                .map(|s| &s.id)
                .collect();
            let examples: Vec<_> = self
                .examples
                .iter()
                .filter(|(_, e)| e.process.as_str() == id)
                .map(|(n, _)| n)
                .collect();
            objects.insert(format!("process/{id}"),json!({
                "type":"process","file":p.definition.file,"inputs":p.input,"outputs":outcomes,
                "authority":p.definition,"start":p.start,"examples":examples,"capabilities":["check","test","review"],
                "dependencies":p.steps.keys().map(|s|ident(s)).collect::<Vec<_>>()
            }));
            if let Some(schedule) = self.plan.schedule(id) {
                let entry = objects.get_mut(&format!("process/{id}")).unwrap();
                entry["schedule"] = json!(schedule);
                entry["scheduleRulesRevision"] = json!(crate::schedule::RULES_REVISION);
            }
            for step in p.steps.values() {
                let mut dependencies = p.producers(step).map(ident).collect::<BTreeSet<_>>();
                let mut item = json!({"type":step.kind,"label":step.label,"file":p.definition.file,
                    "inputs":step.inputs,"eligibleInputs":step.eligible_inputs,"reference":step.reference,"settings":step.settings});
                if let Some(rule) = p.rounds.get(&step.id) {
                    item["rounds"] = json!(rule);
                }
                if let Some(timer) = p.timers.get(&step.id) {
                    item["deadlineSeconds"] = json!(timer.seconds);
                    dependencies.insert(ident(&timer.id));
                }
                if let Some(recheck) = p.rechecks.get(&step.id) {
                    item["recheck"] = json!(recheck);
                    dependencies.extend(recheck.exits.keys().map(|event| ident(event)));
                }
                if let Some(source) = &step.initiator {
                    item["initiator"] = json!(source)
                }
                if matches!(step.kind, Kind::Event | Kind::Request) {
                    item["outputs"] = json!(p.input);
                }
                if step.kind == Kind::Call {
                    dependencies.insert(format!("process/{}", step.reference));
                }
                if let Some(name) = step.decision_dependency() {
                    let decision = &self.plan.decisions[name];
                    dependencies.insert(format!("decision/{name}"));
                    item["inputTypes"] = json!(decision.inputs);
                    let domains: Index<_> = step
                        .decision_inputs
                        .iter()
                        .filter(|(_, f)| f.step.is_some())
                        .map(|(name, f)| (name.clone(), f))
                        .collect();
                    if !domains.is_empty() {
                        item["inputDomains"] = json!(domains);
                    }
                    if self.plan.composition.is_none() || step.decision_inputs.is_empty() {
                        item["outputs"] = decision.declared_outputs();
                    } else {
                        let review = decision
                            .review(&step.decision_inputs)
                            .expect("checked decision domain");
                        item["outputs"] = review["outputs"].clone();
                        item["decisionReview"] = review;
                    }
                    item["capabilities"] = json!(["decide"]);
                }
                if let Some(local) = &step.local {
                    // A table inside an iteration contributes one value per
                    // item, while the activity itself returns a collection.
                    item["outputs"] = json!(step.local_outputs);
                    item["local"] = json!(local);
                    item["capabilities"] = match local {
                        crate::local::Local::Prepare(_) => json!(["prepare"]),
                        crate::local::Local::Script(name) => {
                            dependencies.insert(format!("script/{name}"));
                            item["reference"] = json!(name);
                            item["inputTypes"] =
                                json!(self.plan.composition.as_ref().unwrap().scripts[name].inputs);
                            json!(["local-script"])
                        }
                        crate::local::Local::Each { .. }
                            if step.decision_dependency().is_some() =>
                        {
                            json!(["each", "decide"])
                        }
                        crate::local::Local::Each { .. } => json!(["each"]),
                    };
                }
                if let Some((alias, _)) = step.reference.split_once('.') {
                    if alias != "local" {
                        dependencies.insert(format!("provider/{alias}"));
                    }
                    if let Some(op) = self.plan.operation(step) {
                        item["capabilities"] = json!([op.activity]);
                        item["recipient"] = json!(op.recipient);
                        item["purpose"] = json!(op.purpose);
                        item["inputTypes"] = json!(op.inputs);
                        item["origins"] = json!(op.origins);
                        item["outputs"] = json!(op.outputs);
                        item["evidence"] = json!(op.requires);
                        item["evidenceSources"] = json!(step.evidence_sources);
                        item["recovery"] = json!(op.recovery);
                    }
                }
                let mut exits = Index::new();
                for edge in &step.outgoing {
                    let mut route = json!(p.routes[edge]);
                    if let Some(codes) = step.exit_codes.get(edge) {
                        route["covers"] = json!(codes);
                    }
                    exits.insert(edge.clone(), route);
                }
                item["exits"] = json!(exits);
                item["dependencies"] = json!(dependencies);
                objects.insert(ident(&step.id), item);
            }
        }
        let mut reverse = Index::<Vec<String>>::new();
        for (id, object) in &objects {
            if let Some(edges) = object.get("dependencies").and_then(Value::as_array) {
                for key in edges.iter().filter_map(Value::as_str) {
                    reverse.entry(key.into()).or_default().push(id.clone());
                }
            }
        }
        for (id, object) in &mut objects {
            object["usedBy"] = json!(reverse.remove(id).unwrap_or_default());
        }
        objects
    }
}
