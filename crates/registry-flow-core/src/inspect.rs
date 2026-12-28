// SPDX-License-Identifier: Apache-2.0
//! Editor and review projections derived from checked objects. These views are
//! never inputs to the interpreter and have no independent storage format.
use crate::{Index, Kind, Mapping, Process, Project, Step};
use serde_json::{json, Value};
use std::collections::BTreeSet;

impl Process {
    fn producers<'a>(&'a self, step: &'a Step) -> impl Iterator<Item = &'a str> {
        let tests = step.outgoing.iter().filter_map(|edge| {
            self.routes[edge]
                .condition
                .as_ref()
                .map(|c| c.field.as_str())
        });
        step.inputs
            .values()
            .filter_map(Mapping::source)
            .chain(step.initiator.as_deref())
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
            if step.kind == Kind::Decide && step.reference == object {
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
    /// Field references use the producer ID, excluding grants and copied-from
    /// metadata, which do not make an independent copy a live consumer.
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
        for (name, d) in &self.plan.decisions {
            objects.insert(
                format!("decision/{name}"),
                json!({
                    "type":"decision","file":d.file,"label":d.label,"capabilities":["decide"],
                    "inputs":d.inputs,"outputs":{(d.output.clone()):d.codes},"rules":d.rules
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
            for step in p.steps.values() {
                let mut dependencies = p.producers(step).map(ident).collect::<BTreeSet<_>>();
                let mut item = json!({"type":step.kind,"label":step.label,"file":p.definition.file,
                    "inputs":step.inputs,"eligibleInputs":step.eligible_inputs,"reference":step.reference,"settings":step.settings});
                if let Some(timer) = p.timers.get(&step.id) {
                    item["deadlineSeconds"] = json!(timer.seconds);
                    dependencies.insert(ident(&timer.id));
                }
                if let Some(source) = &step.initiator {
                    item["initiator"] = json!(source)
                }
                if matches!(step.kind, Kind::Event | Kind::Request) {
                    item["outputs"] = json!(p.input);
                }
                if step.kind == Kind::Decide {
                    let decision = &self.plan.decisions[&step.reference];
                    dependencies.insert(format!("decision/{}", step.reference));
                    item["inputTypes"] = json!(decision.inputs);
                    item["outputs"] = json!({(decision.output.clone()):decision.codes});
                    item["capabilities"] = json!(["decide"]);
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
                        item["recovery"] = json!(op.recovery);
                    }
                }
                let mut exits = Index::new();
                for edge in &step.outgoing {
                    let route = &p.routes[edge];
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
