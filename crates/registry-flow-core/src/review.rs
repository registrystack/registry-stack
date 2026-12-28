// SPDX-License-Identifier: Apache-2.0
use crate::{Index, Project};
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Review {
    pub scope: &'static str,
    pub decisions: Index<Value>,
    pub processes: Index<Value>,
    pub contracts: Vec<String>,
    pub examples: Index<Value>,
    pub expectations: Index<Value>,
    pub copies: Value,
    pub changes: Index<Value>,
}
impl Project {
    pub fn review(&self, previous: &Project) -> Review {
        let mut decisions = Index::new();
        let mut processes = Index::new();
        let mut examples = Index::new();
        let mut expectations = Index::new();
        let old = previous.test();
        let new = self.test();
        let changed = |a: &Value, b: &Value| json!({"before":a,"after":b});
        for id in self
            .plan
            .decisions
            .keys()
            .chain(previous.plan.decisions.keys())
        {
            let a = json!(previous.plan.decisions.get(id));
            let b = json!(self.plan.decisions.get(id));
            if a != b {
                decisions.insert(id.clone(), changed(&a, &b));
            }
        }
        let contracts: Vec<_> = self
            .plan
            .contracts
            .keys()
            .chain(previous.plan.contracts.keys())
            .filter(|alias| {
                self.plan.provider_digests.get(*alias) != previous.plan.provider_digests.get(*alias)
            })
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        for id in self
            .plan
            .processes
            .keys()
            .chain(previous.plan.processes.keys())
        {
            let a = previous.plan.processes.get(id);
            let b = self.plan.processes.get(id);
            let uses = a
                .iter()
                .chain(b.iter())
                .flat_map(|p| p.steps.values())
                .any(|s| {
                    decisions.contains_key(&s.reference)
                        || s.reference
                            .split_once('.')
                            .is_some_and(|(alias, _)| contracts.iter().any(|k| k == alias))
                });
            if uses || json!(a) != json!(b) {
                processes.insert(id.clone(), changed(&json!(a), &json!(b)));
            }
        }
        for id in previous.examples.keys().chain(self.examples.keys()) {
            let before = json!(previous.examples.get(id).map(|e| &e.expect));
            let after = json!(self.examples.get(id).map(|e| &e.expect));
            if before != after {
                expectations.insert(id.clone(), changed(&before, &after));
            }
            let a = json!(old.examples.get(id));
            let b = json!(new.examples.get(id));
            if a != b || json!(previous.examples.get(id)) != json!(self.examples.get(id)) {
                examples.insert(id.clone(), changed(&a, &b));
            }
        }
        let previous_objects = previous.objects();
        let objects = self.objects();
        let mut changes = Index::new();
        for key in previous_objects
            .keys()
            .chain(objects.keys())
            .collect::<std::collections::BTreeSet<_>>()
        {
            let before = previous_objects.get(key);
            let after = objects.get(key);
            if before != after {
                changes.insert(key.clone(), changed(&json!(before), &json!(after)));
            }
        }
        Review {
            changes,
            scope: "project",
            decisions,
            processes,
            contracts,
            examples,
            expectations,
            copies: json!(self.plan.copies),
        }
    }
}

/// An offline comparison cannot establish the authority of the baseline.
pub const BASELINE_NOTE: &str = "Local baseline, approval unverified.";
