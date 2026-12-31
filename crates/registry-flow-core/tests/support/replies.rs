// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{Index, Project};
use serde_json::Value;

pub fn replies(project: &Project, name: &str) -> Index<Value> {
    let path = format!("examples/{name}.json");
    let source: Value = serde_json::from_slice(&project.sources()[&path]).unwrap();
    let mut replies = Index::new();
    for event in source["events"].as_array().unwrap() {
        if let Some(step) = event["step"].as_str() {
            assert!(replies
                .insert(step.into(), event["response"].clone())
                .is_none());
        }
    }
    replies
}
