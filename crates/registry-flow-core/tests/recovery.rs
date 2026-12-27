// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load_sources, Stimulus};
use serde_json::{json, Value};

#[path = "support/recovery.rs"]
mod recovery;
use recovery::{project, PROVIDER};

#[test]
fn reads_bind_the_original_start_and_have_no_settlement() {
    let files = project(false);
    let plan = load_sources(files.clone()).unwrap().plan;
    let execution = plan
        .begin("synthetic", "accept", &json!({"finding":"clear"}), 0)
        .unwrap();
    let pending = plan.decide(&execution, 0, Stimulus::Wake).unwrap();
    assert_eq!(pending.intents.len(), 1);
    let intent = &pending.intents[0];
    assert!(intent.producers.is_empty());
    assert_eq!(intent.call.values, json!({"finding":"clear"}));
    let event = || Stimulus::Verified {
        key: intent.occurrence.key().unwrap(),
        output: json!({"status":"known"}),
        receipt: "one".into(),
    };
    let confirmed = plan.decide(&pending.state, 1, event()).unwrap();
    assert_eq!(confirmed.due, Some(1_209_600_001));
    let again = plan.decide(&confirmed.state, 1, event()).unwrap();
    assert_eq!(json!(again.state), json!(confirmed.state));
    let conflict = plan
        .decide(
            &confirmed.state,
            2,
            Stimulus::Verified {
                key: intent.occurrence.key().unwrap(),
                output: json!({"status":"known"}),
                receipt: "different".into(),
            },
        )
        .unwrap();
    assert!(!conflict.state.holds.is_empty());
    let mut files = files;
    let mut c: Value = serde_json::from_slice(&files[PROVIDER]).unwrap();
    c["operations"]["check"][0]["recovery"]["settlement"] = json!("by-key");
    files.insert(PROVIDER.into(), serde_json::to_vec(&c).unwrap());
    assert!(load_sources(files).is_err());
}

#[test]
fn a_task_requires_independent_close_and_reconciliation() {
    let files = project(true);
    load_sources(files.clone()).unwrap();
    for (name, value) in [
        ("settlement", json!("manual")),
        ("settlement", json!("after-cutoff")),
        ("settlement", Value::Null),
        ("reconciliationIntervalSeconds", Value::Null),
        ("reconciliationIntervalSeconds", json!(0)),
    ] {
        let mut files = files.clone();
        let mut c: Value = serde_json::from_slice(&files[PROVIDER]).unwrap();
        let r = &mut c["operations"]["check"][0]["recovery"];
        if value.is_null() {
            r.as_object_mut().unwrap().remove(name);
        } else {
            r[name] = value;
        }
        files.insert(PROVIDER.into(), serde_json::to_vec(&c).unwrap());
        assert!(load_sources(files).is_err());
    }
}
