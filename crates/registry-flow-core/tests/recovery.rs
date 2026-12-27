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

#[test]
fn a_called_read_resolves_the_typed_start_even_when_the_bpmn_id_is_begin() {
    let mut files = project(false);
    let root = String::from_utf8(files.remove("processes/accept.bpmn").unwrap()).unwrap();
    let task = root
        .split_once("<serviceTask")
        .unwrap()
        .1
        .split_once("</serviceTask>")
        .unwrap()
        .0;
    let child = String::from_utf8(files.remove("processes/classify.bpmn").unwrap()).unwrap();
    let child = child.replace(
        r#"<sequenceFlow id="enter" sourceRef="begin" targetRef="choose"/>"#,
        &format!(
            r#"<serviceTask{task}</serviceTask>
        <sequenceFlow id="enter" sourceRef="begin" targetRef="question"/>
        <sequenceFlow id="decide" sourceRef="question" targetRef="choose"/>"#
        ),
    );
    files.insert("processes/classify.bpmn".into(), child.into_bytes());
    files.insert("processes/accept.bpmn".into(), root.into_bytes());
    let plan = load_sources(files).unwrap().plan;
    let initial = plan
        .begin("synthetic", "accept", &json!({"finding":"clear"}), 0)
        .unwrap();
    let first = plan.decide(&initial, 0, Stimulus::Wake).unwrap();
    let parent = &first.intents[0];
    let next = plan
        .decide(
            &first.state,
            1,
            Stimulus::Verified {
                key: parent.occurrence.key().unwrap(),
                output: json!({"status":"known"}),
                receipt: "parent".into(),
            },
        )
        .unwrap();
    let nested = &next.intents[0];
    assert_eq!(parent.call.step, nested.call.step);
    assert_ne!(
        parent.occurrence.key().unwrap(),
        nested.occurrence.key().unwrap()
    );
    assert_eq!(nested.process, "classify");
    let child = &plan.processes["classify"];
    assert_eq!(child.direct_source("start.finding"), Some("start.finding"));
    assert!(child.receipt_sources("question").unwrap().is_empty());
}
