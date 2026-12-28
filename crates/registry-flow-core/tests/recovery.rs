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

fn nested_reader() -> registry_flow_core::Index<Vec<u8>> {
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
    files
}

#[test]
fn callable_start_proofs_cannot_be_forged_by_same_typed_fields_or_an_unrelated_trigger() {
    let mut files = nested_reader();
    let mut contract: Value = serde_json::from_slice(&files[PROVIDER]).unwrap();
    contract["requests"]["submit"]["fields"]["other"] =
        contract["requests"]["submit"]["fields"]["finding"].clone();
    contract["operations"]["nested"] = contract["operations"]["check"].clone();
    contract["operations"]["nested"][0]["origins"]["finding"]["trigger"] =
        json!({"provider":"desk.incoming","request":"submit","version":"1"});
    files.insert(PROVIDER.into(), serde_json::to_vec(&contract).unwrap());
    let child = "processes/classify.bpmn";
    files.insert(
        child.into(),
        String::from_utf8(files[child].clone())
            .unwrap()
            .replace("office.check", "office.nested")
            .into_bytes(),
    );
    load_sources(files.clone()).unwrap();
    let mut swapped = files.clone();
    let root = "processes/accept.bpmn";
    let at_call =
        String::from_utf8(files[root].clone())
            .unwrap()
            .replacen("start.finding", "start.other", 1);
    swapped.insert(root.into(), at_call.into_bytes());
    for project in [swapped, {
        contract["operations"]["nested"][0]["origins"]["finding"]["trigger"]["version"] =
            json!("2");
        files.insert(PROVIDER.into(), serde_json::to_vec(&contract).unwrap());
        files
    }] {
        let problem = load_sources(project).unwrap_err();
        assert_eq!(problem[0].file, root);
        assert_eq!(problem[0].field, "assess.finding");
        let d = &problem[0];
        assert_eq!(d.code, "flow.mapping.origin");
        for expected in [
            "accept/assess",
            "classify",
            "start.finding",
            "desk.incoming",
            "submit",
        ] {
            assert!(
                d.message.contains(expected),
                "{expected} missing in {}",
                d.message
            );
        }
        let m = d
            .mapping
            .as_deref()
            .expect("callable input and required origin");
        assert_eq!(
            (&m.process[..], &m.step[..], &m.input[..]),
            ("accept", "assess", "finding")
        );
        assert!(m.expected.origin.as_ref().unwrap().start);
        assert!(m.eligible_inputs.is_empty() && !m.complete);
        assert!(d.source.as_ref().unwrap().line.is_some());
    }
}

#[test]
fn a_called_read_resolves_the_typed_start_even_when_the_bpmn_id_is_begin() {
    let files = nested_reader();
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

#[test]
fn only_matching_proof_releases_an_expired_occurrence_even_when_already_observed() {
    let plan = load_sources(project(false)).unwrap().plan;
    let input = plan
        .begin("synthetic", "accept", &json!({"finding":"blocked"}), 0)
        .unwrap();
    let mut pending = plan.decide(&input, 0, Stimulus::Wake).unwrap().state;
    let key = pending.pending.keys().next().unwrap().clone();
    let result = |receipt: &str| Stimulus::Verified {
        key: key.clone(),
        output: json!({"status":"known"}),
        receipt: receipt.into(),
    };
    pending
        .holds
        .entry(key.clone())
        .or_default()
        .insert("recovery-expired".into());
    let done = plan.decide(&pending, 1, result("original")).unwrap().state;
    assert!(done.holds.is_empty());
    assert_eq!(done.progress.end.as_deref(), Some("referred"));

    // A previous worker could persist completion before clearing the hold.
    pending
        .holds
        .entry(key.clone())
        .or_default()
        .insert("independent".into());
    let mut old = plan.decide(&pending, 1, result("original")).unwrap().state;
    old.holds
        .get_mut(&key)
        .unwrap()
        .insert("recovery-expired".into());
    let conflict = plan.decide(&old, 2, result("different")).unwrap().state;
    assert!(conflict.holds[&key].contains("evidence-conflict"));
    assert!(conflict.holds[&key].contains("recovery-expired"));
    let repaired = plan.decide(&old, 2, result("original")).unwrap().state;
    assert_eq!(repaired.holds[&key].len(), 1);
    assert!(repaired.holds[&key].contains("independent"));
    assert!(repaired.progress.end.is_none());
    assert_eq!(json!(repaired.completed), json!(old.completed));
}
