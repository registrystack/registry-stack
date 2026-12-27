// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, load_sources, Index, Stimulus};
use serde_json::{json, Value};

const ROOT: &str = "../../products/flow/examples/waiting-room";
const PROVIDER: &str = "contracts/providers/desk.incoming.json";

fn project(human: bool) -> Index<Vec<u8>> {
    let mut files = load(ROOT).unwrap().sources().clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    let replace = |files: &mut Index<Vec<u8>>, name: &str, a: &str, b: &str| {
        let text = String::from_utf8(files.remove(name).unwrap()).unwrap();
        assert!(text.contains(a));
        files.insert(name.into(), text.replace(a, b).into_bytes());
    };
    replace(
        &mut files,
        "flow.yaml",
        "    callers:",
        "    asService: {role: worker, products: [office]}\n    callers:",
    );
    let decl = "processes/accept.bpmn";
    let tag = if human { "userTask" } else { "serviceTask" };
    replace(
        &mut files,
        decl,
        r#"<sequenceFlow id="entered" sourceRef="start" targetRef="assess"/>"#,
        &format!(
            r#"
        <{tag} id="question"><extensionElements><flow:call ref="office.check">
            <flow:input name="finding" from="start.finding"/>
        </flow:call></extensionElements></{tag}>
        <sequenceFlow id="entered" sourceRef="start" targetRef="question"/>
        <sequenceFlow id="done" sourceRef="question" targetRef="assess"/>"#
        ),
    );
    let mut contract: Value = serde_json::from_slice(&files[PROVIDER]).unwrap();
    let mut op = json!({
        "activity":if human{"request-decision"}else{"read-record"},"recipient":"desk","purpose":"check",
        "inputs":contract["requests"]["submit"]["fields"],"origins":{"finding":{"start":true,"group":"filing","field":"finding"}},
        "outputs":{"status":{"type":"code","codes":["known"],"basis":"confirmed"}},
        "recovery":{"method":if human{"lookup"}else{"read"},"protection":if human{"business-key"}else{"none"},
            "maximumAttempts":2,"retryDelaySeconds":2,"windowSeconds":3600,"evidenceSeconds":7200}
    });
    if human {
        op["recovery"]["settlement"] = json!("by-key");
        op["recovery"]["reconciliationIntervalSeconds"] = json!(30);
    }
    contract["operations"] = json!({"check":[op]});
    files.insert(PROVIDER.into(), serde_json::to_vec(&contract).unwrap());
    files
}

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
