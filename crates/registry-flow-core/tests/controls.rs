// SPDX-License-Identifier: Apache-2.0
//! All controls on an ordinary local callable. No live owner or clock.
use registry_flow_core::{load_sources, Execution, Index, Project, Stimulus};
use serde_json::{json, Value};

fn files() -> Index<Vec<u8>> {
    let code = json!({"type":"code","codes":["clear","revisit"],"basis":"confirmed"});
    let input = json!({"quality":code});
    let manifest = json!({
        "apiVersion":"id.registrystack.org/formats/flow/project/v1alpha2",
        "kind":"FlowProject","project":{"id":"control_checks","version":"1"},
        "processes":{
            "review":{"file":"processes/review.bpmn","callable":{
                "inputs":{"sites":{"type":"collection","identity":"ref","maximumItems":8,
                    "maximumBytes":8192,"basis":"confirmed","items":{
                        "ref":{"type":"reference","basis":"confirmed"},"quality":code}}},
                "returns":{"reviewed":{}}}},
            "inspect":{"file":"processes/inspect.bpmn","callable":{"inputs":input,
                "returns":{"clear":{},"limit_reached":{}}}},
            "visit":{"file":"processes/visit.bpmn","callable":{"inputs":input,
                "returns":{"clear":{},"revisit":{}}}}
        }
    });
    let mut files = Index::new();
    files.insert(
        "flow.yaml".into(),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    );
    for (id, body) in [
        (
            "review",
            r#"
<startEvent id="begin"/><parallelGateway id="checks"/>
<intermediateCatchEvent id="file"><timerEventDefinition><timeDuration>PT2S</timeDuration></timerEventDefinition></intermediateCatchEvent>
<callActivity id="survey" calledElement="inspect">
 <extensionElements>
  <flow:items from="start.sites" item="site" output="results" concurrency="2"/>
  <flow:input name="quality" from="site.quality"/>
 </extensionElements>
 <multiInstanceLoopCharacteristics/>
</callActivity>
<parallelGateway id="together"/><endEvent id="reviewed"/>
<sequenceFlow id="entry" sourceRef="begin" targetRef="checks"/>
<sequenceFlow id="site_path" sourceRef="checks" targetRef="survey"/>
<sequenceFlow id="file_path" sourceRef="checks" targetRef="file"/>
<sequenceFlow id="surveyed" sourceRef="survey" targetRef="together"/>
<sequenceFlow id="filed" sourceRef="file" targetRef="together"/>
<sequenceFlow id="finish" sourceRef="together" targetRef="reviewed"/>"#,
        ),
        (
            "inspect",
            r#"
<startEvent id="begin"/>
<callActivity id="reassess" calledElement="visit">
 <extensionElements>
  <flow:input name="quality" from="start.quality"/>
  <flow:repeat whileOutcome="revisit" delayDays="2"/>
 </extensionElements>
 <standardLoopCharacteristics loopMaximum="3"/>
</callActivity>
<exclusiveGateway id="route" default="limit"/>
<endEvent id="clear"/><endEvent id="limit_reached"/>
<sequenceFlow id="entry" sourceRef="begin" targetRef="reassess"/>
<sequenceFlow id="result" sourceRef="reassess" targetRef="route"/>
<sequenceFlow id="ok" sourceRef="route" targetRef="clear"><conditionExpression xsi:type="tFormalExpression">reassess.outcome = "clear"</conditionExpression></sequenceFlow>
<sequenceFlow id="limit" sourceRef="route" targetRef="limit_reached"/>"#,
        ),
        (
            "visit",
            r#"
<startEvent id="begin"/>
<intermediateCatchEvent id="ask"><timerEventDefinition><timeDuration>PT1S</timeDuration></timerEventDefinition></intermediateCatchEvent>
<exclusiveGateway id="route" default="repeat"/>
<endEvent id="clear"/><endEvent id="revisit"/>
<sequenceFlow id="entry" sourceRef="begin" targetRef="ask"/>
<sequenceFlow id="result" sourceRef="ask" targetRef="route"/>
<sequenceFlow id="ok" sourceRef="route" targetRef="clear"><conditionExpression xsi:type="tFormalExpression">start.quality = "clear"</conditionExpression></sequenceFlow>
<sequenceFlow id="repeat" sourceRef="route" targetRef="revisit"/>"#,
        ),
    ] {
        let text = format!(
            r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" targetNamespace="urn:example:checks" expressionLanguage="urn:registry:flow:condition:1"><process id="{id}" isExecutable="true">{body}</process></definitions>"#
        );
        files.insert(format!("processes/{id}.bpmn"), text.into_bytes());
    }
    files
}

fn wake(p: &Project, mut state: Execution, at: i64) -> (Execution, Option<i64>) {
    for _ in 0..40 {
        let checkpoint = serde_json::to_vec(&state).unwrap();
        let recovered = serde_json::from_slice(&checkpoint).unwrap();
        let transition = p.plan.decide(&recovered, at, Stimulus::Wake).unwrap();
        assert!(transition.intents.is_empty());
        state = transition.state;
        if !transition.more {
            return (state, transition.due);
        }
    }
    panic!("failed to reach a wait")
}

fn run(p: &Project, sites: Value) -> Execution {
    let mut state = p
        .plan
        .begin("proof", "review", &json!({"sites":sites}), 0)
        .unwrap();
    let mut at = 0;
    for _ in 0..64 {
        let (next, due) = wake(p, state, at);
        if next.progress.end.is_some() {
            return next;
        }
        let (duplicate, same_due) = wake(p, next.clone(), at);
        assert_eq!(same_due, due);
        assert_eq!(
            serde_json::to_value(&duplicate).unwrap(),
            serde_json::to_value(&next).unwrap()
        );
        state = next;
        at = due.unwrap();
    }
    panic!("no completion")
}

fn returned<'a>(e: &'a Execution, path: &str) -> &'a Value {
    let mut matches = e
        .completed
        .values()
        .filter(|v| v.occurrence.example_path() == path);
    let first = matches.next().unwrap();
    assert!(matches.next().is_none());
    &first.output
}

fn with_returned_field(mut field: Value) -> Index<Vec<u8>> {
    let mut files = files();
    let mut manifest: Value = serde_json::from_slice(&files["flow.yaml"]).unwrap();
    let processes = &mut manifest["processes"];
    processes["review"]["callable"]["inputs"]["sites"]["items"]["detail"] = field.clone();
    let inspect = &mut processes["inspect"]["callable"];
    inspect["inputs"]["detail"] = field.clone();
    field["from"] = json!("start.detail");
    for outcome in ["clear", "limit_reached"] {
        inspect["returns"][outcome]["fields"]["checkedAt"] = field.clone();
    }
    files.insert("flow.yaml".into(), serde_json::to_vec(&manifest).unwrap());
    let xml = files.get_mut("processes/review.bpmn").unwrap();
    *xml = std::str::from_utf8(xml)
        .unwrap()
        .replace(
            "</extensionElements>",
            r#"<flow:input name="detail" from="site.detail"/></extensionElements>"#,
        )
        .into_bytes();
    files
}

#[test]
fn each_called_procedure_returns_its_instant_in_membership_order() {
    let project = load_sources(with_returned_field(
        json!({"type":"instant","basis":"confirmed"}),
    ))
    .unwrap();
    let first = "2027-01-03T08:00:00.123456789Z";
    let last = "2027-01-03T08:00:01Z";
    let e = run(
        &project,
        json!([
            {"ref":"A","quality":"revisit","detail":first},
            {"ref":"B","quality":"clear","detail":last}
        ]),
    );
    assert_eq!(
        returned(&e, "site_path/survey")["results"],
        json!([
            {"outcome":"limit_reached","checkedAt":first},{"outcome":"clear","checkedAt":last}
        ])
    );
}

#[test]
fn an_oversized_procedure_result_names_its_field() {
    let files =
        with_returned_field(json!({"type":"string","basis":"confirmed","maximumLength":30000}));
    let errors = load_sources(files).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.code == "flow.call.bounds" && e.message.contains("checkedAt")),
        "{errors:?}"
    );
}

#[test]
fn branches_collect_in_membership_order_and_exhaust_only_the_repeated_item() {
    let p = load_sources(files()).unwrap();
    let input = json!([{"ref":"A","quality":"revisit"},{"ref":"B","quality":"clear"}]);
    let e = run(&p, input);
    assert_eq!(e.progress.end.as_deref(), Some("reviewed"));
    assert_eq!(e.logical_time, 345603000);
    assert_eq!(
        *returned(&e, "site_path/survey"),
        json!({"count":2,"results":[{"outcome":"limit_reached"},{"outcome":"clear"}]})
    );
    assert_eq!(
        *returned(&e, "site_path/survey[A]/reassess"),
        json!({"passes":3,"outcome":"limit_reached"})
    );
    assert_eq!(
        *returned(&e, "site_path/survey[B]/reassess"),
        json!({"passes":1,"outcome":"clear"})
    );
    assert_eq!(
        e.progress.route.iter().filter(|s| *s == "together").count(),
        1
    );
    assert_eq!(
        e.progress
            .route
            .iter()
            .filter(|s| s.ends_with("/ask"))
            .count(),
        4
    );
    assert!(e
        .progress
        .route
        .iter()
        .any(|s| s == "site_path/survey[A]/reassess[3]/ask"));
}

#[test]
fn slot_count_changes_elapsed_time_and_never_uses_position_as_identity() {
    let mut f = files();
    let p = load_sources(f.clone()).unwrap();
    let sites: Vec<_> = (0..8)
        .map(|i| json!({"ref":i.to_string(),"quality":"clear"}))
        .collect();
    assert_eq!(run(&p, json!(sites)).logical_time, 4000);
    assert_eq!(
        *returned(&run(&p, json!([])), "site_path/survey"),
        json!({"count":0,"results":[]})
    );
    assert!(p
        .plan
        .begin("proof", "review", &json!({"sites":[sites[0],sites[0]]}), 0)
        .is_err());
    let xml = f.get_mut("processes/review.bpmn").unwrap();
    *xml = String::from_utf8(xml.clone())
        .unwrap()
        .replace(" concurrency=\"2\"", "")
        .replace(
            "multiInstanceLoopCharacteristics/",
            "multiInstanceLoopCharacteristics isSequential=\"true\"/",
        )
        .into_bytes();
    let seq = load_sources(f).unwrap();
    assert_eq!(run(&seq, json!(sites)).logical_time, 8000);
    assert_eq!(
        p.plan.composition.as_ref().unwrap().bounds["review"].waits,
        3
    );
    assert_eq!(
        seq.plan.composition.as_ref().unwrap().bounds["review"].waits,
        2
    );
}

#[test]
fn controls_reject_ambiguous_permissions_and_unbounded_markers() {
    for (process, old, new) in [
        ("review", "concurrency=\"2\"", "concurrency=\"0\""),
        ("review", "concurrency=\"2\"", ""),
        ("review", "concurrency=\"2\"", "concurrency=\"9\""),
        ("review", "item=\"site\"", "item=\"start\""),
        (
            "review",
            "multiInstanceLoopCharacteristics/",
            "multiInstanceLoopCharacteristics isSequential=\"true\"/",
        ),
        ("review", "from=\"site.quality\"", "from=\"file.quality\""),
        ("review", "targetRef=\"together\"", "targetRef=\"reviewed\""),
        ("inspect", "loopMaximum=\"3\"", ""),
        (
            "inspect",
            "loopMaximum=\"3\"",
            "loopMaximum=\"3\" testBefore=\"true\"",
        ),
        (
            "inspect",
            "whileOutcome=\"revisit\"",
            "whileOutcome=\"missing\"",
        ),
        ("inspect", "delayDays=\"2\"", "delayDays=\"0\""),
    ] {
        let mut f = files();
        let xml = f.get_mut(&format!("processes/{process}.bpmn")).unwrap();
        let modified = String::from_utf8(xml.clone())
            .unwrap()
            .replacen(old, new, 1);
        assert_ne!(modified.as_bytes(), xml);
        *xml = modified.into_bytes();
        assert!(load_sources(f).is_err(), "{new}");
    }
}
