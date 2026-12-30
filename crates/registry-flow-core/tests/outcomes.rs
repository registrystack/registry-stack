// SPDX-License-Identifier: Apache-2.0
//! The check tells an author which results of a register action a person
//! will have to handle.
use registry_flow_core::{load, load_sources, Index, Project};
use serde_json::{json, Value};

const PROCESS: &str = "processes/put.bpmn";

/// One register action whose process has a path for each of these results.
fn project(key: bool, input: Value, codes: &[&str], evidence_seconds: u32) -> Project {
    let mut serial = input;
    serial["basis"] = json!("confirmed");
    let mut action = json!({
        "activity":"run-registry-action","recipient":"store","purpose":"open",
        "settings":{"action":"open"},"inputs":{"serial":serial},
        "origins":{"serial":{"start":true,"group":"order","field":"serial"}},
        "outputs":{"status":{"type":"code","codes":codes,"basis":"confirmed"}},
        "native":{"project":"stock","revision":format!("sha256:{}","1".repeat(64)),
            "actionRevision":format!("sha256:{}","2".repeat(64)),
            "inputs":{"serial":"serial"},"outputs":{},"effects":["entry"]},
        "recovery":{"method":"lookup","protection":"business-key","settlement":"by-key",
            "maximumAttempts":2,"retryDelaySeconds":1,"windowSeconds":90,
            "evidenceSeconds":evidence_seconds}
    });
    if key {
        action["exclusiveKey"] = json!("serial");
    }
    let routes = if codes.len() == 1 {
        r#"<endEvent id="opened"/><sequenceFlow id="after" sourceRef="open" targetRef="opened"/>"#
            .to_owned()
    } else {
        let paths: String = codes
            .iter()
            .map(|code| {
                format!(
                    r#"<endEvent id="end-{code}"/>
          <sequenceFlow id="path-{code}" sourceRef="result" targetRef="end-{code}">
            <conditionExpression xsi:type="bpmn:tFormalExpression">open.status = "{code}"</conditionExpression>
          </sequenceFlow>"#
                )
            })
            .collect();
        format!(
            r#"<exclusiveGateway id="result"/>
          <sequenceFlow id="after" sourceRef="open" targetRef="result"/>{paths}"#
        )
    };
    let process = format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
        xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1"
        expressionLanguage="urn:registry:flow:condition:1" targetNamespace="urn:example:shelves">
        <process id="put" isExecutable="true">
          <startEvent id="start"><extensionElements><flow:request ref="book.order"/></extensionElements></startEvent>
          <serviceTask id="open" name="Open the shelf"><extensionElements><flow:call ref="book.action" action="open">
            <flow:input name="serial" from="start.serial"/></flow:call></extensionElements></serviceTask>
          <sequenceFlow id="entry" sourceRef="start" targetRef="open"/>{routes}
        </process></definitions>"#
    );
    let files: Index<Vec<u8>> = [
        (
            "flow.yaml",
            json!({
                "apiVersion":"id.registrystack.org/formats/flow/project/v1alpha2",
                "kind":"FlowProject","project":{"id":"shelves","version":"1"},
                "processes":{"put":{"file":PROCESS,
                    "callers":{"machine":{"roles":["keeper"]}},
                    "asService":{"role":"recorder","products":["book"]}}},
                "connections":{"book":"breg.stock"}
            })
            .to_string(),
        ),
        (
            "contracts/providers/breg.stock.json",
            json!({
                "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
                "kind":"FlowProvider","provider":"breg.stock","version":"1",
                "requests":{"order":{"version":"1","fields":{"serial":serial}}},
                "operations":{"action":[action]}
            })
            .to_string(),
        ),
        (PROCESS, process),
    ]
    .into_iter()
    .map(|(name, text)| (name.into(), text.into_bytes()))
    .collect();
    load_sources(files).unwrap()
}

fn codes(project: &Project) -> Vec<String> {
    project
        .register_advice()
        .iter()
        .map(|advice| advice.code.clone())
        .collect()
}

#[test]
fn a_result_without_a_path_is_named_at_its_step() {
    let reference = json!({"type":"reference"});
    let advice = project(true, reference, &["committed"], 300).register_advice();
    assert_eq!(advice.len(), 2);
    for (found, result) in advice.iter().zip(["refused", "conflict"]) {
        assert_eq!(found.code, format!("flow.action.{result}-without-path"));
        assert_eq!(found.path, "/open");
        assert_eq!(found.object_id, "open");
        assert!(found.message.contains("in the step Open the shelf"));
        assert!(found.suggested_action.contains(result));
        let source = found.source.as_ref().unwrap();
        assert_eq!((source.file.as_str(), source.line), (PROCESS, Some(7)));
        assert!(found.is_advisory(), "a correct project can keep this");
    }
}

#[test]
fn a_drawn_path_needs_no_advice() {
    let reference = || json!({"type":"reference"});
    let every = project(
        true,
        reference(),
        &["committed", "refused", "conflict"],
        300,
    );
    assert!(codes(&every).is_empty());
    let one = project(true, reference(), &["committed", "refused"], 300);
    assert_eq!(codes(&one), ["flow.action.conflict-without-path"]);
}

#[test]
fn a_step_without_such_a_result_gets_no_advice() {
    // No key can be held and no record is named that can have changed.
    let text = json!({"type":"string","maximumLength":20});
    let added = project(false, text, &["committed"], 300);
    assert_eq!(codes(&added), ["flow.action.refused-without-path"]);
    // A process that only reads the register changes nothing.
    let reads = load("../../products/flow/examples/directory-check").unwrap();
    assert!(codes(&reads).is_empty());
}

#[test]
fn evidence_that_outlives_the_receipt_of_the_register_is_named() {
    let every = &["committed", "refused", "conflict"];
    let with = |seconds| project(true, json!({"type":"reference"}), every, seconds);
    assert!(with(604_800).register_advice().is_empty());
    let advice = with(604_801).register_advice();
    assert_eq!(advice.len(), 1);
    assert_eq!(advice[0].code, "flow.action.evidence-outlives-receipt");
    assert_eq!(
        advice[0].path,
        "/operations/action/0/recovery/evidenceSeconds"
    );
    assert_eq!(advice[0].file, "contracts/providers/breg.stock.json");
}
