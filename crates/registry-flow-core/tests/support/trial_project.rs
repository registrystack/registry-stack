// SPDX-License-Identifier: Apache-2.0
//! The same bounded search problem for the query and the installed command.
use registry_flow_core::Index;
use serde_json::{json, Value};

type Sources = Index<Vec<u8>>;
const BPMN: &str = "processes/service.bpmn";
pub const CONTRACT: &str = "contracts/providers/desk.records.json";
pub const FROM: &str = r#"from="start.flag000""#;
pub const BAD: &str = r#"from="start.date000""#;

// Vary compatible fields independently of the trial count. One boolean
// and 127 dates still require 128 attempts per input, including rejections.
pub fn project(width: usize, booleans: usize) -> Sources {
    let mut fields = json!({});
    for n in 0..booleans {
        fields[format!("flag{n:03}")] = json!({"type":"boolean","basis":"confirmed"});
    }
    for n in 0..128 - booleans {
        fields[format!("date{n:03}")] = json!({"type":"date","basis":"confirmed"});
    }
    let mut inputs = json!({});
    let mut mapping = String::new();
    for n in 0..width {
        let name = format!("value{n:03}");
        inputs[&name] = json!({"type":"boolean"});
        mapping.push_str(&format!(r#"<flow:input name="{name}" {FROM}/>"#));
    }
    let read = |inputs: Value| {
        json!({
            "activity":"read-record","recipient":"supplies","purpose":"check",
            "inputs":inputs,"origins":{},
            "outputs":{"status":{"type":"code","codes":["known"],"basis":"confirmed"}},
            "recovery":{"method":"read","protection":"none","maximumAttempts":1,
                "retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":7200}
        })
    };
    let (single_type, single_from) = if booleans == 0 {
        ("date", BAD)
    } else {
        ("boolean", FROM)
    };
    let provider = json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"desk.records","version":"1",
        "requests":{"submit":{"version":"1","fields":fields}},
        "operations":{"batch":[read(inputs)],"single":[read(json!({"flag":{"type":single_type}}))]}
    });
    let root = br#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {id: supply, version: "1"}
connections: {office: desk.records}
processes:
  supply:
    file: processes/service.bpmn
    callers: {machine: {roles: [vendor]}}
    asService: {role: worker, products: [office]}
"#;
    let service = format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:supply">
  <process id="supply" isExecutable="true">
    <startEvent id="start"><extensionElements><flow:request ref="office.submit"/></extensionElements></startEvent>
    <serviceTask id="batch"><extensionElements><flow:call ref="office.batch">
       {mapping}
    </flow:call></extensionElements></serviceTask>
    <serviceTask id="single"><extensionElements><flow:call ref="office.single">
       <flow:input name="flag" {single_from}/>
    </flow:call></extensionElements></serviceTask>
    <endEvent id="z_end"/>
    <sequenceFlow id="entry" sourceRef="start" targetRef="batch"/>
    <sequenceFlow id="more" sourceRef="batch" targetRef="single"/>
    <sequenceFlow id="done" sourceRef="single" targetRef="z_end"/>
  </process>
</definitions>"#
    );
    Sources::from([
        ("flow.yaml".into(), root.to_vec()),
        (BPMN.into(), service.into_bytes()),
        (CONTRACT.into(), serde_json::to_vec(&provider).unwrap()),
    ])
}

pub fn wide_last() -> Sources {
    fn replace(files: &mut Sources, before: &str, after: &str) {
        let source = std::str::from_utf8(&files[BPMN]).unwrap();
        assert!(source.contains(before));
        files.insert(BPMN.into(), source.replacen(before, after, 1).into_bytes());
    }
    let mut files = project(128, 1);
    // Reverse the order of the two calls so the wide call has 129 possible
    // sources including the extra result status. The selected point alone
    // exceeds its budget and must report that its visible prefix is incomplete.
    replace(
        &mut files,
        r#"sourceRef="start" targetRef="batch""#,
        r#"sourceRef="start" targetRef="single""#,
    );
    replace(
        &mut files,
        r#"sourceRef="batch" targetRef="single""#,
        r#"sourceRef="single" targetRef="batch""#,
    );
    replace(
        &mut files,
        r#"sourceRef="single" targetRef="z_end""#,
        r#"sourceRef="batch" targetRef="z_end""#,
    );
    files
}
