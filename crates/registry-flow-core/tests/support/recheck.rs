// SPDX-License-Identifier: Apache-2.0
//! An office decides about a record. While it does, the record is read again,
//! and two of its states end the wait. Used by local and PostgreSQL tests.
#![allow(dead_code)] // Each test binary uses a part of this project.
use registry_flow_core::Index;
use serde_json::{json, Value};

pub const PROCESS: &str = "processes/case.bpmn";
pub const PROVIDER: &str = "contracts/providers/desk.cases.json";

pub fn provider() -> Value {
    let record = json!({"type":"string","maximumLength":80,"basis":"confirmed"});
    let read = json!({"method":"read","protection":"none","maximumAttempts":2,
        "retryDelaySeconds":2,"windowSeconds":3600,"evidenceSeconds":7200});
    json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"desk.cases","version":"1",
        "requests":{"submit":{"version":"1","fields":{"record":record}}},
        "operations":{
            "read":[{"activity":"read-record","recipient":"register","purpose":"check",
                "inputs":{"record":record},
                "origins":{"record":{"start":true,"group":"filing","field":"record"}},
                "outputs":{"record":record,
                    "status":{"type":"code","codes":["found"],"basis":"confirmed"},
                    "state":{"type":"code","codes":["current","withdrawn","replaced"],"basis":"confirmed"}},
                "correlates":{"record":"record"},
                "recovery":read}],
            "review":[{"activity":"request-decision","recipient":"office","purpose":"decide",
                "inputs":{"record":record},
                "origins":{"record":{"provider":"desk.cases","operation":"read","group":"record","field":"record"}},
                "outputs":{"status":{"type":"code","codes":["approved","rejected"],"basis":"confirmed"}},
                "recovery":{"method":"lookup","protection":"business-key","settlement":"by-key",
                    "maximumAttempts":2,"retryDelaySeconds":2,"reconciliationIntervalSeconds":30,
                    "windowSeconds":3600,"evidenceSeconds":7200}}]}})
}

pub fn event(id: &str, condition: &str, every: Option<&str>) -> String {
    let every = every.map_or(String::new(), |time| {
        format!(r#"<extensionElements><flow:recheck every="{time}"/></extensionElements>"#)
    });
    format!(
        r#"<boundaryEvent id="{id}" attachedToRef="review">{every}
      <conditionalEventDefinition><condition xsi:type="bpmn:tFormalExpression">{condition}</condition></conditionalEventDefinition>
    </boundaryEvent>
    <endEvent id="{id}_end"/>
    <sequenceFlow id="to_{id}" sourceRef="{id}" targetRef="{id}_end"/>"#
    )
}

pub fn project(events: &str) -> Index<Vec<u8>> {
    let bpmn = format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:case"
    expressionLanguage="urn:registry:flow:condition:1">
  <process id="case" isExecutable="true">
    <startEvent id="start"><extensionElements><flow:request ref="office.submit"/></extensionElements></startEvent>
    <serviceTask id="filing"><extensionElements><flow:call ref="office.read">
      <flow:input name="record" from="start.record"/>
    </flow:call></extensionElements></serviceTask>
    <userTask id="review" name="Decide the case"><extensionElements><flow:call ref="office.review">
      <flow:input name="record" from="filing.record"/>
    </flow:call></extensionElements></userTask>
    <exclusiveGateway id="decision"/>
    <endEvent id="approved"/>
    <endEvent id="rejected"/>
    <sequenceFlow id="f1" sourceRef="start" targetRef="filing"/>
    <sequenceFlow id="f2" sourceRef="filing" targetRef="review"/>
    <sequenceFlow id="f3" sourceRef="review" targetRef="decision"/>
    <sequenceFlow id="f4" sourceRef="decision" targetRef="approved">
      <conditionExpression xsi:type="bpmn:tFormalExpression">review.status = "approved"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="f5" sourceRef="decision" targetRef="rejected">
      <conditionExpression xsi:type="bpmn:tFormalExpression">review.status = "rejected"</conditionExpression>
    </sequenceFlow>
    {events}
  </process>
</definitions>"#
    );
    let manifest = r#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {id: case, version: "1"}
processes:
  case:
    file: processes/case.bpmn
    callers: {machine: {roles: [intake]}}
    asService: {role: worker, products: [office]}
connections: {office: desk.cases}
"#;
    Index::from([
        ("flow.yaml".to_owned(), manifest.as_bytes().to_vec()),
        (PROCESS.to_owned(), bpmn.into_bytes()),
        (
            PROVIDER.to_owned(),
            serde_json::to_vec(&provider()).unwrap(),
        ),
    ])
}

/// One event for a withdrawn record and one for a replaced one.
pub fn two_events() -> String {
    format!(
        "{}\n{}",
        event("withdrawn", r#"filing.state = "withdrawn""#, None),
        event("replaced", r#"filing.state = "replaced""#, None)
    )
}
