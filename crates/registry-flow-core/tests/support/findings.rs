// SPDX-License-Identifier: Apache-2.0
//! A decision receives one private result, never a self-asserted approval.
use registry_flow_core::{load, Index};
use serde_json::{json, Value};

pub fn question() -> (Index<Vec<u8>>, Value) {
    let (mut files, sample) = super::nested::example();
    let approval = load("../../products/flow/examples/renewal").unwrap();
    let name = "contracts/providers/casework.licensing.json";
    let mut office: Value = serde_json::from_slice(&files[name]).unwrap();
    let review: Value = serde_json::from_slice(&approval.sources()[name]).unwrap();
    office["operations"]["review"] = review["operations"]["review"].clone();
    let digest = office["operations"]["ask"][0]["native"]["revision"].clone();
    let decision = &mut office["operations"]["review"][0];
    decision["recovery"]["settlement"] = json!("by-key");
    decision["recovery"]["reconciliationIntervalSeconds"] = json!(30);
    decision["native"]["answerRoles"] = json!({"file":{
        "policy":{"id":"premises_inspection","version":"1","digest":digest},
        "procedure":"inspect_record","step":"inspect","cardinality":"one","outcomes":["clear"]}});
    files.insert(name.into(), serde_json::to_vec(&office).unwrap());
    for name in ["flow.yaml", "processes/inspect.bpmn"] {
        files.insert(
            name.into(),
            String::from_utf8(files[name].clone())
                .unwrap()
                .replace("done", "clear")
                .into_bytes(),
        );
    }
    let project = "processes/service.bpmn";
    let caller = std::str::from_utf8(&files[project]).unwrap();
    let (prefix, _) = caller.split_once("<endEvent").unwrap();
    let template = std::str::from_utf8(&approval.sources()[project]).unwrap();
    let task = template
        .split_once("<userTask")
        .unwrap()
        .1
        .split_once("</userTask>")
        .unwrap()
        .0;
    let parent = format!(
        r#"{prefix}<exclusiveGateway id="route" default="other" gatewayDirection="Diverging"/>
       <userTask{task}<flow:source role="file" step="visit" source="finding"/></flow:call>
       </extensionElements></userTask>
       <endEvent id="finished"/><endEvent id="unavailable"/>
       <sequenceFlow id="entry" sourceRef="start" targetRef="read"/>
       <sequenceFlow id="visit_now" sourceRef="read" targetRef="visit"/>
       <sequenceFlow id="gate" sourceRef="visit" targetRef="route"/>
       <sequenceFlow id="eligible" sourceRef="route" targetRef="review"><conditionExpression xsi:type="bpmn:tFormalExpression">visit.outcome = "clear"</conditionExpression></sequenceFlow>
       <sequenceFlow id="other" sourceRef="route" targetRef="unavailable"/>
       <exclusiveGateway id="decided" default="decline" gatewayDirection="Diverging"/>
       <sequenceFlow id="decide" sourceRef="review" targetRef="decided"/>
       <sequenceFlow id="renew" sourceRef="decided" targetRef="finished"><conditionExpression xsi:type="bpmn:tFormalExpression">review.status = "approved"</conditionExpression></sequenceFlow>
       <sequenceFlow id="decline" sourceRef="decided" targetRef="declined"/>
       <endEvent id="declined"/>
       </process></definitions>"#,
        task = task.split_once("</flow:call>").unwrap().0
    );
    files.insert(project.into(), parent.into_bytes());
    (files, sample)
}
