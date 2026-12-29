// SPDX-License-Identifier: Apache-2.0
//! Two calls to the same calendar check before a single office question.
use super::recovery;
use registry_flow_core::Index;
use serde_json::{json, Value};

pub fn question(date: &str) -> Index<Vec<u8>> {
    let mut files = recovery::project(true);
    let mut contract: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    contract["requests"]["submit"]["fields"]["readyAt"] =
        json!({"type":"instant","basis":"confirmed"});
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&contract).unwrap(),
    );
    let manifest = std::str::from_utf8(&files["flow.yaml"])
        .unwrap()
        .replace("  accept:", "  accept:\n    runDeadlineDays: 2")
        .replace(
            "      inputs:",
            "      inputs:\n        readyAt: {type: instant, basis: confirmed}",
        );
    files.insert("flow.yaml".into(), manifest.into_bytes());

    let child = "processes/classify.bpmn";
    let check = std::str::from_utf8(&files[child]).unwrap().replace(
        r#"<sequenceFlow id="enter" sourceRef="begin" targetRef="choose"/>"#,
        &format!(
            r#"<intermediateCatchEvent id="opening">
          <timerEventDefinition><timeDate>{date}</timeDate></timerEventDefinition>
        </intermediateCatchEvent>
        <sequenceFlow id="enter" sourceRef="begin" targetRef="opening"/>
        <sequenceFlow id="ready" sourceRef="opening" targetRef="choose"/>"#
        ),
    );
    files.insert(child.into(), check.into_bytes());
    let root = "processes/accept.bpmn";
    let text = std::str::from_utf8(&files[root]).unwrap();
    let (header, _) = text.split_once("<callActivity").unwrap();
    let (_, question) = text.split_once("<userTask").unwrap();
    let (task, _) = question.split_once("</userTask>").unwrap();
    let call = r#"calledElement="classify"><extensionElements>
        <flow:input name="finding" from="start.finding"/>
        <flow:input name="readyAt" from="start.readyAt"/>
        </extensionElements></callActivity>"#;
    let process = format!(
        r#"{header}
        <callActivity id="first" {call}
        <callActivity id="second" {call}
        <userTask{task}</userTask>
        <endEvent id="accepted"/>
        <sequenceFlow id="one" sourceRef="start" targetRef="first"/>
        <sequenceFlow id="two" sourceRef="first" targetRef="second"/>
        <sequenceFlow id="ask" sourceRef="second" targetRef="question"/>
        <sequenceFlow id="done" sourceRef="question" targetRef="accepted"/>
      </process>
    </definitions>"#
    );
    files.insert(root.into(), process.into_bytes());
    files
}
