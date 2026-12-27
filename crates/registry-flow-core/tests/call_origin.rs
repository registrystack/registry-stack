// SPDX-License-Identifier: Apache-2.0
//! A review inside a callable must retain the exact filing selected by the caller.
use registry_flow_core::{load, load_sources, Index, Stimulus};
use serde_json::{json, Value};

fn example() -> (Index<Vec<u8>>, Value) {
    let project = load("../../products/flow/examples/enquiry").unwrap();
    let mut files = project.sources().clone();
    let example: Value = serde_json::from_slice(
        files
            .iter()
            .find(|(k, _)| k.starts_with("examples/"))
            .unwrap()
            .1,
    )
    .unwrap();
    files.retain(|name, _| !name.starts_with("examples/"));
    for (name, bytes) in &mut files {
        if !name.starts_with("contracts/") {
            continue;
        }
        let mut provider: Value = serde_json::from_slice(bytes).unwrap();
        provider
            .as_object_mut()
            .unwrap()
            .remove("capabilityVersion");
        provider["apiVersion"] = json!("id.registrystack.org/formats/flow/provider/v1alpha2");
        if name.contains("casework") {
            provider["operations"]["ask"][0]["recovery"]["settlement"] = json!("by-key");
            provider["operations"]["ask"][0]["recovery"]["reconciliationIntervalSeconds"] =
                json!(30);
        }
        *bytes = serde_json::to_vec(&provider).unwrap();
    }
    files.insert(
        "flow.yaml".into(),
        br#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {id: enquiry, version: "1"}
processes:
  enquiry:
    file: processes/service.bpmn
    asService: {role: licensing-worker, products: [register, offices]}
  inspect_record:
    file: processes/inspect.bpmn
    callable:
      inputs:
        subject: {type: reference, basis: confirmed}
        initiator: {type: reference, basis: confirmed}
        registrationNumber: {type: string, maximumLength: 64, basis: confirmed}
      returns:
        done: {sources: {finding: {step: inspect}}}
        inspect_unable: {}
        inspect_cancelled: {}
        inspect_superseded: {}
connections: {register: breg.licensing, offices: casework.licensing}
"#
        .to_vec(),
    );
    let xml = String::from_utf8(files["processes/service.bpmn"].clone()).unwrap();
    let (parent, task) = xml.split_once("<userTask").unwrap();
    let child=format!("{}<process id=\"inspect_record\" isExecutable=\"true\"><startEvent id=\"begin\"/><userTask{}",
        xml.split_once("<message").unwrap().0,task.replace("from=\"read.","from=\"start.")
           .replace("<sequenceFlow id=\"path1\" sourceRef=\"start\" targetRef=\"read\"/>","")
           .replace("sourceRef=\"read\"","sourceRef=\"begin\""));
    let root = format!(
        r#"{parent}<callActivity id="visit" calledElement="inspect_record"><extensionElements>
        <flow:input name="subject" from="read.subject"/>
        <flow:input name="initiator" from="read.initiator"/>
        <flow:input name="registrationNumber" from="read.registrationNumber"/>
        </extensionElements></callActivity>
        <endEvent id="finished"/>
        <sequenceFlow id="entry" sourceRef="start" targetRef="read"/>
        <sequenceFlow id="visit_now" sourceRef="read" targetRef="visit"/>
        <sequenceFlow id="end_now" sourceRef="visit" targetRef="finished"/>
        </process></definitions>"#
    );
    files.insert("processes/service.bpmn".into(), root.into_bytes());
    files.insert("processes/inspect.bpmn".into(), child.into_bytes());
    (files, example)
}

#[test]
fn parent_filing_is_selected_privately_by_the_child() {
    let (mut files, case) = example();
    let plan = load_sources(files.clone()).unwrap().plan;
    let start = plan.begin("one", "enquiry", &case["input"], 0).unwrap();
    let first = plan.decide(&start, 0, Stimulus::Wake).unwrap();
    let read = first.intents[0].occurrence.key().unwrap();
    let next = plan
        .decide(
            &first.state,
            1,
            Stimulus::Verified {
                key: read.clone(),
                output: case["responses"]["read"].clone(),
                receipt: "filed".into(),
            },
        )
        .unwrap();
    let ask = &next.intents[0];
    assert_eq!(ask.process, "inspect_record");
    assert_eq!(ask.roles["filing"], [read.clone()]);
    assert_eq!(ask.producers.iter().collect::<Vec<_>>(), [&read]);
    assert_eq!(ask.call.initiator, Some("fixture:clerk".to_owned()));
    assert_eq!(
        ask.call.values,
        json!({"registrationNumber":"L-121","subject":"fixture:filing"})
    );
    let xml = String::from_utf8(files["processes/service.bpmn"].clone()).unwrap();
    for changed in [
        xml.replace("read.subject", "read.initiator"),
        xml.replace("read.initiator", "read.subject"),
    ] {
        files.insert("processes/service.bpmn".into(), changed.into_bytes());
        assert!(load_sources(files.clone()).is_err());
    }
}
