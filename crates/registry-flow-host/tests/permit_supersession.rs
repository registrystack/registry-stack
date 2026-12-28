// SPDX-License-Identifier: Apache-2.0
//! Check replacement routes against the permit exports and decision projects.
use registry_flow_core::{load_sources, Plan};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};

fn plan(projection: &str, office: &str, policy: &str) -> Plan {
    let resources =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow/examples/permit-resources");
    let manifest = br#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha1
kind: FlowProject
project: {id: permits, version: "1"}
processes:
  request:
    file: processes/request.bpmn
    asService: {role: permit-worker, products: [register, offices]}
connections: {register: breg.events, offices: casework.municipal}
"#;
    let process = include_str!("fixtures/permit_supersession.bpmn")
        .replace("permit_review_current", projection)
        .replace("public_places", policy)
        .replace("office=\"places\"", &format!("office=\"{office}\""));
    let mut files = BTreeMap::from([
        ("flow.yaml".into(), manifest.to_vec()),
        ("processes/request.bpmn".into(), process.into_bytes()),
    ]);
    for provider in ["breg.events", "casework.municipal"] {
        let path = format!("contracts/providers/{provider}.json");
        files.insert(path.clone(), std::fs::read(resources.join(path)).unwrap());
    }
    load_sources(files).unwrap().plan
}

#[test]
fn a_superseded_ask_ends_at_application_changed_only_for_the_original_subject() {
    let input = json!({"recordId":"fixture:record","revision":2});
    let read = json!({"status":"current","application":"fixture:submission",
        "initiator":"fixture:clerk","venue":"East Hall","day":"2027-05-04","attendance":240});
    for projection in ["permit_review_current", "permit_review_attendance"] {
        for (office, policy) in [("places", "public_places"), ("fire", "fire_safety")] {
            let plan = plan(projection, office, policy);
            let replaced = BTreeMap::from([("read".into(), json!({"status":"superseded"}))]);
            let early = plan.advance("request", &input, &replaced).unwrap();
            assert_eq!(early.end.as_deref(), Some("application_changed"));
            assert_eq!(early.calls.len(), 1);
            let withdrawn = BTreeMap::from([("read".into(), json!({"status":"withdrawn"}))]);
            let early = plan.advance("request", &input, &withdrawn).unwrap();
            assert_eq!(early.end.as_deref(), Some("withdrawn"));
            assert_eq!(early.calls.len(), 1);
            let replay = |answer: Value| {
                let replies =
                    BTreeMap::from([("read".into(), read.clone()), ("ask".into(), answer)]);
                plan.advance("request", &input, &replies)
            };
            let answer = json!({"status":"superseded","subject":read["application"]});
            let done = replay(answer.clone()).unwrap();
            assert_eq!(done.end.as_deref(), Some("application_changed"));
            assert_eq!(done.output, json!({}));
            assert_eq!(done.calls.len(), 2);
            assert!(replay(json!({"status":"superseded"})).is_err());
            let closed =
                replay(json!({"status":"withdrawn","subject":read["application"]})).unwrap();
            assert_eq!(closed.end.as_deref(), Some("withdrawn"));
            assert_eq!(closed.output, json!({}));
            assert!(replay(json!({"status":"withdrawn"})).is_err());
            for (name, value) in [
                ("subject", json!("fixture:other")),
                ("status", json!("cancelled")),
                ("receipt", json!("fixture:approval")),
                ("replacesRevision", json!(2)),
                ("site", json!("free")),
                ("capacity", json!(240)),
            ] {
                let mut wrong = answer.clone();
                wrong[name] = value;
                assert!(replay(wrong).is_err());
            }
        }
    }
}

#[test]
fn replacement_ends_both_decision_projects_without_an_issue_or_refusal() {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow/examples");
    for template in ["permit", "permit-timed"] {
        let project = registry_flow_core::load(examples.join(template)).unwrap();
        let sample = &project.examples["examples/approved.json"];
        let mut replies = BTreeMap::new();
        for (index, step) in ["read", "review", "issue"].into_iter().enumerate() {
            replies.insert(step.into(), json!({"status":"superseded"}));
            let done = project
                .plan
                .advance(&sample.process, &sample.input, &replies)
                .unwrap();
            assert_eq!(done.end.as_deref(), Some("application_changed"));
            assert_eq!(done.output, json!({}));
            assert_eq!(done.calls.len(), index + 1);
            replies.insert(step.into(), json!({"status":"withdrawn"}));
            let closed = project
                .plan
                .advance(&sample.process, &sample.input, &replies)
                .unwrap();
            assert_eq!(closed.end.as_deref(), Some("withdrawn"));
            assert_eq!(closed.output, json!({}));
            assert_eq!(closed.calls.len(), index + 1);
            replies.insert(step.into(), sample.responses[step].clone());
        }
    }
}
