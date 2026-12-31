// SPDX-License-Identifier: Apache-2.0
//! A review inside a callable must retain the exact filing selected by the caller.
use registry_flow_core::{load_sources, Stimulus};
use serde_json::json;

#[path = "support/call_origin.rs"]
mod nested;
use nested::example;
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
                output: case["events"][0]["response"].clone(),
                receipt: "filed".into(),
            },
        )
        .unwrap();
    let ask = &next.intents[0];
    assert_eq!(ask.process, "inspect_record");
    assert_eq!(ask.roles["filing"], std::slice::from_ref(&read));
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

#[path = "support/findings.rs"]
mod findings;

#[test]
fn the_decision_requires_the_childs_exact_verified_role() {
    let (mut files, case) = findings::question();
    let plan = load_sources(files.clone()).unwrap().plan;
    let begin = plan.begin("enrol", "enquiry", &case["input"], 0).unwrap();
    let mut next = plan.decide(&begin, 0, Stimulus::Wake).unwrap();
    let mut history = Vec::new();
    for step in ["read", "inspect"] {
        let key = next.intents[0].occurrence.key().unwrap();
        history.push(key.clone());
        next = plan
            .decide(
                &next.state,
                1,
                Stimulus::Verified {
                    key,
                    output: case["events"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|e| e["step"] == step)
                        .unwrap()["response"]
                        .clone(),
                    receipt: format!("{step}-verified"),
                },
            )
            .unwrap();
    }
    let review = &next.intents[0];
    assert_eq!(review.call.step, "review");
    assert_eq!(review.roles["file"], [history[1].clone()]);
    assert_eq!(review.producers.len(), 2);
    assert!(review.call.values.get("file").is_none());
    let name = "processes/service.bpmn";
    let source = String::from_utf8(files[name].clone()).unwrap();
    for bad in [
        source.replace("source=\"finding\"", "source=\"wrong\""),
        source.replace("role=\"file\"", "role=\"other\""),
        source.replace(
            "visit.outcome = \"clear\"",
            "visit.outcome = \"inspect_cancelled\"",
        ),
    ] {
        files.insert(name.into(), bad.into_bytes());
        assert!(load_sources(files.clone()).is_err());
    }
}
