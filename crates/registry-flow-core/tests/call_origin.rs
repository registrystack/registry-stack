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
