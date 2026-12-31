// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_flow_core::{simulation::Simulation, Project};

const FILE: &str = "examples/rounds.json";

fn project(last: &str) -> Project {
    let mut files = optional_read();
    let example = json!({
        "apiVersion":"id.registrystack.org/formats/flow/example/v1alpha2",
        "kind":"FlowExample","process":"accept","input":{"finding":"blocked"},
        "events":[{"step":"question[1]","response":{"status":"known","level":2}},
            {"step":last,"response":{"status":"known"}}],
        "expect":{"calls":[
            {"step":"question[1]","operation":"office.check","values":{"finding":"blocked"}},
            {"step":"question[2]","operation":"office.check","values":{"finding":"blocked"}}],
            "end":"referred","output":{}}
    });
    files.insert(FILE.into(), serde_json::to_vec(&example).unwrap());
    load_sources(files).unwrap()
}

#[test]
fn the_example_answers_the_named_round_and_explains_the_remaining_exit() {
    let p = project("question[2]");
    let report = p.test();
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    assert!(report.trace[FILE]
        .iter()
        .any(|line| line.contains("question") && line.contains("round 2 of 2")));
    let coverage = Simulation::capture(&p, &report).coverage.unwrap();
    assert!(coverage
        .untested
        .iter()
        .any(|a| a.node == "again" && a.edge.as_deref() == Some("last")));
    for edge in ["ask", "missing", "back"] {
        assert!(
            coverage
                .exercised
                .iter()
                .any(|a| a.edge.as_deref() == Some(edge)),
            "{edge}"
        );
    }
    let errors = project("question[1]").test().diagnostics;
    assert_eq!(errors[0].code, "flow.example.order");
    assert_eq!(errors[0].path, "/events/1/step");
}

#[test]
fn inspection_shows_the_limit_and_the_last_arrow() {
    let objects = project("question[2]").objects();
    assert_eq!(
        objects["accept.again"]["rounds"],
        json!({"maximumRounds":2,"exhausted":"last"})
    );
}

#[test]
#[cfg(feature = "schema")]
fn only_the_newer_report_can_describe_the_merge() {
    let docs = registry_flow_core::schema::documents().unwrap();
    let schema = |name: &str| serde_json::from_slice::<serde_json::Value>(&docs[name]).unwrap();
    assert!(
        schema("report.schema.json")["$defs"]["Process"]["properties"]
            .get("rounds")
            .is_none()
    );
    let v2 = schema("report.v1alpha2.schema.json");
    assert!(v2["$defs"]["Process"]["properties"]["rounds"].is_object());
    let bounds = &v2["$defs"]["Rounds"]["properties"]["maximumRounds"];
    assert_eq!(bounds["minimum"], 2);
    assert_eq!(bounds["maximum"], 10000);
}
