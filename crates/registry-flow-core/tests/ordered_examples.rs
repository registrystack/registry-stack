// SPDX-License-Identifier: Apache-2.0
//! The source path in an error locates the author's event or expectation.
//! The step path and trace describe the checked run without its payloads.
use registry_flow_core::{load, load_sources, Index, TestReport};
use serde_json::{json, Value};

type Files = Index<Vec<u8>>;
const EXAMPLE: &str = "examples/clear.json";
const PROVIDER: &str = "contracts/providers/desk.incoming.json";
const ACCEPT: &str = "processes/accept.bpmn";
const CHILD: &str = "processes/classify.bpmn";

fn office() -> Files {
    let mut files = load("../../products/flow/examples/waiting-room")
        .unwrap()
        .sources()
        .clone();
    files.remove("examples/blocked.json");
    files
}

fn replace(files: &mut Files, file: &str, old: &str, new: &str) {
    let text = std::str::from_utf8(&files[file]).unwrap();
    assert!(text.contains(old));
    files.insert(file.into(), text.replace(old, new).into_bytes());
}
fn revise(files: &mut Files, file: &str, update: impl FnOnce(&mut Value)) {
    let mut value: Value = serde_json::from_slice(&files[file]).unwrap();
    update(&mut value);
    files.insert(file.into(), serde_json::to_vec_pretty(&value).unwrap());
}
fn test(files: Files) -> TestReport {
    load_sources(files).unwrap().test()
}

fn nested_read() -> Files {
    let mut files = office();
    replace(
        &mut files,
        "flow.yaml",
        "    callers:",
        "    asService: {role: worker, products: [office]}\n    callers:",
    );
    replace(
        &mut files,
        CHILD,
        r#"<sequenceFlow id="enter" sourceRef="begin""#,
        r#"
    <serviceTask id="view"><extensionElements><flow:call ref="office.read">
      <flow:input name="record" from="start.finding"/>
    </flow:call></extensionElements></serviceTask>
    <sequenceFlow id="to_view" sourceRef="begin" targetRef="view"/>
    <sequenceFlow id="enter" sourceRef="view""#,
    );
    revise(&mut files, PROVIDER, |c| {
        c["operations"] = json!({"read":[{
            "activity":"read-record","recipient":"supplies","purpose":"read-current",
            "inputs":{"record":{"type":"code","codes":["clear","blocked"]}},
            "outputs":{"status":{"type":"code","codes":["known"],"basis":"confirmed"},
                "note":{"type":"string","basis":"confirmed","maximumLength":80}},
            "origins":{},
            "recovery":{"method":"read","protection":"none","maximumAttempts":3,"retryDelaySeconds":5,
                        "windowSeconds":3600,"evidenceSeconds":86400}
        }]})
    });
    revise(&mut files, EXAMPLE, |e| {
        e["events"] = json!([{"step":"assess/view","response":{"status":"known","note":"withheld-observation"}},{"advanceSeconds":1209600}]);
        e["expect"]["calls"] =
            json!([{"step":"assess/view","operation":"office.read","values":{"record":"clear"}}]);
    });
    files
}

#[test]
fn the_trace_explains_the_selected_route_and_wakes_without_values() {
    let result = test(nested_read());
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let trace = result.trace[EXAMPLE].join("\n");
    for term in [
        "assess/view",
        "office.read",
        "record",
        "start.finding",
        "reviewed",
        "objection_period",
        "1209600 seconds",
        "elapsed",
        "accepted",
    ] {
        assert!(trace.contains(term), "missing {term}");
    }
    for value in [
        "withheld-observation",
        "example-0",
        "clear",
        "known",
        "manual",
    ] {
        assert!(!trace.contains(value));
    }
}

#[test]
fn confirmed_instant_is_never_reproduced_or_encoded_in_the_trace() {
    let mut files = office();
    replace(
        &mut files,
        ACCEPT,
        "<timeDuration>P14D</timeDuration>",
        "<timeDate>start.due</timeDate>",
    );
    revise(&mut files, PROVIDER, |c| {
        c["requests"]["submit"]["fields"]["due"] = json!({"type":"instant","basis":"confirmed"})
    });
    revise(&mut files, EXAMPLE, |e| {
        e["startAt"] = json!("2030-01-01T00:00:00Z");
        e["input"]["due"] = json!("2030-01-02T00:00:00Z");
        e["events"] = json!([{"advanceSeconds":90000}]);
    });
    let result = test(files);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let trace = result.trace[EXAMPLE].join("\n");
    assert!(trace.contains("start.due") && trace.contains("90000 seconds"));
    for secret in ["2030-01", "1893542400", "86400"] {
        assert!(
            !trace.contains(secret),
            "the clock leaked the private due time"
        );
    }
}

#[test]
fn incomplete_clock_points_to_the_last_authored_event() {
    for (events, pointer) in [
        (json!([]), "/events"),
        (json!([{"advanceSeconds":1}]), "/events/0/advanceSeconds"),
        (
            json!([{"advanceSeconds":2},{"advanceSeconds":3}]),
            "/events/1/advanceSeconds",
        ),
    ] {
        let mut files = office();
        revise(&mut files, EXAMPLE, |e| e["events"] = events);
        let result = test(files);
        let d = &result.diagnostics[0];
        assert_eq!(d.code, "flow.example.order");
        assert_eq!(d.path, pointer);
        assert!(d.source.as_ref().unwrap().line.is_some());
        assert!(d.message.contains("objection_period"));
        assert!(d.suggested_action.contains("seconds"));
    }
}

#[test]
fn a_wrong_observation_points_to_the_authored_response_and_checked_path() {
    for (key, value, pointer) in [
        ("extra", json!("private-extra"), "/events/0/response"),
        (
            "status",
            json!("private-status"),
            "/events/0/response/status",
        ),
    ] {
        let mut files = nested_read();
        revise(&mut files, EXAMPLE, |e| {
            e["events"][0]["response"][key] = value
        });
        let result = test(files);
        let d = &result.diagnostics[0];
        assert_eq!(d.path, pointer);
        assert!(d.source.as_ref().unwrap().line.is_some());
        assert!(d.message.contains("assess/view") && d.message.contains("office.read"));
        assert!(!d.message.contains("private-"));
    }
}

#[test]
fn first_route_and_call_differences_are_actionable_and_value_free() {
    let mut files = nested_read();
    revise(&mut files, EXAMPLE, |e| {
        e["expect"]["route"] = json!(["start", "assess", "wrong-step"]);
        e["expect"]["calls"][0]["values"]["record"] = json!("private-mismatch");
    });
    let result = test(files);
    let errors = &result.diagnostics;
    assert_eq!(errors[0].path, "/expect/route/2");
    assert!(errors[0].message.contains("assess/begin"));
    assert_eq!(errors[1].path, "/expect/calls/0/values/record");
    assert!(errors[1].message.contains("assess/view"));
    for d in errors {
        assert!(d.source.as_ref().unwrap().line.is_some());
        assert!(!d.message.contains("private-mismatch"));
        assert!(!d.message.contains("clear"));
    }
}

#[test]
fn a_nested_rule_has_a_qualified_pointer_and_a_matched_rule_in_the_trace() {
    let mut files = office();
    files.insert(
        "decisions/fee_band.dmn".into(),
        include_bytes!("../../../products/flow/examples/quote/decisions/fee_band.dmn").to_vec(),
    );
    replace(
        &mut files,
        "flow.yaml",
        "processes:",
        "decisions: [decisions/fee_band.dmn]\nprocesses:",
    );
    replace(
        &mut files,
        "flow.yaml",
        "      inputs:",
        "      inputs:\n        level: {type: integer, minimum: 0, maximum: 12, basis: confirmed}",
    );
    replace(
        &mut files,
        ACCEPT,
        r#"<flow:input name="finding""#,
        r#"<flow:input name="level" from="start.level"/><flow:input name="finding""#,
    );
    replace(
        &mut files,
        CHILD,
        r#"<sequenceFlow id="enter" sourceRef="begin""#,
        r#"
    <businessRuleTask id="fee"><extensionElements><flow:decision ref="fee_band">
      <flow:input name="level" from="start.level"/></flow:decision></extensionElements></businessRuleTask>
    <sequenceFlow id="to_fee" sourceRef="begin" targetRef="fee"/>
    <sequenceFlow id="enter" sourceRef="fee""#,
    );
    revise(&mut files, PROVIDER, |c| {
        c["requests"]["submit"]["fields"]["level"] =
            json!({"type":"integer","basis":"confirmed","minimum":0,"maximum":12})
    });
    revise(&mut files, EXAMPLE, |e| {
        e["input"]["level"] = json!(3);
        e["expect"]["rule"] = json!({"assess/fee":"wrong"});
    });
    let p = load_sources(files).unwrap();
    let result = p.test();
    let d = &result.diagnostics[0];
    assert_eq!(d.path, "/expect/rule/assess~1fee");
    assert!(d.source.as_ref().unwrap().line.is_some());
    let trace = result.trace[EXAMPLE].join("\n");
    assert!(trace.contains("assess/fee") && trace.contains("standard") && trace.contains("level"));
    let owner = p.plan.owner_summary(None);
    let lines = owner.services["accept"].statements.join("\n");
    assert!(lines.contains("fee_band") && lines.contains("classify.fee"));
}

#[test]
fn the_first_unexpected_call_is_located_at_the_authored_list() {
    let mut files = nested_read();
    revise(&mut files, EXAMPLE, |e| e["expect"]["calls"] = json!([]));
    let result = test(files);
    let issue = &result.diagnostics[0];
    assert_eq!(issue.path, "/expect/calls");
    assert!(issue.message.contains("assess/view") && issue.message.contains("office.read"));
    assert!(issue.source.as_ref().unwrap().column.is_some());
}

#[test]
fn a_mismatched_call_names_the_first_differing_property_only() {
    let mut files = nested_read();
    revise(&mut files, EXAMPLE, |e| {
        let c = &mut e["expect"]["calls"][0];
        c["operation"] = json!("other.task");
        c["values"] = json!({"different":"private-value"});
    });
    let result = test(files);
    assert_eq!(result.diagnostics.len(), 1);
    let d = &result.diagnostics[0];
    assert_eq!(d.path, "/expect/calls/0/operation");
    assert!(d.message.contains("office.read") && d.message.contains("assess/view"));
    assert!(!d.message.contains("other.task"));
}

#[test]
fn a_bad_step_points_to_the_authored_step_and_lists_the_pending_one() {
    let mut files = nested_read();
    revise(&mut files, EXAMPLE, |e| {
        e["events"][0]["step"] = json!("sensitive-candidate")
    });
    let bytes = files[EXAMPLE].clone();
    let result = test(files);
    let d = &result.diagnostics[0];
    assert_eq!(d.path, "/events/0/step");
    let source = d.source.as_ref().unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    let line = text.lines().nth(source.line.unwrap() - 1).unwrap();
    assert!(line[source.column.unwrap() - 1..].starts_with('"'));
    assert!(d.message.contains("assess/view") && d.message.contains("office.read"));
    assert!(!d.message.contains("sensitive-candidate"));
}

#[test]
fn an_invalid_input_points_to_the_start_projection_member() {
    let mut files = office();
    revise(&mut files, EXAMPLE, |e| {
        e["input"]["finding"] = json!("sensitive-input")
    });
    let result = test(files);
    let d = &result.diagnostics[0];
    assert_eq!(d.path, "/input/finding");
    assert!(d.source.as_ref().unwrap().line.is_some());
    assert!(!d.message.contains("sensitive-input"));
}
