// SPDX-License-Identifier: Apache-2.0
#[path = "support/projects.rs"]
mod projects;
use registry_flow_core::{
    load, load_sources,
    simulation::{empty_diagnostic, Simulation},
    Project,
};
use serde_json::{json, Value};

fn starter(name: &str) -> Project {
    load(projects::path(name)).unwrap()
}

#[test]
fn blank_starter_checks_the_received_request() {
    let project = starter("blank");
    assert_eq!(project.examples.len(), 1);
    let file = "examples/received.json";
    let example = &project.examples[file];
    assert_eq!(example.process.as_str(), "request");
    assert_eq!(example.input, json!({}));
    assert!(
        serde_json::from_slice::<Value>(&project.sources()[file]).unwrap()["events"] == json!([])
    );
    assert!(example.expect.calls.is_empty());
    assert_eq!(
        example.expect.route.as_ref().unwrap(),
        &["start", "received"]
    );
    assert_eq!(example.expect.end.as_str(), "received");
    assert_eq!(example.expect.output, json!({}));
    let run = project.test();
    assert!(run.diagnostics.is_empty());
    assert_eq!(run.examples[file].end.as_deref(), Some("received"));
}

fn without_examples(name: &str) -> Project {
    let mut sources = starter(name).sources().clone();
    sources.retain(|file, _| !file.starts_with("examples/"));
    load_sources(sources).unwrap()
}

fn capture(project: &Project) -> Simulation {
    Simulation::capture(project, &project.test())
}

#[test]
fn unknown_and_empty_are_distinct() {
    let unknown = serde_json::to_value(Simulation::unknown()).unwrap();
    assert_eq!(
        unknown,
        json!({
            "mode": "synthetic", "liveCalls": 0, "discovered": null,
            "run": 0, "passed": 0, "failed": 0, "skipped": null,
            "results": [], "coverage": null
        })
    );
    let project = without_examples("blank");
    let run = project.test();
    assert!(run.diagnostics.is_empty());
    let report = Simulation::capture(&project, &run);
    assert_eq!(report.discovered, Some(0));
    assert_eq!(
        (report.run, report.passed, report.failed, report.skipped),
        (0, 0, 0, Some(0))
    );
    assert!(report.results.is_empty());
    assert_eq!(
        serde_json::to_value(report.coverage).unwrap(),
        json!({
            "exercised": [], "untested": [{"process":"request","node":"received","edge":null,"code":null}]
        })
    );
}

#[test]
fn empty_suite_guidance_uses_the_native_version_and_checked_shapes() {
    assert!(empty_diagnostic(&starter("blank")).is_none());
    let d = empty_diagnostic(&without_examples("permit-timed")).unwrap();
    assert_eq!(d.file, "flow.yaml");
    assert_eq!(d.code, "flow.test.empty");
    for word in [
        "examples/",
        ".json",
        "FlowExample",
        "example/v1alpha2",
        "permit_issue",
        "input",
        "recordId",
        "reference",
        "revision",
        "integer",
        "events",
        "review",
        "status",
        "approved",
        "expired",
        "calls",
        "end",
        "route",
        "output",
    ] {
        assert!(d.suggested_action.contains(word), "missing {word}");
    }
    let d = empty_diagnostic(&without_examples("waiting-room")).unwrap();
    for word in [
        "example/v1alpha2",
        "accept",
        "finding",
        "events",
        "step",
        "response",
        "advanceSeconds",
        "expect",
    ] {
        assert!(d.suggested_action.contains(word), "missing {word}");
    }
    assert!(!d.suggested_action.contains("v1alpha1"));
    let d = empty_diagnostic(&without_examples("classification")).unwrap();
    assert!(d.suggested_action.contains("classify"));
}

#[test]
fn account_by_file_even_without_progress_or_with_many_findings() {
    let mut project = starter("permit");
    let missing = project.examples.get_mut("examples/missing.json").unwrap();
    missing.input = json!({"unexpected":"invalid_canary"});
    let wrong = project.examples.get_mut("examples/refused.json").unwrap();
    wrong.expect.route = Some(vec![]);
    wrong.expect.calls.clear();
    wrong.expect.end = serde_json::from_value(json!("issued")).unwrap();
    wrong.expect.output = json!({"reason":"assertion_canary"});
    let run = project.test();
    assert_eq!(run.trace.len(), 4);
    assert!(!run.examples.contains_key("examples/missing.json"));
    assert_eq!(
        run.examples["examples/refused.json"].end.as_deref(),
        Some("refused")
    );
    assert!(run.diagnostics.len() >= 5);
    let report = Simulation::capture(&project, &run);
    assert_eq!(report.discovered, Some(4));
    assert_eq!(
        (report.run, report.passed, report.failed, report.skipped),
        (4, 2, 2, Some(0))
    );
    assert_eq!(report.results.len(), 4);
    assert_eq!(report.mode, "synthetic");
    assert_eq!(report.live_calls, 0);
    let doc = serde_json::to_value(&report).unwrap();
    assert_eq!(
        doc["results"][0],
        json!({
            "file":"examples/approved.json","process":"permit_issue","mode":"synthetic","status":"passed","end":"issued"
        })
    );
    for i in [1, 2] {
        let result = &doc["results"][i];
        assert_eq!(result["status"], "failed");
        assert!(result.get("end").is_none());
        let refs = run
            .diagnostics
            .iter()
            .enumerate()
            .filter(|(_, d)| result["file"] == d.file)
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        assert!(!refs.is_empty());
        assert_eq!(result["diagnostics"], json!(refs));
    }
    let text = format!("{report:?} {doc}");
    for private in [
        "canary",
        "fixture:",
        "East Hall",
        "Venue unavailable",
        "00000000-",
    ] {
        assert!(!text.contains(private));
    }
    let coverage = report.coverage.unwrap();
    for node in ["refused", "needs_information"] {
        assert!(coverage.untested.iter().any(|p| p.node == node));
        assert!(!coverage.exercised.iter().any(|p| p.node == node));
    }
    assert!(coverage
        .untested
        .iter()
        .any(|p| p.code.as_deref() == Some("rejected")));
    assert!(coverage
        .exercised
        .iter()
        .any(|p| p.code.as_deref() == Some("approved")));
}

#[test]
fn same_destination_and_shared_default_keep_each_checked_code() {
    let mut sources = without_examples("permit").sources().clone();
    let xml = sources.get_mut("processes/issue.bpmn").unwrap();
    *xml = String::from_utf8(xml.clone()).unwrap()
        .replace(r#"id="result" gatewayDirection"#, r#"id="result" default="changed_while_waiting" gatewayDirection"#)
        .replace(r#"<conditionExpression xsi:type="bpmn:tFormalExpression">review.status = "superseded"</conditionExpression>"#, "")
        .into_bytes();
    let contract = sources
        .get_mut("contracts/providers/casework.municipal.json")
        .unwrap();
    let mut provider: Value = serde_json::from_slice(contract).unwrap();
    provider["operations"]["review"][0]["outputs"]["status"]["codes"]
        .as_array_mut()
        .unwrap()
        .push(json!("recalled"));
    *contract = serde_json::to_vec(&provider).unwrap();
    let original = starter("permit");
    let base = &original.examples["examples/approved.json"];
    for status in ["superseded", "recalled"] {
        sources.insert(
            format!("examples/{status}.json"),
            serde_json::to_vec(&json!({
                "apiVersion":"id.registrystack.org/formats/flow/example/v1alpha2",
                "kind":"FlowExample", "process":"permit_issue", "input":base.input,
                "events":[serde_json::from_slice::<Value>(&original.sources()["examples/approved.json"]).unwrap()["events"][0],{"step":"review","response":{"status":status,"completedAt":"2027-04-04T09:00:00Z"}}],
                "expect":{"calls":[base.expect.calls[0],base.expect.calls[1]], "end":"application_changed", "output":{}}
            }))
            .unwrap(),
        );
        let report = capture(&load_sources(sources.clone()).unwrap());
        assert_eq!(report.failed, 0);
        let coverage = report.coverage.unwrap();
        let covered = coverage
            .exercised
            .iter()
            .filter(|p| p.edge.as_deref() == Some("changed_while_waiting"))
            .map(|p| p.code.as_deref().unwrap())
            .collect::<Vec<_>>();
        if status == "superseded" {
            assert_eq!(covered, ["superseded"]);
            assert!(coverage
                .untested
                .iter()
                .any(|p| p.code.as_deref() == Some("recalled")));
        } else {
            assert_eq!(covered, ["recalled", "superseded"]);
        }
    }
    // Edges s5 and s6 both enter the same merge. Neither example asserts the band here.
    let mut project = starter("permit");
    for example in project.examples.values_mut() {
        example.expect.values.clear();
    }
    let coverage = capture(&project).coverage.unwrap();
    assert!(coverage
        .exercised
        .iter()
        .any(|p| p.edge.as_deref() == Some("s6") && p.code.as_deref() == Some("higher")));
    assert!(coverage
        .untested
        .iter()
        .any(|p| p.edge.as_deref() == Some("s5") && p.code.as_deref() == Some("lower")));
}

#[test]
fn child_calls_have_their_own_route_and_repeated_visits_count_once() {
    let mut sources = starter("waiting-room").sources().clone();
    let xml = sources.get_mut("processes/accept.bpmn").unwrap();
    *xml = String::from_utf8(xml.clone())
        .unwrap()
        .replace(
            r#"<sequenceFlow id="reviewed" sourceRef="assess" targetRef="choose"/>"#,
            r#"<sequenceFlow id="repeat" sourceRef="assess" targetRef="again"/>
        <callActivity id="again" calledElement="classify">
          <extensionElements><flow:input name="finding" from="start.finding"/></extensionElements>
        </callActivity>
        <sequenceFlow id="reviewed" sourceRef="again" targetRef="choose"/>"#,
        )
        .replace("assess.outcome", "again.outcome")
        .into_bytes();
    sources.remove("examples/blocked.json");
    let project = load_sources(sources).unwrap();
    let run = project.test();
    let route = &run.examples["examples/clear.json"].route;
    assert!(route.contains(&"assess/pass".into()) && route.contains(&"again/pass".into()));
    let report = Simulation::capture(&project, &run);
    assert_eq!((report.run, report.passed), (1, 1));
    let coverage = report.coverage.unwrap();
    assert_eq!(
        serde_json::to_value(&coverage.exercised).unwrap(),
        json!([
            {"process":"accept","node":"accepted","edge":null,"code":null},
            {"process":"accept","node":"choose","edge":"ok","code":"pass"},
            {"process":"classify","node":"choose","edge":"accept","code":"clear"},
            {"process":"classify","node":"pass","edge":null,"code":null}
        ])
    );
    assert_eq!(coverage.untested.len(), 4);
    assert!(coverage.exercised.is_disjoint(&coverage.untested));
}

#[test]
fn elapsed_time_does_not_prove_expiry() {
    let mut project = starter("permit-timed");
    project
        .examples
        .retain(|file, _| file == "examples/expired.json");
    let expired = capture(&project);
    assert_eq!(expired.passed, 1);
    let coverage = expired.coverage.unwrap();
    assert!(coverage.exercised.iter().any(|p| p.node == "timed_out"));
    assert!(coverage
        .exercised
        .iter()
        .any(|p| p.node == "limit" && p.edge.as_deref() == Some("expired")));
    assert!(coverage
        .untested
        .iter()
        .any(|p| p.node == "review" && p.edge.as_deref() == Some("s9")));

    let mut files = project.sources().clone();
    files.retain(|name, _| !name.starts_with("examples/") || name == "examples/expired.json");
    let file = files.get_mut("examples/expired.json").unwrap();
    let mut example: Value = serde_json::from_slice(file).unwrap();
    let clock = example["events"][1].clone();
    assert_eq!(clock["advanceSeconds"], 2592000);
    assert_eq!(
        example["events"].as_array_mut().unwrap().pop().unwrap()["step"],
        "review"
    );
    *file = serde_json::to_vec(&example).unwrap();
    let waiting = capture(&load_sources(files).unwrap());
    assert_eq!((waiting.run, waiting.passed, waiting.failed), (1, 0, 1));
    assert!(waiting.coverage.unwrap().exercised.is_empty());

    let mut files = starter("permit-timed").sources().clone();
    files.retain(|name, _| !name.starts_with("examples/") || name == "examples/refused.json");
    let file = files.get_mut("examples/refused.json").unwrap();
    let mut example: Value = serde_json::from_slice(file).unwrap();
    example["events"].as_array_mut().unwrap().insert(1, clock);
    *file = serde_json::to_vec(&example).unwrap();
    let ordinary = load_sources(files).unwrap();
    let refused = capture(&ordinary);
    assert_eq!(refused.passed, 1);
    let coverage = refused.coverage.unwrap();
    assert!(coverage
        .exercised
        .iter()
        .any(|p| p.node == "review" && p.edge.as_deref() == Some("s9")));
    for node in ["limit", "timed_out"] {
        assert!(coverage.untested.iter().any(|p| p.node == node));
        assert!(!coverage.exercised.iter().any(|p| p.node == node));
    }
}

#[test]
fn failed_ordered_example_with_a_partial_trace_has_no_coverage() {
    let mut sources = starter("waiting-room").sources().clone();
    sources.remove("examples/blocked.json");
    let file = "examples/clear.json";
    let value = sources.get_mut(file).unwrap();
    *value = String::from_utf8(value.clone())
        .unwrap()
        .replace("1209600", "1")
        .into_bytes();
    let project = load_sources(sources).unwrap();
    let run = project.test();
    assert!(!run.trace[file].is_empty());
    assert!(run.examples.is_empty());
    let report = Simulation::capture(&project, &run);
    assert_eq!((report.run, report.passed, report.failed), (1, 0, 1));
    assert!(report.coverage.unwrap().exercised.is_empty());
}

#[path = "support/recovery.rs"]
mod recovery;

#[test]
fn ordered_responses_disambiguate_the_actual_default() {
    let mut sources = recovery::project(false);
    let contract = sources.get_mut(recovery::PROVIDER).unwrap();
    let mut provider: Value = serde_json::from_slice(contract).unwrap();
    provider["operations"]["check"][0]["outputs"]["status"]["codes"] =
        json!(["known", "absent", "unavailable"]);
    *contract = serde_json::to_vec(&provider).unwrap();

    let xml = sources.get_mut("processes/accept.bpmn").unwrap();
    *xml = String::from_utf8(xml.clone()).unwrap().replace(
        r#"<sequenceFlow id="done" sourceRef="question" targetRef="assess"/>"#,
        r#"<sequenceFlow id="done" sourceRef="question" targetRef="gate"/>
        <exclusiveGateway id="gate" default="other"/>
        <sequenceFlow id="other" sourceRef="gate" targetRef="assess"/>
        <sequenceFlow id="found" sourceRef="gate" targetRef="complete">
            <conditionExpression xsi:type="bpmn:tFormalExpression">question.status = "known"</conditionExpression>
        </sequenceFlow>
        <endEvent id="complete"/>"#,
    ).into_bytes();
    sources.insert("examples/check.json".into(), serde_json::to_vec(&json!({
        "apiVersion":"id.registrystack.org/formats/flow/example/v1alpha2", "kind":"FlowExample",
        "process":"accept", "input":{"finding":"blocked"},
        "events":[{"step":"question", "response":{"status":"unavailable"}}],
        "expect":{"calls":[{"step":"question","operation":"office.check","values":{"finding":"blocked"}}],
            "end":"referred","output":{}}
    })).unwrap());
    let project = load_sources(sources).unwrap();
    let report = capture(&project);
    assert_eq!(report.passed, 1);
    let coverage = report.coverage.unwrap();
    assert!(coverage
        .exercised
        .iter()
        .any(|p| p.edge.as_deref() == Some("other") && p.code.as_deref() == Some("unavailable")));
    assert!(coverage
        .untested
        .iter()
        .any(|p| p.edge.as_deref() == Some("other") && p.code.as_deref() == Some("absent")));
}

#[test]
fn nested_returns_use_the_childs_observed_end() {
    let mut sources = starter("waiting-room").sources().clone();
    let manifest = sources.get_mut("flow.yaml").unwrap();
    *manifest = String::from_utf8(manifest.clone())
        .unwrap()
        .replace(
            "  classify:",
            r#"  relay:
    file: processes/relay.bpmn
    callable:
      inputs:
        finding: {type: code, codes: [clear, blocked], basis: confirmed}
      returns:
        done:
          fields:
            result: {type: code, codes: [pass, refer], from: check.outcome}
  classify:"#,
        )
        .into_bytes();
    sources.insert(
        "processes/relay.bpmn".into(),
        br#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
      xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:relay">
      <process id="relay" isExecutable="true">
        <startEvent id="begin"/>
        <callActivity id="check" calledElement="classify">
          <extensionElements><flow:input name="finding" from="start.finding"/></extensionElements>
        </callActivity>
        <endEvent id="done"/>
        <sequenceFlow id="one" sourceRef="begin" targetRef="check"/>
        <sequenceFlow id="two" sourceRef="check" targetRef="done"/>
      </process>
    </definitions>"#
            .to_vec(),
    );
    let xml = sources.get_mut("processes/accept.bpmn").unwrap();
    *xml = String::from_utf8(xml.clone())
        .unwrap()
        .replace(r#"calledElement="classify""#, r#"calledElement="relay""#)
        .replace("assess.outcome", "assess.result")
        .into_bytes();
    let project = load_sources(sources).unwrap();
    let run = project.test();
    assert!(run.examples["examples/blocked.json"]
        .route
        .contains(&"assess/check/refer".into()));
    let report = Simulation::capture(&project, &run);
    assert_eq!(report.passed, 2);
    let coverage = report.coverage.unwrap();
    assert!(coverage.untested.is_empty());
    assert_eq!(coverage.exercised.len(), 9);
}

#[test]
fn no_example_runs_without_its_checked_timeline() {
    let mut project = starter("blank");
    let file = "examples/unverified.json";
    let example = project.examples.values().next().unwrap().clone();
    project.examples.insert(file.into(), example);
    let result = project.test();
    assert!(!result.examples.contains_key(file));
    assert_eq!(result.diagnostics.len(), 1);
    let d = &result.diagnostics[0];
    assert_eq!(d.file, file);
    assert_eq!(d.code, "flow.execution.unexpected");
}
