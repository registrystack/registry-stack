// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, load_sources};

const SUPPLIER: &str = "../../products/flow/examples/classification";

#[test]
fn callable_only_uses_typed_returns_without_an_admission() {
    let project = load(SUPPLIER).unwrap();
    let result = project.test();
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    assert_eq!(result.examples.len(), 2);
    assert_eq!(
        result.examples["examples/clear.json"].output["acceptedFinding"],
        "clear"
    );
    assert_eq!(
        result.examples["examples/blocked.json"].end.as_deref(),
        Some("refer")
    );
    assert!(!project.plan.admits_machine_role("classify", "test"));
}

#[test]
fn return_shape_and_example_forms_are_closed() {
    let project = load(SUPPLIER).unwrap();
    for (name, old, new) in [
        ("flow.yaml", "refer: {}", "missing: {}"),
        ("flow.yaml", "from: start.finding", "from: parent.finding"),
        (
            "flow.yaml",
            "codes: [clear], from",
            "codes: [blocked], from",
        ),
        ("flow.yaml", "acceptedFinding:", "outcome:"),
        (
            "examples/clear.json",
            "\"events\": []",
            "\"events\": [], \"responses\": {}",
        ),
        (
            "examples/clear.json",
            "\"events\": []",
            "\"events\": [], \"clock\": []",
        ),
        (
            "examples/clear.json",
            "\"events\": []",
            "\"events\": [{\"advanceSeconds\": 0}]",
        ),
        ("flow.yaml", "project/v1alpha2", "project/v1alpha1"),
    ] {
        let mut files = project.sources().clone();
        let data = String::from_utf8(files.remove(name).unwrap()).unwrap();
        assert!(data.contains(old));
        files.insert(name.into(), data.replace(old, new).into_bytes());
        assert!(
            load_sources(files).is_err(),
            "unexpected acceptance {name} {new}"
        );
    }
}

const OFFICE: &str = "../../products/flow/examples/waiting-room";

#[test]
fn fourteen_days_is_a_wait_not_a_reply_or_a_send() {
    let project = load(OFFICE).unwrap();
    let result = project.test();
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    assert_eq!(
        result.examples["examples/clear.json"].end.as_deref(),
        Some("accepted")
    );
    assert!(result.examples["examples/clear.json"].calls.is_empty());
    for seconds in [1, 1209599] {
        let mut files = project.sources().clone();
        let data = String::from_utf8(files.remove("examples/clear.json").unwrap()).unwrap();
        files.insert(
            "examples/clear.json".into(),
            data.replace("1209600", &seconds.to_string()).into_bytes(),
        );
        let early = load_sources(files).unwrap().test();
        assert_eq!(early.diagnostics[0].file, "examples/clear.json");
        assert!(early.diagnostics[0].message.contains("objection_period"));
    }
}

#[test]
fn call_graph_and_private_data_have_closed_boundaries() {
    let project = load(OFFICE).unwrap();
    for (name, old, new) in [
        (
            "processes/accept.bpmn",
            "calledElement=\"classify\"",
            "calledElement=\"accept\"",
        ),
        (
            "processes/accept.bpmn",
            "calledElement=\"classify\"",
            "calledElement=\"latest\"",
        ),
        (
            "processes/accept.bpmn",
            "from=\"start.finding\"",
            "from=\"other.finding\"",
        ),
        ("processes/accept.bpmn", "P14D", "P0D"),
        ("processes/accept.bpmn", "timeDuration", "timeCycle"),
        (
            "processes/accept.bpmn",
            "assess.outcome",
            "assess.acceptedFinding",
        ),
        (
            "flow.yaml",
            "    callable:",
            "    callers: {machine: {roles: [machine]}}\n    callable:",
        ),
    ] {
        let mut files = project.sources().clone();
        let data = String::from_utf8(files.remove(name).unwrap()).unwrap();
        assert!(data.contains(old));
        files.insert(name.into(), data.replace(old, new).into_bytes());
        assert!(
            load_sources(files).is_err(),
            "unexpected acceptance {name} {new}"
        );
    }
}

#[test]
fn structural_diagnostics_respect_the_declared_project_version() {
    let mut files = load(OFFICE).unwrap().sources().clone();
    files
        .get_mut("flow.yaml")
        .unwrap()
        .extend_from_slice(b"connections: {}\n");
    let errors = load_sources(files).unwrap_err();
    assert!(
        errors
            .iter()
            .all(|d| d.code != "config.unsupported-api-version"),
        "{errors:?}"
    );
    assert!(
        errors.iter().any(|d| d.code.contains("duplicate")),
        "{errors:?}"
    );
}
