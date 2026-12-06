// SPDX-License-Identifier: Apache-2.0
//! Authoring, checking and synthetic scenarios for
//! `service.invoke-function/v1`. A project names one service function, a pure
//! Transform that builds its body, and a
//! pure Transform that interprets the answer. The runtime file alone binds the
//! function host, the function and the credential.
use registry_coordinator::{
    definition::{Definition, Step},
    protocol::Operation,
    scenarios,
};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

const WORKFLOW: &str = include_str!("fixtures/service-function/workflow.yaml");
const FUNCTIONS: &str = include_str!("fixtures/service-function/functions.rhai");
const RUNTIME: &str = include_str!("fixtures/service-function/runtime.yaml");
const FIXTURE_DRAFTED: &str = include_str!("fixtures/service-function/fixtures/drafted.yaml");
const FIXTURE_NOT_ELIGIBLE: &str =
    include_str!("fixtures/service-function/fixtures/not-eligible.yaml");
const FIXTURE_HOLDS: &str =
    include_str!("fixtures/service-function/fixtures/unrecognised-answer-holds.yaml");

fn replaced(text: &str, replacements: &[(&str, &str)]) -> String {
    let mut text = text.to_owned();
    for (from, to) in replacements {
        assert!(text.contains(from), "{from}");
        text = text.replacen(from, to, 1);
    }
    text
}

fn project(root: &Path, replacements: &[(&str, &str)]) {
    fs::write(root.join("workflow.yaml"), replaced(WORKFLOW, replacements)).unwrap();
    fs::write(root.join("functions.rhai"), FUNCTIONS).unwrap();
}

fn cli(arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(arguments)
        .env_remove("COORDINATOR_TEST_DATABASE_URL")
        .output()
        .unwrap()
}

fn check(root: &Path) -> (i32, Value) {
    let output = cli(&[
        "--format",
        "json",
        "check",
        "--project",
        root.to_str().unwrap(),
    ]);
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "a JSON check report: {}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    (output.status.code().unwrap(), report)
}

/// The findings `check` reports for a project that must be refused.
fn refused(replacements: &[(&str, &str)]) -> Vec<Value> {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), replacements);
    let (exit, report) = check(root.path());
    assert_eq!(exit, 1, "{report}");
    report["diagnostics"].as_array().unwrap().clone()
}

fn finding<'a>(findings: &'a [Value], path: &str, expected: &[&str]) -> &'a Value {
    let found = findings
        .iter()
        .find(|finding| finding["path"] == path)
        .unwrap_or_else(|| panic!("no finding at {path}: {findings:#?}"));
    let message = found["message"].as_str().unwrap();
    for text in expected {
        assert!(message.contains(text), "{text}: {message}");
    }
    found
}

/// The project checked against one runtime file.
fn check_with_runtime(runtime: &str) -> (i32, Value) {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), &[]);
    fs::write(root.path().join("runtime.yaml"), runtime).unwrap();
    check(root.path())
}

fn binding_finding(runtime: &str) -> Value {
    let (exit, report) = check_with_runtime(runtime);
    assert_eq!(exit, 1, "{report}");
    report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["code"] == "coordinator.runtime.workflow-binding")
        .unwrap_or_else(|| panic!("no workflow binding finding: {report}"))
        .clone()
}

#[test]
fn a_named_service_function_checks_and_explains_without_its_destination() {
    let (exit, report) = check_with_runtime(RUNTIME);
    assert_eq!(exit, 0, "{report}");
    let rendered = report.to_string();
    assert!(!rendered.contains("FUNCTION_CLIENT_KEY"), "{rendered}");

    let root = tempfile::tempdir().unwrap();
    project(root.path(), &[]);
    let output = cli(&[
        "--format",
        "json",
        "explain",
        "--project",
        root.path().to_str().unwrap(),
    ]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("127.0.0.1"), "{text}");
    let explained: Value = serde_json::from_str(&text).unwrap();
    let draft = explained["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == "draft")
        .unwrap();
    assert_eq!(draft["uses"], "service.invoke-function/v1");
    assert_eq!(draft["product"], "service-function");
    assert_eq!(draft["mutating"], true);
    assert_eq!(draft["recovery"], "same-command");
    assert_eq!(draft["onDeclaredRefusal"], "not-drafted");
    assert_eq!(
        explained["operations"]["draft-notice"]["serviceFunction"],
        "draft-notice"
    );
    let http = &explained["operationContracts"]["service.invoke-function/v1"]["limits"]["http"];
    assert_eq!(http["maximumRequestBytes"], 65_536);
    assert_eq!(http["redirects"], "refused");
}

#[test]
fn the_named_function_is_part_of_the_operation_revision() {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), &[]);
    let definition = Definition::load(root.path()).unwrap();
    let operation = &definition.workflow.operations["draft-notice"];
    assert_eq!(operation.uses, Operation::InvokeServiceFunction);
    assert_eq!(operation.service_function.as_deref(), Some("draft-notice"));

    let other = tempfile::tempdir().unwrap();
    project(
        other.path(),
        &[(
            "serviceFunction: draft-notice",
            "serviceFunction: publish-notice",
        )],
    );
    let renamed = Definition::load(other.path()).unwrap();
    assert_ne!(
        renamed.workflow.operations["draft-notice"].revision,
        operation.revision
    );

    // A restored snapshot cannot swap the named function.
    let snapshot = definition.snapshot().unwrap();
    let swapped = snapshot.replacen(
        "\"serviceFunction\":\"draft-notice\"",
        "\"serviceFunction\":\"publish-notice\"",
        1,
    );
    assert_ne!(swapped, snapshot);
    assert!(Definition::from_snapshot(&swapped).is_err());
}

#[test]
fn a_missing_function_name_is_refused_at_the_operation() {
    let findings = refused(&[("    serviceFunction: draft-notice\n", "")]);
    finding(
        &findings,
        "/operations/draft-notice/serviceFunction",
        &["service.invoke-function/v1", "serviceFunction"],
    );
}

#[test]
fn a_function_name_must_be_a_local_identifier() {
    let findings = refused(&[("serviceFunction: draft-notice", "serviceFunction: ../admin")]);
    assert!(
        findings.iter().any(|finding| finding["path"]
            .as_str()
            .unwrap_or_default()
            .starts_with("/operations/draft-notice/serviceFunction")),
        "{findings:#?}"
    );
}

#[test]
fn only_the_service_function_operation_names_a_function() {
    let findings = refused(&[(
        "uses: service.invoke-function/v1",
        "uses: external.command/v1",
    )]);
    finding(
        &findings,
        "/operations/draft-notice/serviceFunction",
        &["only service.invoke-function/v1"],
    );
}

#[test]
fn the_interpretation_is_required_on_the_service_function() {
    let findings = refused(&[("    interpret: draft-outcome\n", "")]);
    finding(
        &findings,
        "/operations/draft-notice/interpret",
        &["service.invoke-function/v1", "interpret"],
    );
}

#[test]
fn an_unbound_function_name_is_refused_against_the_runtime_binding() {
    let unbound =
        binding_finding(&RUNTIME.replace("function: draft-notice", "function: publish-notice"));
    assert_eq!(unbound["path"], "/operations/draft-notice/serviceFunction");
    assert!(
        unbound["related"].as_array().is_some_and(|related| related
            .iter()
            .any(|other| other["path"] == "/connections/notices/function")),
        "{unbound}"
    );
    assert!(
        unbound["message"]
            .as_str()
            .unwrap()
            .contains("draft-notice"),
        "{unbound}"
    );

    // No connection of the workflow's logical name.
    let missing = binding_finding(&RUNTIME.replace("  notices:", "  other-notices:"));
    assert_eq!(missing["path"], "/connections/notices");

    // An external HTTP connection cannot carry a service function call.
    let external = binding_finding(&replaced(
        RUNTIME,
        &[
            ("type: service-function", "type: external-http"),
            (
                "    function: draft-notice\n",
                "    paths: [drafts]\n    commandPath: drafts\n",
            ),
        ],
    ));
    assert_eq!(external["path"], "/connections/notices");
}

#[test]
fn the_workflow_cannot_name_a_destination_or_credential() {
    for member in [
        "    baseUrl: http://127.0.0.1:9030/\n",
        "    function: publish-notice\n",
        "    headers: {Authorization: Bearer x}\n",
        "    authorization: {token: x}\n",
    ] {
        let findings = refused(&[(
            "    interpret: draft-outcome\n",
            &format!("    interpret: draft-outcome\n{member}"),
        )]);
        assert!(
            findings.iter().any(|finding| finding["path"]
                .as_str()
                .unwrap_or_default()
                .starts_with("/operations/draft-notice")),
            "{member}: {findings:#?}"
        );
    }
}

fn scenario_reports(fixture: &str) -> Vec<scenarios::ScenarioReport> {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), &[]);
    let definition = Definition::load(root.path()).unwrap();
    let document = scenarios::decode(fixture, "fixture.yaml").unwrap();
    scenarios::check(&definition, &document).unwrap()
}

#[test]
fn scenarios_record_the_step_through_the_pinned_interpretation() {
    let drafted = scenario_reports(FIXTURE_DRAFTED).remove(0);
    assert_eq!(drafted.state, "completed");
    assert_eq!(drafted.output, Some(json!({"draftId":"draft-001"})));
    assert_eq!(drafted.call_attempts["draft"], 1);
    assert_eq!(drafted.frozen_commands, 1);

    let refused = scenario_reports(FIXTURE_NOT_ELIGIBLE).remove(0);
    assert_eq!(refused.outcome.as_deref(), Some("not-drafted"));
    assert_eq!(refused.output, Some(json!({"refusalCode":"not-eligible"})));

    // An authority refusal the interpretation does not recognise holds the
    // run instead of reading as a settled answer.
    let held = scenario_reports(FIXTURE_HOLDS).remove(0);
    assert_eq!(held.state, "uncertain");
    assert_eq!(held.path, ["draft"]);
}

#[test]
fn a_function_refusal_cannot_be_interpreted_as_accepted() {
    let held = scenario_reports(&replaced(
        FIXTURE_HOLDS,
        &[(
            "      status: 403\n      body: {}",
            "      status: 409\n      body: {draftId: draft-001}",
        )],
    ))
    .remove(0);
    assert_eq!(held.state, "uncertain");
    assert_eq!(held.path, ["draft"]);
    assert_eq!(held.output, None);
}

#[test]
fn a_function_reply_reaches_its_result_only_through_the_interpret_transform() {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), &[]);
    let definition = Definition::load(root.path()).unwrap();
    let source = replaced(
        FIXTURE_DRAFTED,
        &[(
            "  - type: response\n    value:\n      status: 200\n      body:\n        draftId: draft-001\n",
            "  - type: success\n    value: {draftId: draft-001}\n",
        )],
    );
    let document = scenarios::decode(&source, "fixture.yaml").unwrap();
    let error = scenarios::check(&definition, &document)
        .err()
        .expect("a synthetic result skips the interpretation");
    assert_eq!(error.code, "scenario.reply");
    assert!(
        error.message.contains("service.invoke-function/v1"),
        "{}",
        error.message
    );
}

#[test]
fn the_step_output_is_the_accepted_result() {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), &[]);
    let definition = Definition::load(root.path()).unwrap();
    let Some(Step::Call { call, .. }) = definition.workflow.steps.get("draft") else {
        panic!("draft is a call");
    };
    let contract = definition.operation_contract(call).unwrap();
    assert!(contract
        .check_output(&json!({"draftId":"draft-001"}))
        .is_ok());
    assert!(contract
        .check_output(&json!({"status":200,"body":{"draftId":"draft-001"}}))
        .is_err());
    assert!(contract
        .check_refusal(&json!({"refusalCode":"not-eligible"}))
        .is_ok());
}

#[test]
fn unresolved_routed_straight_to_a_service_function_is_refused() {
    // The function's effect is unknown to Coordinator, so "not found, so call
    // the function" is refused as "not found, so create" is.
    let findings = refused(&[
        (
            "operations:\n",
            "operations:\n  find:\n    uses: breg.lookup-record/v1\n    connection: register\n",
        ),
        ("  start: draft\n", "  start: lookup\n"),
        (
            "  steps:\n",
            concat!(
                "  steps:\n",
                "    lookup:\n",
                "      type: call\n",
                "      operation: find\n",
                "      input:\n",
                "        type: fields\n",
                "        fields:\n",
                "          entity: {type: literal, value: notices}\n",
                "          selector: {type: literal, value: by-reference}\n",
                "          values:\n",
                "            type: fields\n",
                "            fields:\n",
                "              reference: {type: input, path: /reference}\n",
                "      next: known\n",
                "      onDeclaredRefusal: draft\n",
                "    known:\n",
                "      type: finish\n",
                "      outcome: known\n",
            ),
        ),
        (
            "  outcomes:\n",
            "  outcomes:\n    known: {type: \"null\"}\n",
        ),
    ]);
    assert!(
        findings
            .iter()
            .any(|finding| finding["code"] == "coordinator.definition.unresolved-route"),
        "{findings:#?}"
    );
}
