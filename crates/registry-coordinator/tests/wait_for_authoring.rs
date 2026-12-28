// SPDX-License-Identifier: Apache-2.0
//! A `wait-for` step hands a run to an event another product delivers and
//! continues with that event's value as its output. `check` holds the step to
//! a request it can correlate on every route, a bounded timeout that fits the
//! run deadline, and readers that use only what the event declares. A
//! withdrawal cancels only the request the run itself submitted.
use registry_coordinator::definition::Definition;
use serde_json::Value;
use std::{fs, path::Path, process::Command};

#[path = "support/review_snapshot.rs"]
mod review_snapshot;

/// A focused review-wait project, which every test here varies. The maintained
/// example is free to evolve without changing these single-boundary cases.
const WORKFLOW: &str = include_str!("fixtures/review-wait/workflow.yaml");

const FUNCTIONS: &str = include_str!("fixtures/review-wait/functions.rhai");

fn cli(arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(arguments)
        .env_remove("COORDINATOR_TEST_DATABASE_URL")
        .output()
        .unwrap()
}

/// The reviewed-notice project with each replacement applied once.
fn project(root: &Path, replacements: &[(&str, &str)]) {
    let mut workflow = WORKFLOW.to_owned();
    for (from, to) in replacements {
        assert!(workflow.contains(from), "{from}");
        workflow = workflow.replacen(from, to, 1);
    }
    fs::write(root.join("workflow.yaml"), workflow).unwrap();
    fs::write(root.join("functions.rhai"), FUNCTIONS).unwrap();
}

/// The findings `check` reports for the project with the replacements.
fn checked(replacements: &[(&str, &str)]) -> Vec<Value> {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), replacements);
    let output = cli(&["--format", "json", "check", root.path().to_str().unwrap()]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{report}");
    report["diagnostics"].as_array().unwrap().clone()
}

/// The one finding at `path`, placed in the workflow, which names every
/// expected text.
fn finding<'a>(findings: &'a [Value], path: &str, code: &str, expected: &[&str]) -> &'a Value {
    let found = findings
        .iter()
        .find(|finding| finding["path"] == path)
        .unwrap_or_else(|| panic!("no finding at {path}: {findings:#?}"));
    assert_eq!(found["code"], code, "{found}");
    assert!(found["source"]["file"]
        .as_str()
        .unwrap()
        .ends_with("workflow.yaml"));
    assert!(found["source"]["line"].as_u64().unwrap() > 2, "{found}");
    let message = found["message"].as_str().unwrap();
    for text in expected {
        assert!(message.contains(text), "{text}: {message}");
    }
    found
}

#[test]
fn a_review_wait_checks_and_explains_its_request_timeout_and_routes() {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), &[]);
    let directory = root.path().to_str().unwrap();
    let output = cli(&["--format", "json", "check", directory]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let output = cli(&["--format", "json", "explain", directory]);
    assert!(output.status.success());
    let explained: Value = serde_json::from_slice(&output.stdout).unwrap();
    let wait = explained["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == "await-review")
        .unwrap();
    assert_eq!(wait["kind"], "wait-for");
    assert_eq!(
        wait["completion"],
        serde_json::json!({"step":"submit-review","name":"result"})
    );
    assert_eq!(wait["timeoutSeconds"], 1_209_600);
    assert_eq!(wait["onTimeout"], "withdraw");
    assert!(wait["onCancel"].is_null());
    assert_eq!(wait["next"], serde_json::json!(["decide", "withdraw"]));
    let output = cli(&["explain", directory]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains(
            "await-review: wait for the result of submit-review, at most 1209600 seconds, then decide; on timeout withdraw; on cancel the run stops with ordinary cancellation"
        ),
        "{text}"
    );
}

/// `text` without the span from `start` through the end of `last`.
fn cut<'a>(text: &'a str, start: &str, last: &str) -> (&'a str, String) {
    let from = text.find(start).unwrap();
    let to = from + text[from..].find(last).unwrap() + last.len();
    (&text[from..to], String::new())
}

#[test]
fn a_wait_without_on_timeout_explains_that_the_run_fails() {
    let withdraw = cut(
        WORKFLOW,
        "    withdraw:\n",
        "status: {type: step, step: withdraw, path: /result/status}\n          resultId: {type: step, step: withdraw, path: /result/resultId}\n",
    );
    let outcome = cut(
        WORKFLOW,
        "    withdrawn:\n      type: object",
        "        status: {type: string}\n        resultId: {type: string, format: uuid}\n",
    );
    let root = tempfile::tempdir().unwrap();
    project(
        root.path(),
        &[
            ("      onTimeout: withdraw\n", ""),
            (withdraw.0, &withdraw.1),
            (outcome.0, &outcome.1),
        ],
    );
    let directory = root.path().to_str().unwrap();
    let output = cli(&["explain", directory]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{text}");
    assert!(
        text.contains(
            "await-review: wait for the result of submit-review, at most 1209600 seconds, then decide; on timeout the run fails with wait-timed-out; on cancel the run stops with ordinary cancellation"
        ),
        "{text}"
    );
}

#[test]
fn an_authored_cancel_route_checks_and_is_explained_separately() {
    let root = tempfile::tempdir().unwrap();
    project(
        root.path(),
        &[(
            "      onTimeout: withdraw\n",
            "      onTimeout: withdraw\n      onCancel: withdraw\n",
        )],
    );
    let directory = root.path().to_str().unwrap();
    let output = cli(&["--format", "json", "check", directory]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let output = cli(&["--format", "json", "explain", directory]);
    let explained: Value = serde_json::from_slice(&output.stdout).unwrap();
    let wait = explained["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == "await-review")
        .unwrap();
    assert_eq!(wait["onTimeout"], "withdraw");
    assert_eq!(wait["onCancel"], "withdraw");
    let output = cli(&["explain", directory]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("on timeout withdraw; on cancel withdraw"),
        "{text}"
    );
}

#[test]
fn a_wait_naming_an_undeclared_step_lists_the_review_requests() {
    let findings = checked(&[(
        "step: submit-review, name: result}",
        "step: submit-reveiw, name: result}",
    )]);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    finding(
        &findings,
        "/workflow/steps/await-review/completion",
        "coordinator.definition.wait",
        &["completion", "call step"],
    );
}

#[test]
fn a_wait_naming_another_call_names_the_operation_it_needs() {
    let findings = checked(&[(
        "step: submit-review, name: result}",
        "step: withdraw, name: result}",
    )]);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    finding(
        &findings,
        "/workflow/steps/await-review/completion",
        "coordinator.definition.wait",
        &["completion", "call step"],
    );
}

#[test]
fn a_wait_whose_request_is_not_submitted_on_every_route_is_refused() {
    let findings = checked(&[
        ("start: submit-review", "start: route"),
        (
            "steps:\n    submit-review:\n",
            "steps:\n    route:\n      type: choose\n      choose: {type: literal, value: review}\n      cases: {review: submit-review, skip: await-review}\n    submit-review:\n",
        ),
    ]);
    finding(
        &findings,
        "/workflow/steps/await-review/completion/step",
        "coordinator.definition.wait",
        &["submit-review", "every route"],
    );
}

#[test]
fn the_wait_output_is_not_available_on_its_timeout_route() {
    let findings = checked(&[(
        "reason: {type: literal, value: \"No decision within fourteen days.\"}",
        "reason: {type: step, step: await-review, path: /status}",
    )]);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    finding(
        &findings,
        "/workflow/steps/withdraw/input/fields/reason",
        "coordinator.mapping.dominance",
        &["not available on every incoming path"],
    );
}

/// The refusal of a review cancel whose `request` is not the accepted
/// request this run's own submit step returned.
const NOT_RUN_OWNED: &str = "coordinator.definition.review-request-not-run-owned";

/// The withdrawal's run-owned source, which every refused case replaces.
const OWNED_REQUEST: &str = "request: {type: step, step: submit-review}";

/// The one ownership refusal among `findings`, placed at the cancel input.
fn not_run_owned(findings: &[Value]) -> &Value {
    let found = finding(
        findings,
        "/workflow/steps/withdraw/input",
        NOT_RUN_OWNED,
        &["Cancel only a review request this run submitted"],
    );
    assert_eq!(
        found["message"],
        "Cancel only a review request this run submitted: map request from that step's output."
    );
    assert_eq!(
        found["suggestedAction"],
        "Map request from the whole output of the casework.submit-review-request/v1 step that submitted it, with no path."
    );
    found
}

#[test]
fn a_run_cancels_only_a_review_request_it_submitted() {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), &[]);
    let output = cli(&["--format", "json", "check", root.path().to_str().unwrap()]);
    assert!(
        output.status.success(),
        "the whole output of the submit step is run-owned: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    // Each source type-checks as an accepted request, so only ownership
    // refuses it. A nested object is refused even when most of its members
    // read the submit step, because its members can come from elsewhere.
    let literal = format!("request: {{type: literal, value: {}}}", accepted());
    let nested = format!(
        "request: {{type: fields, fields: {{requestId: {{type: step, step: submit-review, path: /requestId}}, subject: {{type: literal, value: {{source: applications, type: application, id: 00000000-0000-4000-8000-000000000002, version: '1', digest: '{}'}}}}, policy: {{type: step, step: submit-review, path: /policy}}, submissionDigest: {{type: step, step: submit-review, path: /submissionDigest}}}}}}",
        digest('d')
    );
    for source in [literal.as_str(), nested.as_str()] {
        let findings = checked(&[(OWNED_REQUEST, source)]);
        assert_eq!(findings.len(), 1, "{source}: {findings:#?}");
        not_run_owned(&findings);
    }

    // Sources that are also the wrong type are refused for ownership too,
    // beside their type finding.
    for source in [
        "request: {type: input}",
        "request: {type: step, step: await-review}",
        "request: {type: step, step: submit-review, path: /requestId}",
    ] {
        not_run_owned(&checked(&[(OWNED_REQUEST, source)]));
    }
}

#[test]
fn a_review_cancel_built_by_a_function_is_refused() {
    let root = tempfile::tempdir().unwrap();
    project(
        root.path(),
        &[
            (
                "    output: {operationInput: submit-message}\n",
                "    output: {operationInput: submit-message}\n  withdrawal:\n    runtime: rhai\n    source: functions.rhai\n    entrypoint: withdrawal\n    inputs: {request: {operationOutput: submit-review-request}}\n    output: {operationInput: cancel-review-request}\n",
            ),
            (
                "      input:\n        type: fields\n        fields:\n          request: {type: step, step: submit-review}\n          reason: {type: literal, value: \"No decision within fourteen days.\"}\n",
                "      input: {type: transform, transform: withdrawal, inputs: {request: {type: step, step: submit-review}}}\n",
            ),
        ],
    );
    let functions = root.path().join("functions.rhai");
    let mut source = fs::read_to_string(&functions).unwrap();
    source.push_str(
        "\nfn withdrawal(args) {\n    #{ request: args[\"request\"], reason: \"No decision within fourteen days.\" }\n}\n",
    );
    fs::write(&functions, source).unwrap();
    let output = cli(&["--format", "json", "check", root.path().to_str().unwrap()]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{report}");
    let findings = report["diagnostics"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:#?}");
    not_run_owned(findings);
}

#[test]
fn a_snapshot_whose_review_cancel_is_not_run_owned_does_not_restore() {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), &[]);
    let snapshot = Definition::load(root.path()).unwrap().snapshot().unwrap();
    let owned = r#""request":{"step":"submit-review","type":"step"}"#;
    assert_eq!(snapshot.matches(owned).count(), 1, "{snapshot}");
    let foreign = snapshot.replacen(
        owned,
        r#""request":{"type":"literal","value":{"policy":{"digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","id":"application-review","version":"1"},"requestId":"00000000-0000-4000-8000-000000000010","subject":{"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","id":"00000000-0000-4000-8000-000000000001","source":"applications","type":"application","version":"3"},"submissionDigest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}"#,
        1,
    );
    let Err(refusal) = Definition::from_snapshot(&foreign) else {
        panic!("a snapshot that cancels a foreign review request restored");
    };
    assert_eq!(
        refusal.code, "definition.review-request-not-run-owned",
        "{refusal:?}"
    );
}

#[test]
fn an_unknown_event_type_is_refused_where_it_is_written() {
    let findings = checked(&[(
        "completion: {step: submit-review, name: result}",
        "completion: {step: submit-review, name: unknown}",
    )]);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let found = &findings[0];
    assert_eq!(
        found["path"], "/workflow/steps/await-review/completion",
        "{found}"
    );
    assert_eq!(found["code"], "coordinator.definition.wait", "{found}");
    assert!(
        found["message"].as_str().unwrap().contains("completion"),
        "{found}"
    );
}

#[test]
fn a_wait_without_a_timeout_is_refused() {
    let findings = checked(&[("      timeoutSeconds: 1209600\n", "")]);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let found = &findings[0];
    assert_eq!(found["path"], "/workflow/steps/await-review", "{found}");
    assert!(
        found["message"]
            .as_str()
            .unwrap()
            .contains("timeoutSeconds"),
        "{found}"
    );
}

#[test]
fn a_timeout_that_cannot_end_before_the_deadline_is_refused() {
    let findings = checked(&[("timeoutSeconds: 1209600", "timeoutSeconds: 2592000")]);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let found = finding(
        &findings,
        "/workflow/steps/await-review/timeoutSeconds",
        "coordinator.definition.wait",
        &["seconds", "deadline"],
    );
    assert!(found["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("deadlineSeconds"));
}

#[test]
fn a_timeout_naming_an_undeclared_step_is_refused_at_on_timeout() {
    let findings = checked(&[("onTimeout: withdraw", "onTimeout: withdrew")]);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    finding(
        &findings,
        "/workflow/steps/await-review/onTimeout",
        "coordinator.definition.target",
        &["withdrew"],
    );
}

#[test]
fn a_cancel_route_naming_an_undeclared_step_is_refused_at_on_cancel() {
    let findings = checked(&[(
        "      onTimeout: withdraw\n",
        "      onTimeout: withdraw\n      onCancel: withdrew\n",
    )]);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    finding(
        &findings,
        "/workflow/steps/await-review/onCancel",
        "coordinator.definition.target",
        &["withdrew"],
    );
}

#[test]
fn a_wait_with_on_cancel_must_directly_follow_the_call_it_observes() {
    let step_between = (
        "      next: await-review\n",
        "      next: pause\n    pause:\n      type: wait-until\n      waitUntil: {type: literal, value: '2026-10-13T09:00:00Z'}\n      next: await-review\n",
    );
    let second_route = (
        "      next: await-review\n",
        "      next: route\n    route:\n      type: choose\n      choose: {type: literal, value: direct}\n      cases: {direct: await-review, delayed: pause}\n    pause:\n      type: wait-until\n      waitUntil: {type: literal, value: '2026-10-13T09:00:00Z'}\n      next: await-review\n",
    );
    let with_on_cancel = (
        "      onTimeout: withdraw\n",
        "      onTimeout: withdraw\n      onCancel: withdraw\n",
    );

    for (label, shape) in [
        ("step between submit and wait", step_between),
        ("second incoming route preserving dominance", second_route),
    ] {
        // Without onCancel, the same dominating shape stays legal.
        let root = tempfile::tempdir().unwrap();
        project(root.path(), &[shape]);
        let output = cli(&["--format", "json", "check", root.path().to_str().unwrap()]);
        assert!(
            output.status.success(),
            "{label} without onCancel should check clean: {}",
            String::from_utf8_lossy(&output.stdout)
        );

        let findings = checked(&[shape, with_on_cancel]);
        assert_eq!(findings.len(), 1, "{label}: {findings:#?}");
        let found = finding(
            &findings,
            "/workflow/steps/await-review/onCancel",
            "coordinator.definition.wait",
            &["onCancel", "submit-review"],
        );
        assert_eq!(
            found["suggestedAction"],
            "Place the wait directly after the call it observes, or remove onCancel.",
            "{label}: {found}"
        );
    }

    // An invalid completion keeps its single completion finding even with onCancel.
    let invalid_completion = checked(&[
        (
            "step: submit-review, name: result}",
            "step: withdraw, name: result}",
        ),
        with_on_cancel,
    ]);
    assert_eq!(invalid_completion.len(), 1, "{invalid_completion:#?}");
    finding(
        &invalid_completion,
        "/workflow/steps/await-review/completion",
        "coordinator.definition.wait",
        &["completion", "call step"],
    );

    // Shipped examples that author onCancel check clean.
    let examples =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/coordinator/examples");
    for example in [
        "reviewed-notice",
        "standalone-review",
        "reservation-review/request-only",
    ] {
        let directory = examples.join(example);
        let output = cli(&["--format", "json", "check", directory.to_str().unwrap()]);
        assert!(
            output.status.success(),
            "{example}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn a_snapshot_whose_on_cancel_wait_does_not_directly_follow_its_call_does_not_restore() {
    let step_between = (
        "      next: await-review\n",
        "      next: pause\n    pause:\n      type: wait-until\n      waitUntil: {type: literal, value: '2026-10-13T09:00:00Z'}\n      next: await-review\n",
    );
    let second_route = (
        "      next: await-review\n",
        "      next: route\n    route:\n      type: choose\n      choose: {type: literal, value: direct}\n      cases: {direct: await-review, delayed: pause}\n    pause:\n      type: wait-until\n      waitUntil: {type: literal, value: '2026-10-13T09:00:00Z'}\n      next: await-review\n",
    );

    for (label, shape) in [
        ("step between submit and wait", step_between),
        ("second incoming route preserving dominance", second_route),
    ] {
        let root = tempfile::tempdir().unwrap();
        project(root.path(), &[shape]);
        let snapshot = Definition::load(root.path()).unwrap().snapshot().unwrap();
        assert!(
            Definition::from_snapshot(&snapshot).is_ok(),
            "{label} without onCancel should restore cleanly"
        );

        let mut value: Value = serde_json::from_str(&snapshot).unwrap();
        value["workflow"]["steps"]["await-review"]["onCancel"] = serde_json::json!("withdraw");
        let mutated = serde_json::to_string(&value).unwrap();
        let Err(refusal) = Definition::from_snapshot(&mutated) else {
            panic!("{label}: snapshot with non-adjacent onCancel wait restored");
        };
        assert_eq!(refusal.code, "definition.wait", "{label}: {refusal:?}");
        assert_eq!(
            refusal.field.as_deref(),
            Some("steps.await-review.onCancel"),
            "{label}: {refusal:?}"
        );
        assert!(
            refusal.message.contains("onCancel") && refusal.message.contains("submit-review"),
            "{label}: {refusal:?}"
        );
        assert_eq!(
            refusal.suggested_action.as_deref(),
            Some("Place the wait directly after the call it observes, or remove onCancel."),
            "{label}: {refusal:?}"
        );
    }
}

#[test]
fn a_choice_on_the_review_status_covers_every_status() {
    let findings = checked(&[("        superseded: not-decided\n", "")]);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    finding(
        &findings,
        "/workflow/steps/decide/cases",
        "coordinator.mapping.cases",
        &["superseded"],
    );
}

#[test]
fn a_reader_of_the_review_result_uses_only_declared_members() {
    let findings = checked(&[(
        "path: /status}\n      cases",
        "path: /verdict}\n      cases",
    )]);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    finding(
        &findings,
        "/workflow/steps/decide/choose/path",
        "coordinator.mapping.path",
        &["result", "await-review", "/verdict"],
    );
}

#[test]
fn a_review_wait_survives_its_snapshot() {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), &[]);
    let definition = Definition::load(root.path()).unwrap();
    let snapshot = definition.snapshot().unwrap();
    assert!(snapshot.contains("\"completion\""), "{snapshot}");
    assert!(
        !snapshot.contains("\"onCancel\""),
        "snapshots omit the absent optional edge: {snapshot}"
    );
    let restored = Definition::from_snapshot(&snapshot).unwrap();
    assert_eq!(restored.workflow, definition.workflow);
    assert_eq!(restored.digest, definition.digest);
}

#[test]
fn an_authored_cancel_route_survives_its_snapshot() {
    let root = tempfile::tempdir().unwrap();
    project(
        root.path(),
        &[(
            "      onTimeout: withdraw\n",
            "      onTimeout: withdraw\n      onCancel: withdraw\n",
        )],
    );
    let definition = Definition::load(root.path()).unwrap();
    let snapshot = definition.snapshot().unwrap();
    assert!(snapshot.contains("\"onCancel\":\"withdraw\""), "{snapshot}");
    let restored = Definition::from_snapshot(&snapshot).unwrap();
    assert_eq!(restored.workflow, definition.workflow);
    assert_eq!(restored.digest, definition.digest);
}

/// A digest of 64 repetitions of one hexadecimal digit.
fn digest(digit: char) -> String {
    format!("sha256:{}", digit.to_string().repeat(64))
}

/// The request Casework accepts for the case input, as the submit step's
/// synthetic success.
fn accepted() -> String {
    format!(
        "{{requestId: 00000000-0000-4000-8000-000000000010, subject: {{source: applications, type: application, id: 00000000-0000-4000-8000-000000000001, version: '3', digest: '{}'}}, policy: {{id: application-review, version: '1', digest: '{}'}}, submissionDigest: '{}'}}",
        digest('a'),
        digest('b'),
        digest('c')
    )
}

/// The result of the accepted request with `status` and the extra members.
fn result(status: &str, extra: &str) -> String {
    format!(
        "{{resultId: 00000000-0000-4000-8000-000000000011, requestId: 00000000-0000-4000-8000-000000000010, subject: {{source: applications, type: application, id: 00000000-0000-4000-8000-000000000001, version: '3', digest: '{}'}}, policy: {{id: application-review, version: '1', digest: '{}'}}, submissionDigest: '{}', status: {status}, completedAt: '2026-10-13T09:00:00Z', availableUntil: '2026-11-13T09:00:00Z'{extra}}}",
        digest('a'),
        digest('b'),
        digest('c')
    )
}

/// One case: the submit step accepts, the wait receives `wait`, any further
/// replies follow, and the run must stop as `expect` states.
fn case(id: &str, wait: &str, replies: &str, expect: &str) -> (String, String) {
    (
        id.to_owned(),
        format!(
            "apiVersion: id.registrystack.org/formats/coordinator/fixture/v1\nkind: CoordinatorFixture\nid: {id}\nadmittedAt: '2026-10-12T09:00:00Z'\ninput: {{applicationId: 00000000-0000-4000-8000-000000000001, applicationVersion: '3', applicationDigest: '{}', email: person@example.invalid}}\nreplies:\n  submit-review:\n  - {{type: success, value: {}}}\n{replies}waits:\n  await-review: {wait}\nexpect:\n{expect}",
            digest('a'),
            accepted()
        ),
    )
}

const NOTICE: &str = "  notify:\n  - {type: success, value: {id: 00000000-0000-4000-8000-000000000020, status: queued, links: {self: /v1/messages/00000000-0000-4000-8000-000000000020, cancel: /v1/messages/00000000-0000-4000-8000-000000000020/cancel}}}\n";

/// The approved, rejected, timed-out and decided-late cases of the
/// reviewed-notice workflow.
fn scenarios() -> Vec<(String, String)> {
    let withdrawn = format!(
        "  withdraw:\n  - {{type: success, value: {{outcome: cancelled, result: {}}}}}\n",
        result("cancelled", "")
    );
    let decided_late = format!(
        "  withdraw:\n  - {{type: success, value: {{outcome: already-terminal, result: {}}}}}\n",
        result("approved", ", outcome: approved")
    );
    vec![
        case(
            "approved",
            &format!("{{type: event, value: {}}}", result("approved", ", outcome: approved")),
            NOTICE,
            "  path: [submit-review, await-review, decide, notify, notice-sent]\n  state: completed\n  outcome: {type: named, value: notice-sent}\n  output: {messageId: 00000000-0000-4000-8000-000000000020, resultId: 00000000-0000-4000-8000-000000000011}\n  workflowElapsedSeconds: 0\n",
        ),
        case(
            "rejected",
            &format!(
                "{{type: event, value: {}}}",
                result("rejected", ", outcome: missing-evidence")
            ),
            "",
            "  path: [submit-review, await-review, decide, rejected]\n  state: completed\n  outcome: {type: named, value: rejected}\n",
        ),
        case(
            "no-decision",
            "{type: timeout}",
            &withdrawn,
            "  path: [submit-review, await-review, withdraw, confirm-withdrawal, withdrawn]\n  state: completed\n  outcome: {type: named, value: withdrawn}\n  output: {resultId: 00000000-0000-4000-8000-000000000011}\n  workflowElapsedSeconds: 1209600\n",
        ),
        case(
            "decided-late",
            "{type: timeout}",
            &decided_late,
            "  path: [submit-review, await-review, withdraw, confirm-withdrawal, decided-late]\n  state: completed\n  outcome: {type: named, value: decided-late}\n  output: {status: approved, resultId: 00000000-0000-4000-8000-000000000011}\n  workflowElapsedSeconds: 1209600\n",
        ),
    ]
}

/// The JSON `test` report for the project with the replacements and cases,
/// and everything `test` prints in either format.
fn tested(
    replacements: &[(&str, &str)],
    cases: &[(String, String)],
) -> (Option<i32>, Value, String) {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), replacements);
    let fixtures_dir = root.path().join("fixtures");
    fs::create_dir_all(&fixtures_dir).unwrap();
    for (index, (id, body)) in cases.iter().enumerate() {
        fs::write(fixtures_dir.join(format!("{index:02}-{id}.yaml")), body).unwrap();
    }
    let directory = root.path().to_str().unwrap();
    let output = cli(&["--format", "json", "test", directory]);
    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)));
    let text = cli(&["test", directory]);
    let printed = [&output.stdout, &output.stderr, &text.stdout, &text.stderr]
        .iter()
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .collect();
    (output.status.code(), report, printed)
}

/// Each case's name, reached path, state and outcome, in case order.
fn reached(report: &Value) -> Vec<(String, Vec<String>, String, Value)> {
    report["fixtures"]
        .as_array()
        .unwrap_or_else(|| panic!("{report}"))
        .iter()
        .map(|case| {
            assert_eq!(case["status"], "passed", "{report}");
            (
                case["name"].as_str().unwrap().to_owned(),
                case["path"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|step| step.as_str().unwrap().to_owned())
                    .collect(),
                case["state"].as_str().unwrap().to_owned(),
                case["outcome"].clone(),
            )
        })
        .collect()
}

#[test]
fn a_scenario_states_the_review_result_each_route_receives() {
    let (code, report, _) = tested(&[], &scenarios());
    assert_eq!(code, Some(0), "{report}");
    let steps = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
    assert_eq!(
        reached(&report),
        vec![
            (
                "approved".into(),
                steps(&[
                    "submit-review",
                    "await-review",
                    "decide",
                    "notify",
                    "notice-sent"
                ]),
                "completed".into(),
                Value::from("notice-sent"),
            ),
            (
                "rejected".into(),
                steps(&["submit-review", "await-review", "decide", "rejected"]),
                "completed".into(),
                Value::from("rejected"),
            ),
            (
                "no-decision".into(),
                steps(&[
                    "submit-review",
                    "await-review",
                    "withdraw",
                    "confirm-withdrawal",
                    "withdrawn"
                ]),
                "completed".into(),
                Value::from("withdrawn"),
            ),
            (
                "decided-late".into(),
                steps(&[
                    "submit-review",
                    "await-review",
                    "withdraw",
                    "confirm-withdrawal",
                    "decided-late"
                ]),
                "completed".into(),
                Value::from("decided-late"),
            ),
        ]
    );
}

#[test]
fn a_scenario_exercises_authored_operator_cancellation_separately_from_timeout() {
    let withdrawn = format!(
        "  withdraw:\n  - {{type: success, value: {{outcome: cancelled, result: {}}}}}\n",
        result("cancelled", "")
    );
    let (code, report, _) = tested(
        &[(
            "      onTimeout: withdraw\n",
            "      onTimeout: withdraw\n      onCancel: withdraw\n",
        )],
        &[case(
            "operator-cancelled",
            "{type: cancel}",
            &withdrawn,
            "  path: [submit-review, await-review, withdraw, confirm-withdrawal, withdrawn]\n  state: completed\n  outcome: {type: named, value: withdrawn}\n  output: {resultId: 00000000-0000-4000-8000-000000000011}\n  workflowElapsedSeconds: 0\n",
        )],
    );
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(reached(&report)[0].2, "completed");
}

#[test]
fn a_scenario_operator_cancel_wins_over_a_later_service_deadline() {
    let withdrawn = format!(
        "  withdraw:\n  - {{type: success, value: {{outcome: cancelled, result: {}}}}}\n",
        result("cancelled", "")
    );
    let (code, report, _) = tested(
        &[
            (
                "      onTimeout: withdraw\n",
                "      onTimeout: withdraw\n      onCancel: withdraw\n",
            ),
            (
                "  deadlineSeconds: 2592000\n",
                "  deadlineSeconds: 2592000\n  serviceDeadlineSeconds: 60\n  onDeadline: service-expired\n",
            ),
            (
                "      next: confirm-withdrawal\n",
                "      next: cleanup-until\n    cleanup-until:\n      type: wait-until\n      waitUntil: {type: literal, value: '2026-10-12T10:00:00Z'}\n      next: confirm-withdrawal\n    service-expired:\n      type: finish\n      outcome: service-expired\n",
            ),
            ("  outcomes:\n", "  outcomes:\n    service-expired: {type: 'null'}\n"),
        ],
        &[case(
            "cancelled-before-the-service-deadline",
            "{type: cancel}",
            &withdrawn,
            "  path: [submit-review, await-review, withdraw, cleanup-until, confirm-withdrawal, withdrawn]\n  state: completed\n  outcome: {type: named, value: withdrawn}\n  output: {resultId: 00000000-0000-4000-8000-000000000011}\n  workflowElapsedSeconds: 3600\n",
        )],
    );
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(reached(&report)[0].3, Value::from("withdrawn"));
}

#[test]
fn a_scenario_cancel_without_an_authored_route_stops_as_cancelled() {
    let (code, report, _) = tested(
        &[],
        &[case(
            "ordinary-cancel",
            "{type: cancel}",
            "",
            "  path: [submit-review, await-review]\n  state: cancelled\n  outcome: {type: none}\n  workflowElapsedSeconds: 0\n",
        )],
    );
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(reached(&report)[0].2, "cancelled");
}

#[test]
fn a_timeout_without_a_timeout_route_stops_the_run_as_timed_out() {
    let withdraw = cut(
        WORKFLOW,
        "    withdraw:\n",
        "status: {type: step, step: withdraw, path: /result/status}\n          resultId: {type: step, step: withdraw, path: /result/resultId}\n",
    );
    let outcome = cut(
        WORKFLOW,
        "    withdrawn:\n      type: object",
        "        status: {type: string}\n        resultId: {type: string, format: uuid}\n",
    );
    let (code, report, _) = tested(
        &[
            ("      onTimeout: withdraw\n", ""),
            (withdraw.0, &withdraw.1),
            (outcome.0, &outcome.1),
        ],
        &[case(
            "no-decision",
            "{type: timeout}",
            "",
            "  path: [submit-review, await-review]\n  state: timed-out\n  outcome: {type: none}\n  workflowElapsedSeconds: 1209600\n",
        )],
    );
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(reached(&report)[0].2, "timed-out");
}

#[test]
fn a_timeout_the_deadline_passes_first_stops_the_run_at_the_deadline() {
    let (code, report, _) = tested(
        &[
            ("start: submit-review", "start: hold"),
            (
                "steps:\n    submit-review:\n",
                "steps:\n    hold:\n      type: wait-until\n      waitUntil: {type: literal, value: '2026-11-01T09:00:00Z'}\n      next: submit-review\n    submit-review:\n",
            ),
        ],
        &[case(
            "no-decision",
            "{type: timeout}",
            "",
            "  path: [hold, submit-review, await-review]\n  state: deadline-exceeded\n  outcome: {type: none}\n  workflowElapsedSeconds: 2592000\n",
        )],
    );
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(reached(&report)[0].2, "deadline-exceeded");
}

/// The one finding `test` reports, which `printed` never repeats a value of.
fn refused<'a>(
    report: &'a Value,
    printed: &str,
    path: &str,
    code: &str,
    hidden: &[&str],
) -> &'a Value {
    let findings = report["diagnostics"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let found = &findings[0];
    assert_eq!(found["path"], path, "{found}");
    assert_eq!(found["code"], code, "{found}");
    assert!(found["source"]["file"].as_str().unwrap().ends_with(".yaml"));
    for value in hidden {
        assert!(!printed.contains(value), "{value}: {printed}");
    }
    found
}

#[test]
fn matching_review_receipt_and_result_cannot_replace_the_submission() {
    let (id, body) = scenarios().remove(0);
    for (from, to, field) in [
        ("version: '3'", "version: 'private-revision'", "subject"),
        ("application-review", "private-office", "policy"),
        (
            "version: '1'",
            "version: 'private-policy-version'",
            "policy",
        ),
    ] {
        // The receipt and the result agree with one another. The request
        // computed from the start still names the original subject and policy.
        assert_eq!(body.matches(from).count(), 2);
        let (code, report, printed) = tested(&[], &[(id.clone(), body.replace(from, to))]);
        assert_eq!(code, Some(1));
        refused(
            &report,
            &printed,
            &format!("/replies/submit-review/0/value/{field}"),
            "coordinator.scenario.reply",
            &["private-"],
        );
    }
}

#[test]
fn a_review_timeout_still_requires_a_valid_request_in_bytes() {
    let (id, body) = scenarios().remove(2);
    let version = "ก".repeat(43);
    let body = body.replace("'3'", &format!("'{version}'"));
    let (code, report, printed) = tested(&[], &[(id, body)]);
    assert_eq!(code, Some(1));
    refused(
        &report,
        &printed,
        "/replies/submit-review",
        "coordinator.scenario.call-input",
        &[&version],
    );
}

#[test]
fn a_stated_event_outside_the_review_result_contract_is_refused_without_its_value() {
    let approved = result("approved", ", outcome: approved");
    for (event, path, hidden) in [
        (
            approved.replace("status: approved", "status: private-verdict"),
            "/waits/await-review/value/status",
            vec!["private-verdict"],
        ),
        (
            result("cancelled", ", outcome: private-reason"),
            "/waits/await-review/value",
            vec!["private-reason"],
        ),
        (
            approved.replacen(&digest('a'), &digest('d'), 1),
            "/waits/await-review/value/subject",
            vec!["dddddddd"],
        ),
        (
            approved.replace(
                "requestId: 00000000-0000-4000-8000-000000000010",
                "requestId: 00000000-0000-4000-8000-000000000099",
            ),
            "/waits/await-review/value/requestId",
            vec!["000000000099"],
        ),
    ] {
        let (code, report, printed) = tested(
            &[],
            &[case(
                "approved",
                &format!("{{type: event, value: {event}}}"),
                NOTICE,
                "  path: [submit-review, await-review, decide, notify, notice-sent]\n  state: completed\n",
            )],
        );
        assert_eq!(code, Some(1), "{report}");
        let found = refused(
            &report,
            &printed,
            path,
            "coordinator.scenario.wait-event",
            &hidden,
        );
        assert!(
            found["message"].as_str().unwrap().contains("await-review"),
            "{found}"
        );
    }
}

#[test]
fn a_wait_the_case_does_not_state_is_refused_where_its_waits_belong() {
    let (id, body) = case(
        "approved",
        "{type: timeout}",
        "",
        "  path: [submit-review, await-review]\n  state: timed-out\n",
    );
    let body = body.replace("waits:\n  await-review: {type: timeout}\n", "");
    let (code, report, printed) = tested(&[], &[(id, body)]);
    assert_eq!(code, Some(1), "{report}");
    let found = refused(&report, &printed, "", "coordinator.scenario.wait", &[]);
    assert!(found["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("waits.await-review"));
}

#[test]
fn waits_name_only_the_wait_steps_of_the_workflow() {
    let stated = |step: &str| {
        let (id, body) = case(
            "approved",
            "{type: timeout}",
            "",
            "  path: [submit-review, await-review, withdraw, confirm-withdrawal, withdrawn]\n  state: completed\n",
        );
        (
            id,
            body.replace(
                "  await-review: {type: timeout}\n",
                &format!("  {step}: {{type: timeout}}\n"),
            ),
        )
    };
    let (code, report, printed) = tested(&[], &[stated("submit-review")]);
    assert_eq!(code, Some(1), "{report}");
    let found = refused(
        &report,
        &printed,
        "/waits/submit-review",
        "coordinator.scenario.wait-step",
        &[],
    );
    assert!(
        found["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("await-review"),
        "{found}"
    );
    let (code, report, printed) = tested(&[], &[stated("await-reveiw")]);
    assert_eq!(code, Some(1), "{report}");
    refused(
        &report,
        &printed,
        "/waits/await-reveiw",
        "coordinator.scenarios.unknown-reference",
        &[],
    );
}

/// The withdrawal of the fixture, which hands an earlier answer to the wait.
const RESULT_OF: (&str, &str) = (
    "      next: confirm-withdrawal\n",
    "      next: confirm-withdrawal\n      resultOf: await-review\n",
);

/// A second wait for the same request between the timeout and the withdrawal.
fn second_wait(result_of: &str) -> (&'static str, String) {
    (
        "    decide:\n      type: choose\n",
        format!("    wait-again:\n      type: wait-for\n      completion: {{step: submit-review, name: result}}\n      timeoutSeconds: 86400\n      next: decide\n      onTimeout: withdraw\n{result_of}    decide:\n      type: choose\n"),
    )
}

#[test]
fn a_withdrawal_and_a_second_wait_name_the_wait_that_takes_the_answer() {
    let root = tempfile::tempdir().unwrap();
    let again = second_wait("      resultOf: await-review\n");
    project(
        root.path(),
        &[
            RESULT_OF,
            (
                "      onTimeout: withdraw\n",
                "      onTimeout: wait-again\n",
            ),
            (again.0, &again.1),
        ],
    );
    let directory = root.path().to_str().unwrap();
    let output = cli(&["--format", "json", "check", directory]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let output = cli(&["--format", "json", "explain", directory]);
    let explained: Value = serde_json::from_slice(&output.stdout).unwrap();
    for step in explained["steps"].as_array().unwrap() {
        let expected = ["withdraw", "wait-again"]
            .contains(&step["id"].as_str().unwrap())
            .then_some("await-review");
        assert_eq!(step.get("resultOf").and_then(Value::as_str), expected);
    }
    let definition = Definition::load(root.path()).unwrap();
    let snapshot = definition.snapshot().unwrap();
    assert_eq!(snapshot.matches("\"resultOf\":\"await-review\"").count(), 2);
    let restored = Definition::from_snapshot(&snapshot).unwrap();
    assert_eq!(restored.workflow, definition.workflow);
    assert_eq!(restored.digest, definition.digest);
}

#[test]
fn result_of_names_the_first_wait_for_the_same_request() {
    let named = |target: &str| {
        (
            RESULT_OF.0,
            format!("      next: confirm-withdrawal\n      resultOf: {target}\n"),
        )
    };
    for target in ["decide", "withdraw", "submit-review"] {
        let replacement = named(target);
        finding(
            &checked(&[(replacement.0, &replacement.1)]),
            "/workflow/steps/withdraw/resultOf",
            "coordinator.definition.result-of",
            &[target, "not an earlier wait"],
        );
    }
    // A chain would hide which wait owns the answer.
    let again = second_wait("      resultOf: await-review\n");
    let chained = named("wait-again");
    finding(
        &checked(&[
            (chained.0, &chained.1),
            (
                "      onTimeout: withdraw\n",
                "      onTimeout: wait-again\n",
            ),
            (again.0, &again.1),
        ]),
        "/workflow/steps/withdraw/resultOf",
        "coordinator.definition.result-of",
        &["wait-again", "not an earlier wait"],
    );
}

#[test]
fn only_a_withdrawal_or_a_second_wait_takes_result_of() {
    finding(
        &checked(&[(
            "      next: notice-sent\n",
            "      next: notice-sent\n      resultOf: await-review\n",
        )]),
        "/workflow/steps/notify/resultOf",
        "coordinator.definition.result-of",
        &["Only a withdrawal"],
    );
}

#[test]
fn result_of_is_refused_for_another_request() {
    finding(
        &checked(&[
            RESULT_OF,
            ("start: submit-review", "start: submit-other"),
            (
                "steps:\n    submit-review:\n",
                "steps:\n    submit-other:\n      type: call\n      operation: submit-review-request\n      input: {type: transform, transform: review-request, inputs: {input: {type: input}}}\n      next: submit-review\n    submit-review:\n",
            ),
            (OWNED_REQUEST, "request: {type: step, step: submit-other}"),
        ]),
        "/workflow/steps/withdraw/resultOf",
        "coordinator.definition.result-of",
        &["another review request"],
    );
}

#[test]
fn result_of_is_refused_where_the_request_can_already_be_answered() {
    finding(
        &checked(&[
            RESULT_OF,
            (
                "        rejected: rejected\n",
                "        rejected: withdraw\n",
            ),
        ]),
        "/workflow/steps/withdraw/resultOf",
        "coordinator.definition.result-of",
        &["withdraw", "answered or withdrawn"],
    );
}

/// Every step that settles the request counts, not only those that name the
/// wait.
#[test]
fn result_of_is_refused_after_a_step_that_settles_the_request_under_its_own_name() {
    let to_second = (
        "      onTimeout: withdraw\n",
        "      onTimeout: wait-again\n",
    );
    // The second wait keeps the answer for itself and later withdraws.
    let own = second_wait("");
    let acts_first = own
        .1
        .replacen("      next: decide\n", "      next: withdraw\n", 1);
    finding(
        &checked(&[RESULT_OF, to_second, (own.0, &acts_first)]),
        "/workflow/steps/withdraw/resultOf",
        "coordinator.definition.result-of",
        &["withdraw", "answered or withdrawn"],
    );
    // An earlier withdrawal ended the request, and the second wait would read
    // that end as the answer of the first one.
    let after = second_wait("      resultOf: await-review\n");
    let after = after.1.replacen(
        "      onTimeout: withdraw\n",
        "      onTimeout: decided-late\n",
        1,
    );
    finding(
        &checked(&[
            (own.0, &after),
            (
                "        already-terminal: decided-late\n",
                "        already-terminal: wait-again\n",
            ),
        ]),
        "/workflow/steps/wait-again/resultOf",
        "coordinator.definition.result-of",
        &["wait-again", "answered or withdrawn"],
    );
}

/// The path of a service deadline never joins the ordinary one, and an answer
/// would continue there.
#[test]
fn the_path_of_a_service_deadline_cannot_use_an_answer_to_a_withdrawal() {
    finding(
        &checked(&[
            RESULT_OF,
            (
                "      onTimeout: withdraw\n",
                "      onTimeout: not-decided\n",
            ),
            (
                "  start: submit-review\n",
                "  start: submit-review\n  serviceDeadlineSeconds: 60\n  onDeadline: withdraw\n",
            ),
        ]),
        "/workflow/onDeadline",
        "coordinator.definition.deadline",
        &["overlaps the ordinary workflow path"],
    );
}

#[test]
fn an_operator_cancel_cannot_reach_a_withdrawal_that_may_continue_the_case() {
    finding(
        &checked(&[
            RESULT_OF,
            (
                "      onTimeout: withdraw\n",
                "      onTimeout: withdraw\n      onCancel: withdraw\n",
            ),
        ]),
        "/workflow/steps/withdraw/resultOf",
        "coordinator.definition.result-of",
        &["operator's cancel"],
    );
}

/// The answer of a withdrawal that came too late, as Casework replies.
fn answered_first(result: &str) -> String {
    format!("  withdraw:\n  - {{type: success, value: {{outcome: already-terminal, result: {result}}}}}\n")
}

#[test]
fn an_answer_that_came_before_the_withdrawal_counts_like_one_in_time() {
    let approved = result("approved", ", outcome: approved");
    let own = result("cancelled", "");
    let cases = [
        case(
            "answered-first",
            "{type: timeout}",
            &format!("{}{NOTICE}", answered_first(&approved)),
            "  path: [submit-review, await-review, withdraw, decide, notify, notice-sent]\n  state: completed\n  outcome: {type: named, value: notice-sent}\n  output: {messageId: 00000000-0000-4000-8000-000000000020, resultId: 00000000-0000-4000-8000-000000000011}\n",
        ),
        case(
            "withdrawn-first",
            "{type: timeout}",
            &format!("  withdraw:\n  - {{type: success, value: {{outcome: cancelled, result: {own}}}}}\n"),
            "  path: [submit-review, await-review, withdraw, confirm-withdrawal, withdrawn]\n  state: completed\n  outcome: {type: named, value: withdrawn}\n",
        ),
        // Casework names our own withdrawal: no office answered.
        case(
            "own-withdrawal-repeated",
            "{type: timeout}",
            &answered_first(&own),
            "  path: [submit-review, await-review, withdraw, confirm-withdrawal, decided-late]\n  state: completed\n  outcome: {type: named, value: decided-late}\n",
        ),
    ];
    let (code, report, _) = tested(&[RESULT_OF], &cases);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(reached(&report).len(), 3);
}

/// A decision that came first is a decision, not a request that was closed.
#[test]
fn what_came_first_decides_what_the_ending_means() {
    let meanings = [
        ("notice-sent", "granted"),
        ("rejected", "refused"),
        ("withdrawn", "closed-without-decision"),
    ];
    let steps = meanings.map(|(end, meaning)| {
        let finish = format!("      outcome: {end}\n");
        let stated = format!("{finish}      meaning: {meaning}\n");
        (finish, stated)
    });
    let mut replacements = vec![RESULT_OF];
    replacements.extend(steps.iter().map(|(from, to)| (from.as_str(), to.as_str())));
    let root = tempfile::tempdir().unwrap();
    project(root.path(), &replacements);
    let explained = Definition::load(root.path()).unwrap().explain().unwrap();
    for (answer, extra, replies, ending) in [
        ("approved", ", outcome: approved", NOTICE, "notice-sent"),
        ("rejected", ", outcome: missing-evidence", "", "rejected"),
        ("cancelled", "", "", "withdrawn"),
    ] {
        let reply = match ending {
            "withdrawn" => format!(
                "  withdraw:\n  - {{type: success, value: {{outcome: cancelled, result: {}}}}}\n",
                result(answer, extra)
            ),
            _ => answered_first(&result(answer, extra)),
        };
        let route = match ending {
            "notice-sent" => "decide, notify, notice-sent",
            "rejected" => "decide, rejected",
            _ => "confirm-withdrawal, withdrawn",
        };
        let expect = format!("  path: [submit-review, await-review, withdraw, {route}]\n  state: completed\n  outcome: {{type: named, value: {ending}}}\n");
        let replies = format!("{reply}{replies}");
        let stated = case(answer, "{type: timeout}", &replies, &expect);
        let (code, report, _) = tested(&replacements, &[stated]);
        assert_eq!(code, Some(0), "{report}");
        let (_, path, _, _) = reached(&report).remove(0);
        let mut steps = explained["steps"].as_array().unwrap().iter();
        let last = steps.find(|step| step["id"] == *path.last().unwrap());
        let (_, meaning) = meanings.iter().find(|(end, _)| *end == ending).unwrap();
        assert_eq!(last.unwrap()["meaning"], *meaning, "{answer}");
    }
}

#[test]
fn an_answer_through_a_withdrawal_is_held_to_the_accepted_request() {
    let approved = result("approved", ", outcome: approved");
    let expect = "  path: [submit-review, await-review, withdraw, decide, notify, notice-sent]\n  state: completed\n  outcome: {type: named, value: notice-sent}\n";
    for (member, from, to) in [
        (
            "requestId",
            "requestId: 00000000-0000-4000-8000-000000000010".to_owned(),
            "requestId: 00000000-0000-4000-8000-000000000099".to_owned(),
        ),
        (
            "subject",
            "version: '3'".to_owned(),
            "version: '4'".to_owned(),
        ),
        (
            "policy",
            "version: '1'".to_owned(),
            "version: '2'".to_owned(),
        ),
        ("submissionDigest", digest('c'), digest('d')),
    ] {
        let wrong = approved.replacen(&from, &to, 1);
        assert_ne!(wrong, approved);
        let (code, _, printed) = tested(
            &[RESULT_OF],
            &[case(
                "wrong",
                "{type: timeout}",
                &format!("{}{NOTICE}", answered_first(&wrong)),
                expect,
            )],
        );
        assert_eq!(code, Some(1), "{printed}");
        assert!(
            printed.contains(&format!("/replies/withdraw/0/value/result/{member}")),
            "{member}: {printed}"
        );
    }
}

/// A run holds such a reply as an invalid response, with and without
/// `resultOf`.
#[test]
fn an_example_holds_every_withdrawal_reply_to_the_request_it_withdraws() {
    let own = result("cancelled", "");
    let expect = "  path: [submit-review, await-review, withdraw, confirm-withdrawal, withdrawn]\n  state: completed\n  outcome: {type: named, value: withdrawn}\n";
    for replacements in [vec![], vec![RESULT_OF]] {
        let printed = |result: &str, code: i32| {
            let reply = format!(
                "  withdraw:\n  - {{type: success, value: {{outcome: cancelled, result: {result}}}}}\n"
            );
            let (exit, _, printed) = tested(
                &replacements,
                &[case("reply", "{type: timeout}", &reply, expect)],
            );
            assert_eq!(exit, Some(code), "{printed}");
            printed
        };
        printed(&own, 0);
        for (member, from, to) in [
            (
                "requestId",
                "requestId: 00000000-0000-4000-8000-000000000010",
                "requestId: 00000000-0000-4000-8000-000000000099",
            ),
            ("subject", "version: '3'", "version: '4'"),
            ("policy", "version: '1'", "version: '2'"),
            (
                "submissionDigest",
                digest('c').as_str(),
                digest('d').as_str(),
            ),
            ("status", "status: cancelled", "status: superseded"),
        ] {
            let wrong = own.replacen(from, to, 1);
            assert_ne!(wrong, own);
            let printed = printed(&wrong, 1);
            assert!(
                printed.contains(&format!("/replies/withdraw/0/value/result/{member}")),
                "{member}: {printed}"
            );
        }
    }
}

/// The bindings of a drawn procedure take the same member.
#[test]
fn a_procedure_binding_names_the_wait_that_takes_the_answer() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/standalone-review");
    let root = tempfile::tempdir().unwrap();
    fs::copy(
        example.join("procedure.bpmn"),
        root.path().join("procedure.bpmn"),
    )
    .unwrap();
    let source = fs::read_to_string(example.join("workflow.yaml")).unwrap();
    let load = |step: &str| {
        let binding = format!("    {step}:\n      type: call\n");
        assert_eq!(source.matches(&binding).count(), 1);
        let edited = source.replace(
            &binding,
            &format!("{binding}      resultOf: await-result\n"),
        );
        fs::write(root.path().join("workflow.yaml"), edited).unwrap();
        Definition::load(root.path())
    };
    let snapshot = load("withdraw-timeout").unwrap().snapshot().unwrap();
    assert_eq!(snapshot.matches("\"resultOf\":\"await-result\"").count(), 1);
    let refused = load("withdraw-operator").err().expect("refused");
    assert!(
        refused.to_string().contains("operator's cancel"),
        "{refused}"
    );
}

/// The digest is part of every admitted run, so a definition that does not
/// use `resultOf` keeps it.
#[test]
fn a_definition_without_result_of_keeps_its_digest_and_snapshot() {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), &[]);
    let definition = Definition::load(root.path()).unwrap();
    let snapshot = definition.snapshot().unwrap();
    assert!(!snapshot.contains("resultOf"));
    assert_eq!(
        definition.digest,
        "sha256:023108295500bf680cbc8dda80746384f44c1f7d555994c16d97341008967884"
    );
    assert_eq!(
        registry_platform_config::sha256_uri(snapshot.as_bytes()),
        "sha256:9c012d95d331e30a2f773baa2010061caa86f0a3568c6028ac8fd0ad9c090276"
    );
    let previous = review_snapshot::with_previous_description(&definition, &snapshot, 2);
    assert_eq!(
        registry_platform_config::sha256_uri(previous.as_bytes()),
        "sha256:ddd2b06aed33373186f347dc6479b15340bdf220319591bea0c1c5e110483311"
    );
}
