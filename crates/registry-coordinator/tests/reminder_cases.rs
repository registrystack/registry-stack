// SPDX-License-Identifier: Apache-2.0
//! Offline observations of a review and its independent reminder.
use registry_coordinator::{definition::Definition, scenarios};
use registry_platform_yaml::Reader;
use serde_json::{json, Value};
use std::{fs, path::PathBuf};

const DAY: u32 = 86_400;

fn project() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/revise-application")
}

fn fixture(name: &str) -> Value {
    let bytes = fs::read(project().join(format!("fixtures/{name}.yaml"))).unwrap();
    Reader::new("fixture.yaml")
        .scan(&bytes)
        .unwrap()
        .unwrap()
        .to_json_value()
}

fn review() -> Definition {
    let source = Definition::load(&project()).unwrap();
    let mut snapshot: Value = serde_json::from_str(&source.snapshot().unwrap()).unwrap();
    let workflow = &mut snapshot["workflow"];
    workflow["completionCutoffs"] = json!(["await-review"]);
    workflow["reminders"] = json!({"await-review":{
        "afterSeconds":7 * DAY,
        "call":workflow["steps"]["notify"]["call"],
        "input":{"type":"literal","value":{
            "senderProfile":"transactional","to":{"email":"permits@example.invalid"},
            "template":{"id":"pending-review","version":"1"},"locale":"en","data":{}
        }}
    }});
    workflow["followUp"]["review-timed-out"] =
        json!({"office":"permits","work":"Check the original review"});
    workflow["deadlineFollowUp"] = json!({"office":"operations","work":"Check outstanding work"});
    Definition::from_snapshot(&snapshot.to_string()).unwrap()
}

fn run(definition: &Definition, doc: &Value) -> registry_coordinator::Result<Value> {
    let cases = scenarios::decode(&doc.to_string(), "fixture.yaml")?;
    let report = scenarios::run(definition, &cases.cases[0])?;
    Ok(json!(report))
}

fn reminder(visit: u32, day: u32, status: &str) -> Value {
    json!({"step":"await-review","visit":visit,"elapsedSeconds":day * DAY,"status":status})
}

#[test]
fn fixture_can_check_for_no_reminders() {
    let mut doc = fixture("declined");
    doc["expect"]["reminders"] = json!([]);
    run(&Definition::load(&project()).unwrap(), &doc).unwrap();
}

#[test]
fn a_settled_review_or_an_unavailable_source_suppresses_the_reminder() {
    let definition = review();
    for (day, outage, elapsed) in [(6, false, 6), (7, false, 7), (10, true, 15)] {
        let mut doc = fixture("declined");
        doc["waits"]["await-review"]["value"]["completedAt"] =
            json!(format!("2026-12-{:02}T09:00:00Z", 1 + day));
        if outage {
            doc["waits"]["await-review"]["finalReadAt"] = json!("2026-12-16T09:00:00Z");
        }
        doc["expect"]["reminders"] = json!([]);
        doc["expect"]["workflowElapsedSeconds"] = json!(elapsed * DAY);
        let report = run(&definition, &doc).unwrap();
        assert!(report["callAttempts"]["await-review"].is_null());
        assert!(report["followUp"].is_null());
    }
}

#[test]
fn each_reminder_reply_leaves_the_same_review_and_cutoff_in_force() {
    let definition = review();
    for (reply, status) in [
        (
            fixture("correct-twice")["replies"]["notify"][0].clone(),
            "accepted",
        ),
        (
            json!({"type":"refused","code":"product-forbidden"}),
            "refused",
        ),
        (
            json!({"type":"uncertain","code":"transport-uncertain"}),
            "uncertain",
        ),
        (
            json!({"type":"retryable","code":"credential-unavailable"}),
            "retryable",
        ),
    ] {
        let mut doc = fixture("declined");
        doc["waits"]["await-review"]["value"]["completedAt"] = json!("2026-12-15T09:00:00Z");
        doc["replies"]["await-review"] = json!([reply]);
        doc["expect"]["reminders"] = json!([reminder(1, 7, status)]);
        doc["expect"]["workflowElapsedSeconds"] = json!(14 * DAY);
        let report = run(&definition, &doc).unwrap();
        assert_eq!(report["callAttempts"]["await-review"], 1);
        assert_eq!(report["callAttempts"]["request-review"], 1);
        assert_eq!(report["reminders"], doc["expect"]["reminders"]);
        assert!(report["followUp"].is_null());
    }
}

#[test]
fn the_pending_read_that_prompts_a_notice_sets_the_floor_for_the_final_read() {
    let (source, mut case) = example_case("permit-decision", "review-times-out");
    let mut snapshot: Value = serde_json::from_str(&source.snapshot().unwrap()).unwrap();
    let workflow = &mut snapshot["workflow"];
    workflow["deadlineFollowUp"]["office"] = json!("intake");
    workflow["steps"]["await-review"]["timeoutSeconds"] = json!(610);
    workflow["reminders"]["await-review"]["afterSeconds"] = json!(600);
    case["expect"]["reminders"][0]["elapsedSeconds"] = json!(600);
    for (limit, expected_office) in [(620, "intake"), (630, "intake"), (631, "permits")] {
        snapshot["workflow"]["deadline"] = json!(format!("{limit}s"));
        let definition = Definition::from_snapshot(&snapshot.to_string()).unwrap();
        let mut doc = case.clone();
        doc["expect"]["workflowElapsedSeconds"] = json!(limit.min(630));
        doc["expect"]["followUp"] = json!(expected_office);
        if limit <= 630 {
            doc["expect"]["path"].as_array_mut().unwrap().pop();
            doc["expect"]["outcome"] = json!({"type":"none"});
            doc["expect"]["state"] = json!("deadline-exceeded");
        }
        let report = run(&definition, &doc).unwrap();
        assert_eq!(report["callAttempts"]["await-review"], 1);
        assert_eq!(report["followUp"], expected_office);
    }
}

#[test]
fn a_notice_depends_on_a_fresh_pending_observation_after_the_opening_read() {
    let (source, mut case) = example_case("permit-decision", "review-times-out");
    let mut snapshot: Value = serde_json::from_str(&source.snapshot().unwrap()).unwrap();
    let workflow = &mut snapshot["workflow"];
    workflow["deadlineFollowUp"]["office"] = json!("intake");
    workflow["deadline"] = json!("50s");
    workflow["steps"]["await-review"]["timeoutSeconds"] = json!(40);
    workflow["reminders"]["await-review"]["afterSeconds"] = json!(10);
    let definition = Definition::from_snapshot(&snapshot.to_string()).unwrap();
    let mut expires = case.clone();
    let expected = &mut expires["expect"];
    expected["path"].as_array_mut().unwrap().pop();
    expected["outcome"] = json!({"type":"none"});
    expected["state"] = json!("deadline-exceeded");
    expected["followUp"] = json!("intake");
    expected["reminders"][0]["elapsedSeconds"] = json!(30);
    expected["workflowElapsedSeconds"] = json!(50);
    assert_eq!(run(&definition, &expires).unwrap()["followUp"], "intake");

    snapshot["workflow"]["steps"]["await-review"]["timeoutSeconds"] = json!(20);
    let definition = Definition::from_snapshot(&snapshot.to_string()).unwrap();
    case["replies"]
        .as_object_mut()
        .unwrap()
        .remove("await-review");
    case["expect"]["reminders"] = json!([]);
    case["expect"]["workflowElapsedSeconds"] = json!(30);
    assert_eq!(run(&definition, &case).unwrap()["followUp"], "permits");
}

#[test]
fn timeout_and_outer_limit_select_their_own_offices() {
    let definition = review();
    let mut doc = fixture("no-answer");
    doc["replies"]["await-review"] = json!([{"type":"uncertain","code":"transport-uncertain"}]);
    doc["expect"]["reminders"] = json!([reminder(1, 7, "uncertain")]);
    doc["expect"]["followUp"] = json!("permits");
    doc["expect"]["workflowElapsedSeconds"] = json!(14 * DAY);
    assert_eq!(run(&definition, &doc).unwrap()["followUp"], "permits");

    doc["waits"] = fixture("declined")["waits"].clone();
    doc["waits"]["await-review"]["finalReadAt"] = json!("2026-12-31T09:00:00Z");
    doc["replies"]
        .as_object_mut()
        .unwrap()
        .remove("await-review");
    doc["expect"] = json!({
        "path":["read-application","request-review","await-review"],
        "state":"deadline-exceeded","outcome":{"type":"none"},
        "workflowElapsedSeconds":30 * DAY,"reminders":[],"followUp":"operations"
    });
    assert_eq!(run(&definition, &doc).unwrap()["followUp"], "operations");
    doc["expect"]["followUp"] = json!("permits");
    assert_eq!(
        run(&definition, &doc).unwrap_err().field.as_deref(),
        Some("/expect/followUp")
    );
}

#[test]
fn reminders_count_visits_and_start_at_wait_entry() {
    let definition = review();
    let mut doc = fixture("correct-twice");
    let values = &mut doc["waits"]["await-review"]["values"];
    values[1]["completedAt"] = json!("2026-12-11T09:00:00Z");
    values[2]["completedAt"] = json!("2026-12-21T09:00:00Z");
    doc["replies"]["read-application"][2]["value"]["data"]["domainData"]["submittedAt"] =
        json!("2026-12-11T09:00:00Z");
    doc["expect"]["reminders"] = json!([reminder(2, 8, "refused"), reminder(3, 17, "uncertain")]);
    doc["replies"]["await-review"] = json!([
        {"type":"refused","code":"product-forbidden"},
        {"type":"uncertain","code":"transport-uncertain"}
    ]);
    let report = run(&definition, &doc).unwrap();
    assert_eq!(report["callAttempts"]["await-review"], 2);
    assert_eq!(report["callAttempts"]["request-review"], 3);
    doc["expect"]["reminders"][0]["elapsedSeconds"] = json!(7 * DAY);
    assert_eq!(
        run(&definition, &doc).unwrap_err().field.as_deref(),
        Some("/expect/reminders/0/elapsedSeconds")
    );
}

#[test]
fn a_due_reminder_requires_a_checked_reply() {
    let definition = review();
    let mut doc = fixture("no-answer");
    let missing = run(&definition, &doc).unwrap_err();
    assert_eq!(missing.code, "scenario.reminder-reply");
    assert_eq!(missing.field.as_deref(), Some("/replies"));
    doc["replies"]["await-review"] = json!([{"type":"success","value":{}}]);
    let problem = run(&definition, &doc).unwrap_err();
    assert!(problem
        .field
        .unwrap()
        .starts_with("/replies/await-review/0/value"));
}

#[test]
fn cli_identifies_a_reminder_expectation_for_an_unbound_step() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("declined.yaml");
    let mut doc = fixture("declined");
    doc["expect"]["reminders"] = json!([reminder(1, 7, "accepted")]);
    doc["expect"]["reminders"][0]["step"] = json!("request-review");
    fs::write(&path, doc.to_string()).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "test"])
        .arg(project())
        .arg("--fixtures")
        .arg(path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["path"], "/expect/reminders/0/step",
        "{report}"
    );
    assert_eq!(
        report["diagnostics"][0]["code"],
        "coordinator.scenarios.unknown-reference"
    );
    assert!(!report.to_string().contains("sha256:"));
}

#[test]
fn a_reminder_due_at_the_run_limit_is_suppressed_without_losing_earlier_submissions() {
    let mut doc = fixture("correct-twice");
    let values = &mut doc["waits"]["await-review"]["values"];
    for (index, day) in [11, 24, 31].into_iter().enumerate() {
        values[index]["completedAt"] = json!(format!("2026-12-{day}T09:00:00Z"));
    }
    for (index, day) in [(1, 11), (2, 24)] {
        doc["replies"]["read-application"][index]["value"]["data"]["domainData"]["submittedAt"] =
            json!(format!("2026-12-{day}T09:00:00Z"));
    }
    doc["replies"]["await-review"] = json!([
        {"type":"uncertain","code":"transport-uncertain"},
        {"type":"refused","code":"product-forbidden"}
    ]);
    doc["expect"]["path"].as_array_mut().unwrap().truncate(11);
    doc["expect"]["messages"] = json!([]);
    doc["expect"]["outcome"] = json!({"type":"none"});
    doc["expect"]["state"] = json!("deadline-exceeded");
    doc["expect"]["workflowElapsedSeconds"] = json!(30 * DAY);
    doc["expect"]["followUp"] = json!("operations");
    doc["expect"]["reminders"] = json!([reminder(1, 7, "uncertain"), reminder(2, 17, "refused")]);
    let report = run(&review(), &doc).unwrap();
    assert_eq!(report["callAttempts"]["await-review"], 2);
    assert!(report["callAttempts"]["notify"].is_null());

    // Even an unused sample must describe its own visit.
    let values = &mut doc["waits"]["await-review"]["values"];
    values[2]["requestId"] = values[0]["requestId"].clone();
    let stale = run(&review(), &doc).unwrap_err();
    assert_eq!(
        stale.field.as_deref(),
        Some("/waits/await-review/values/2/requestId")
    );
}

fn example_case(project_name: &str, case: &str) -> (Definition, Value) {
    let root = project().with_file_name(project_name);
    let bytes = fs::read(root.join(format!("fixtures/{case}.yaml"))).unwrap();
    let case = Reader::new("fixture.yaml")
        .scan(&bytes)
        .unwrap()
        .unwrap()
        .to_json_value();
    (Definition::load(&root).unwrap(), case)
}

#[test]
fn a_poll_cannot_use_the_same_opening_read_for_two_waits() {
    let (definition, _) = example_case("external-job", "complete-after-pending");
    let mut snapshot: Value = serde_json::from_str(&definition.snapshot().unwrap()).unwrap();
    let steps = &mut snapshot["workflow"]["steps"];
    steps["second-wait"] = steps["await-terminal"].clone();
    steps["await-terminal"]["next"] = json!("second-wait");
    let problem = Definition::from_snapshot(&snapshot.to_string())
        .err()
        .expect("the opener has one wait");
    assert_eq!(problem.code, "definition.wait");
}

#[test]
fn a_poll_retries_the_opening_read_before_consuming_observations() {
    let (definition, mut doc) = example_case("external-job", "complete-after-pending");
    doc["replies"]["read"] = json!([{"type":"retryable","code":"credential-unavailable"}]);
    doc["recovery"] = json!({"read":"retry-same"});
    doc["expect"]["reads"] = json!([{"step":"read","connection":"jobs",
        "input":{"path":"jobs/status","query":{"id":"job-001"}}}]);
    doc["expect"]["workflowElapsedSeconds"] = json!(30);
    // The first successful read opens the wait. Subsequent polls reuse it.
    assert_eq!(run(&definition, &doc).unwrap()["callAttempts"]["read"], 2);

    let pending = doc["waits"]["await-terminal"]["responses"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    doc["expect"]["workflowElapsedSeconds"] = json!(0);
    assert_eq!(run(&definition, &doc).unwrap()["callAttempts"]["read"], 2);

    doc["replies"]["read"]
        .as_array_mut()
        .unwrap()
        .push(json!({"type":"success","value":pending}));
    let problem = run(&definition, &doc).unwrap_err();
    assert_eq!(problem.code, "scenario.wait-observation");
    assert_eq!(problem.field.as_deref(), Some("/replies/read/1"));
}

#[test]
fn a_poll_without_recovery_stops_at_a_retryable_opening_read() {
    let (definition, mut doc) = example_case("external-job", "complete-after-pending");
    doc["replies"]["read"] = json!([{"type":"retryable","code":"credential-unavailable"}]);
    doc["expect"] = json!({"path":["read"],"state":"retryable","workflowElapsedSeconds":0});
    let problem = run(&definition, &doc).unwrap_err();
    assert_eq!(problem.code, "scenario.wait-observation");
    assert_eq!(
        problem.field.as_deref(),
        Some("/waits/await-terminal/responses/0")
    );
    doc["waits"] = json!({});
    assert_eq!(run(&definition, &doc).unwrap()["callAttempts"]["read"], 1);
}

#[test]
fn ordinary_polls_stop_when_the_service_deadline_is_due() {
    let (source, mut doc) = example_case("external-job", "complete-after-pending");
    let mut snapshot: Value = serde_json::from_str(&source.snapshot().unwrap()).unwrap();
    snapshot["workflow"]["serviceDeadline"] = json!({"seconds":30,"next":"deadline"});
    snapshot["workflow"]["steps"]["deadline"] =
        snapshot["workflow"]["steps"]["stopped-waiting"].clone();
    let definition = Definition::from_snapshot(&snapshot.to_string()).unwrap();
    doc["expect"] = json!({"path":["read","await-terminal","deadline"],"state":"completed",
        "outcome":{"type":"named","value":"job-wait-expired"},"workflowElapsedSeconds":30});
    assert_eq!(
        run(&definition, &doc).unwrap_err().field.as_deref(),
        Some("/waits/await-terminal/responses/1")
    );
    doc["waits"]["await-terminal"]["responses"]
        .as_array_mut()
        .unwrap()
        .pop();
    run(&definition, &doc).unwrap();
}

#[test]
fn a_poll_can_be_cancelled_only_while_the_last_observation_is_pending() {
    let (definition, mut doc) = example_case("external-job", "complete-after-pending");
    let pending = doc["waits"]["await-terminal"]["responses"][0].clone();
    let settled = doc["waits"]["await-terminal"]["responses"][1].clone();
    doc["waits"]["await-terminal"] = json!({"type":"cancel","responses":[pending, pending]});
    doc["expect"] =
        json!({"path":["read","await-terminal"],"state":"cancelled","workflowElapsedSeconds":30});
    run(&definition, &doc).unwrap();

    let mut snapshot: Value = serde_json::from_str(&definition.snapshot().unwrap()).unwrap();
    snapshot["workflow"]["steps"]["await-terminal"]["onCancel"] = json!("withdrawn");
    snapshot["workflow"]["steps"]["withdrawn"] =
        snapshot["workflow"]["steps"]["stopped-waiting"].clone();
    let routed = Definition::from_snapshot(&snapshot.to_string()).unwrap();
    doc["expect"] = json!({"path":["read","await-terminal","withdrawn"],"state":"completed",
        "outcome":{"type":"named","value":"job-wait-expired"},"workflowElapsedSeconds":30});
    run(&routed, &doc).unwrap();

    doc["waits"]["await-terminal"]["responses"][1] = settled;
    let error = run(&routed, &doc).unwrap_err();
    assert_eq!(error.code, "scenario.wait-observation");
    assert_eq!(
        error.field.as_deref(),
        Some("/waits/await-terminal/responses/1")
    );
    doc["waits"]["await-terminal"] = json!({"type":"cancel"});
    assert_eq!(
        run(&routed, &doc).unwrap_err().code,
        "scenario.wait-observation"
    );
}

#[test]
fn external_job_expires_before_another_poll_at_the_timeout() {
    let (definition, mut doc) = example_case("external-job", "complete-after-pending");
    let responses = &mut doc["waits"]["await-terminal"]["responses"];
    let settled = responses[1].clone();
    // The poll at 570s is pending. The next one would be at timeout.
    *responses = json!(vec![responses[0].clone(); 20]);
    doc["expect"] = json!({"path":["read","await-terminal","stopped-waiting"],"state":"completed",
        "outcome":{"type":"named","value":"job-wait-expired"},"workflowElapsedSeconds":600});
    run(&definition, &doc).unwrap();
    doc["waits"]["await-terminal"]["responses"]
        .as_array_mut()
        .unwrap()
        .push(settled);
    assert_eq!(
        run(&definition, &doc).unwrap_err().field.as_deref(),
        Some("/waits/await-terminal/responses/20")
    );
    doc["waits"]["await-terminal"]["finalReadAt"] = json!("2026-10-14T00:10:00Z");
    let problem = run(&definition, &doc).unwrap_err();
    assert_eq!(
        problem.field.as_deref(),
        Some("/waits/await-terminal/finalReadAt")
    );
}

#[test]
fn the_last_report_poll_requires_a_real_observation_and_can_still_settle() {
    let (definition, mut doc) = example_case("school-transport", "pending");
    let (_, conditional) = example_case("school-transport", "conditional");
    let settled = conditional["waits"]["await-assessment"]["responses"][1].clone();
    let pending = doc["waits"]["await-assessment"]["responses"]
        .as_array_mut()
        .unwrap()
        .pop()
        .unwrap();
    let problem = run(&definition, &doc).unwrap_err();
    assert_eq!(
        problem.field.as_deref(),
        Some("/waits/await-assessment/responses")
    );
    doc["waits"]["await-assessment"]["responses"]
        .as_array_mut()
        .unwrap()
        .push(pending);
    run(&definition, &doc).unwrap();
    doc["waits"]["await-assessment"]["responses"]
        .as_array_mut()
        .unwrap()
        .push(settled.clone());
    assert_eq!(
        run(&definition, &doc).unwrap_err().field.as_deref(),
        Some("/waits/await-assessment/responses/5")
    );
    let responses = doc["waits"]["await-assessment"]["responses"]
        .as_array_mut()
        .unwrap();
    responses.pop();
    responses[4] = settled;
    doc["expect"] = conditional["expect"].clone();
    doc["expect"]["workflowElapsedSeconds"] = json!(DAY);
    run(&definition, &doc).unwrap();
}

#[test]
fn delayed_final_observation_counts_until_the_hard_run_limit() {
    let (definition, mut doc) = example_case("school-transport", "conditional");
    doc["waits"]["await-assessment"]["finalReadAt"] = json!("2026-10-14T23:59:59Z");
    assert_eq!(
        run(&definition, &doc).unwrap_err().field.as_deref(),
        Some("/waits/await-assessment/finalReadAt")
    );
    doc["waits"]["await-assessment"]["finalReadAt"] = json!("2026-10-15T01:00:00Z");
    doc["expect"]["workflowElapsedSeconds"] = json!(DAY + 3600);
    run(&definition, &doc).unwrap();
    doc["waits"]["await-assessment"]["finalReadAt"] = json!("2026-10-19T00:00:00Z");
    doc["expect"] = json!({"path":["read-selection","selection-state","read-assessment","await-assessment"],"state":"deadline-exceeded",
        "outcome":{"type":"none"},"workflowElapsedSeconds":5 * DAY,"followUp":"transport"});
    // The deadline prevents the final read starting. No reply can be consumed.
    assert_eq!(
        run(&definition, &doc).unwrap_err().field.as_deref(),
        Some("/waits/await-assessment/responses/1")
    );
    doc["waits"]["await-assessment"]["responses"][1] = json!({"bogus":true});
    assert_eq!(
        run(&definition, &doc).unwrap_err().field.as_deref(),
        Some("/waits/await-assessment/responses/1")
    );
}

#[test]
fn report_examples_require_the_source_response_even_when_the_finding_matches() {
    for (name, case, step, finding) in [
        (
            "seed-certification",
            "certified",
            "await-laboratory",
            "satisfactory",
        ),
        (
            "school-transport",
            "conditional",
            "await-assessment",
            "conditional",
        ),
    ] {
        let root = project().with_file_name(name);
        let definition = Definition::load(&root).unwrap();
        let mut scenario = scenarios::load(&root.join(format!("fixtures/{case}.yaml")))
            .unwrap()
            .cases
            .remove(0);
        scenarios::run(&definition, &scenario).unwrap();
        let value = json!({"state":"complete","result":{"finding":finding}});
        for wait in [
            scenarios::Wait::Event {
                value: value.clone(),
            },
            scenarios::Wait::Timed {
                at: Some(scenario.admitted_at + chrono::Duration::hours(6)),
                final_read_at: None,
                value,
            },
            scenarios::Wait::Timeout,
        ] {
            scenario.waits.insert(step.into(), wait);
            scenario.expect.elapsed_seconds = None;
            let error = scenarios::run(&definition, &scenario)
                .err()
                .expect("the report must be observed");
            assert!(error.code.ends_with("wait-observation"), "{name}: {error}");
            assert_eq!(
                error.field.as_deref().unwrap(),
                format!("/waits/{step}/type")
            );
        }
    }
}

#[test]
fn report_timeout_requires_pending_at_the_last_read() {
    let root = project().with_file_name("school-transport");
    let definition = Definition::load(&root).unwrap();
    let mut doc = scenarios::load(&root.join("fixtures/pending.yaml")).unwrap();
    let scenario = &mut doc.cases[0];
    scenarios::run(&definition, scenario).unwrap();
    scenario
        .waits
        .insert("await-assessment".into(), scenarios::Wait::Timeout);
    let error = scenarios::run(&definition, scenario)
        .err()
        .expect("a timeout cannot stand in for the last read");
    assert_eq!(error.field.as_deref(), Some("/waits/await-assessment/type"));
    scenario.waits.clear();
    let missing = scenarios::run(&definition, scenario)
        .err()
        .expect("a missing wait must request observations");
    let action = missing.suggested_action.unwrap();
    assert!(action.contains("type: observations"));
    assert!(!action.contains("type: timeout"));
}

#[test]
fn evidence_is_usable_only_at_or_after_verification_and_before_expiry() {
    let root = project().with_file_name("household-membership");
    let definition = Definition::load(&root).unwrap();
    for name in ["member", "nonmember"] {
        let bytes = fs::read(root.join(format!("fixtures/{name}.yaml"))).unwrap();
        let mut doc = Reader::new("fixture.yaml")
            .scan(&bytes)
            .unwrap()
            .unwrap()
            .to_json_value();
        doc["expect"]["workflowElapsedSeconds"] = json!(1);
        run(&definition, &doc).unwrap();
        for expires in ["2026-10-13T23:59:59Z", "2026-10-14T00:00:01Z"] {
            doc["replies"]["check"][0]["value"]["usableUntil"] = json!(expires);
            let problem = run(&definition, &doc).unwrap_err();
            assert_eq!(
                problem.field.as_deref(),
                Some("/replies/check/0/value/usableUntil")
            );
            assert!(!problem.message.contains("00000000-"));
        }
        // A receipt verified earlier cannot turn the clock back to before admission.
        doc["replies"]["check"][0]["value"]["verifiedAt"] = json!("2026-10-13T23:59:59Z");
        doc["replies"]["check"][0]["value"]["usableUntil"] = json!("2026-10-14T00:00:00Z");
        let problem = run(&definition, &doc).unwrap_err();
        assert_eq!(
            problem.field.as_deref(),
            Some("/replies/check/0/value/usableUntil")
        );
        doc["replies"]["check"][0]["value"]["verifiedAt"] = json!("2026-10-14T01:00:00Z");
        doc["replies"]["check"][0]["value"]["usableUntil"] = json!("2026-10-14T01:00:30Z");
        doc["expect"] = json!({"path":["check"],"state":"deadline-exceeded","outcome":{"type":"none"},"workflowElapsedSeconds":3600});
        run(&definition, &doc).unwrap();
    }
}

#[test]
fn a_report_timeout_between_polls_cannot_move_the_final_read_forward() {
    let (source, mut doc) = example_case("school-transport", "pending");
    let mut snapshot: Value = serde_json::from_str(&source.snapshot().unwrap()).unwrap();
    snapshot["workflow"]["steps"]["await-assessment"]["timeoutSeconds"] = json!(23 * 3600);
    let definition = Definition::from_snapshot(&snapshot.to_string()).unwrap();
    // After reads at 0, 6, 12 and 18 hours, the earliest final read is hour 24.
    run(&definition, &doc).unwrap();
    doc["waits"]["await-assessment"]["finalReadAt"] = json!("2026-10-14T23:59:59Z");
    assert_eq!(
        run(&definition, &doc).unwrap_err().field.as_deref(),
        Some("/waits/await-assessment/finalReadAt")
    );
    doc["waits"]["await-assessment"]["finalReadAt"] = json!("2026-10-15T00:00:00Z");
    run(&definition, &doc).unwrap();
    doc["waits"]["await-assessment"]
        .as_object_mut()
        .unwrap()
        .remove("finalReadAt");
    snapshot["workflow"]["deadline"] = json!("86400s");
    let limited = Definition::from_snapshot(&snapshot.to_string()).unwrap();
    doc["expect"] = json!({"path":["read-selection","selection-state","read-assessment","await-assessment"],"state":"deadline-exceeded",
        "outcome":{"type":"none"},"workflowElapsedSeconds":DAY,"followUp":"transport"});
    doc["waits"]["await-assessment"]["responses"][4]["body"]["state"] = json!("conditional");
    assert_eq!(
        run(&limited, &doc).unwrap_err().field.as_deref(),
        Some("/waits/await-assessment/responses/4")
    );
    doc["waits"]["await-assessment"]["responses"]
        .as_array_mut()
        .unwrap()
        .pop();
    run(&limited, &doc).unwrap();
}

#[test]
fn the_run_limit_prevents_a_read_but_cannot_validate_an_unrelated_decision() {
    let (definition, mut doc) = example_case("permit-decision", "run-deadline");
    // The final observation would be at the whole-run deadline. No receipt
    // is consumed, even if that receipt has expired by then.
    doc["waits"]["await-review"]["value"]["availableUntil"] = json!("2026-12-03T09:00:00Z");
    let report = run(&definition, &doc).unwrap();
    assert_eq!(report["state"], "deadline-exceeded");
    assert_eq!(report["followUp"], "permits");
    assert!(report["callAttempts"]["approve"].is_null());
    for (key, wrong) in [
        ("policy", "different-policy"),
        ("subject", "another-application"),
    ] {
        let mut other = doc.clone();
        other["waits"]["await-review"]["value"][key]["id"] = json!(wrong);
        let error = run(&definition, &other).unwrap_err();
        assert_eq!(
            error.field.as_deref(),
            Some(format!("/waits/await-review/value/{key}").as_str())
        );
        assert!(!error.message.contains(wrong));
    }
}

#[test]
fn a_casework_result_must_still_be_retained_at_the_authoritative_read() {
    let (definition, mut doc) = example_case("permit-decision", "approved-assessed-and-recorded");
    for (field, read_at, expired) in [
        ("at", "2026-12-03T08:59:59Z", false),
        ("at", "2026-12-03T09:00:00Z", true),
        ("finalReadAt", "2026-12-16T09:00:00Z", true),
    ] {
        let wait = &mut doc["waits"]["await-review"];
        wait["value"]["availableUntil"] = json!("2026-12-03T09:00:00Z");
        wait[field] = json!(read_at);
        let result = run(&definition, &doc);
        if expired {
            let problem = result.unwrap_err();
            assert_eq!(
                problem.field.as_deref(),
                Some("/waits/await-review/value/availableUntil")
            );
            assert!(problem.message.contains("expired"));
            assert!(!problem.message.contains("00000000-"));
        } else {
            result.unwrap();
        }
    }
}
