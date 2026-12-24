// SPDX-License-Identifier: Apache-2.0
//! Casework keeps one request for each version of a subject and each policy.
//! A second question about the same one would return the first answer, and
//! nobody would be asked. A workflow without a correction shows this too.
use registry_coordinator::{definition::Definition, scenarios};
use serde_json::{json, Value};
use std::fs;

const FIRST: &str = "6f1d4c1e-2b7a-4c55-9a3e-1d2c3b4a5f60";
const SECOND: &str = "7f1d4c1e-2b7a-4c55-9a3e-1d2c3b4a5f61";

fn digest(letter: &str) -> String {
    format!("sha256:{}", letter.repeat(64))
}

fn literal(value: &str) -> Value {
    json!({"type": "literal", "value": value})
}

fn from_input(name: &str) -> Value {
    json!({"type": "input", "path": format!("/{name}")})
}

fn fields(fields: Value) -> Value {
    json!({"type": "fields", "fields": fields})
}

fn question(policy: Value, text: &str) -> Value {
    fields(json!({
        "policy": fields(json!({"id": policy, "version": literal("1"), "digest": literal(&digest("b"))})),
        "subject": fields(json!({
            "source": literal("applications"),
            "type": literal("application"),
            "id": from_input("application"),
            "version": from_input("version"),
            "digest": literal(&digest("a")),
        })),
        "requesterReference": from_input("application"),
        "context": fields(json!({
            "mode": literal("submitted"),
            "snapshot": fields(json!({"text": literal(text)})),
        })),
    }))
}

fn ask(input: Value, wait: &str) -> Value {
    json!({"type": "call", "operation": "ask", "input": input, "next": wait})
}

fn await_answer(step: &str, next: &str) -> Value {
    json!({"type": "wait-for", "completion": {"step": step, "name": "result"},
        "timeoutSeconds": 1_209_600, "next": next})
}

/// Two questions, one after the other. The second is asked after an approval.
fn project(first: Value, second: Value) -> Value {
    let text = json!({"type": "string", "minLength": 1, "maxLength": 64});
    json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/project/v1",
        "kind": "CoordinatorProject",
        "project": {"id": "asked-twice", "version": "1"},
        "types": {"application": {
            "type": "object", "additionalProperties": false,
            "required": ["application", "version", "firstPolicy", "secondPolicy", "route"],
            "properties": {"application": text, "version": text, "firstPolicy": text,
                "secondPolicy": text, "route": {"type": "string", "enum": ["one", "two"]}}
        }},
        "operations": {"ask": {"uses": "casework.submit-review-request/v1", "connection": "review"}},
        "workflow": {
            "input": {"typeRef": "application"},
            "deadlineSeconds": 5_184_000,
            "start": "ask-first",
            "steps": {
                "ask-first": ask(first, "await-first"),
                "await-first": await_answer("ask-first", "decide"),
                "decide": {"type": "choose",
                    "choose": {"type": "step", "step": "await-first", "path": "/status"},
                    "cases": {"approved": "ask-second", "rejected": "refused",
                        "changes-requested": "refused", "answered": "refused",
                        "cancelled": "refused", "superseded": "refused"}},
                "ask-second": ask(second, "await-second"),
                "await-second": await_answer("ask-second", "done"),
                "done": {"type": "finish", "outcome": "done"},
                "refused": {"type": "finish", "outcome": "refused"},
            },
            "outcomes": {"done": {"type": "null"}, "refused": {"type": "null"}},
        },
    })
}

fn load(project: &Value) -> registry_coordinator::Result<Definition> {
    let copy = tempfile::tempdir().unwrap();
    fs::write(copy.path().join("workflow.yaml"), project.to_string()).unwrap();
    Definition::load(copy.path())
}

#[track_caller]
fn checked(project: &Value) -> Definition {
    load(project).unwrap_or_else(|error| panic!("{error}"))
}

/// The case in which both questions are approved, with the replies that
/// Casework gives to two requests.
fn both_approved(policies: [&str; 2]) -> Value {
    let accepted = |request: &str, policy: &str| {
        json!({
            "requestId": request,
            "subject": {"source": "applications", "type": "application", "id": "application-21",
                "version": "3", "digest": digest("a")},
            "policy": {"id": policy, "version": "1", "digest": digest("b")},
            "submissionDigest": digest("c"),
        })
    };
    let approved = |request: &str, policy: &str, result: &str| {
        let mut result_value = accepted(request, policy);
        for (name, value) in [
            ("resultId", result),
            ("status", "approved"),
            ("outcome", "approved"),
            ("completedAt", "2026-10-13T09:00:00Z"),
            ("availableUntil", "2026-12-13T09:00:00Z"),
        ] {
            result_value[name] = json!(value);
        }
        result_value
    };
    let first = accepted(FIRST, policies[0]);
    let second = accepted(SECOND, policies[1]);
    json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/fixture/v1",
        "kind": "CoordinatorFixture",
        "id": "both-approved",
        "admittedAt": "2026-10-12T09:00:00Z",
        "input": {"application": "application-21", "version": "3",
            "firstPolicy": policies[0], "secondPolicy": policies[1], "route": "two"},
        "replies": {
            "ask-first": [{"type": "success", "value": first}],
            "ask-second": [{"type": "success", "value": second}],
        },
        "waits": {
            "await-first": {"type": "event", "at": "2026-10-13T09:00:00Z",
                "value": approved(FIRST, policies[0], "0b9e8d7c-6a5f-4e3d-8c2b-1a0f9e8d7c6b")},
            "await-second": {"type": "event", "at": "2026-10-14T09:00:00Z",
                "value": approved(SECOND, policies[1], "1b9e8d7c-6a5f-4e3d-8c2b-1a0f9e8d7c6c")},
        },
        "expect": {"state": "completed", "outcome": {"type": "named", "value": "done"},
            "output": null,
            "path": ["ask-first", "await-first", "decide", "ask-second", "await-second", "done"]},
    })
}

fn rehearse(definition: &Definition, case: &Value) -> registry_coordinator::Result<Value> {
    let file = tempfile::Builder::new().suffix(".yaml").tempfile().unwrap();
    fs::write(file.path(), case.to_string()).unwrap();
    let case = scenarios::load(file.path())?.cases.remove(0);
    scenarios::run(definition, &case).map(|report| serde_json::to_value(report).unwrap())
}

/// Equal bytes would bring the old approval back, and another text would fail
/// the run. Both are refused before the workflow is used.
#[test]
fn check_refuses_a_second_question_that_nobody_would_see() {
    let first = question(literal("permit-review"), "Is the place free?");
    for text in ["Is the place free?", "Is the place still free?"] {
        let twice = project(first.clone(), question(literal("permit-review"), text));
        let error = load(&twice).err().expect("the second question is refused");
        assert_eq!(
            error.code, "coordinator.definition.repeated-question",
            "{error}"
        );
        let said = error.to_string();
        for part in ["ask-second", "ask-first", "nobody would be asked"] {
            assert!(said.contains(part), "{part}: {said}");
        }
        let repair = error.suggested_action.as_deref().unwrap();
        for way in ["another review policy", "newer version", "ownWork"] {
            assert!(repair.contains(way), "{way}: {repair}");
        }
    }
    // A policy that comes from one place is one policy, whatever it is.
    let named = |text| question(from_input("firstPolicy"), text);
    assert!(load(&project(named("One?"), named("Two?"))).is_err());
}

/// Casework returns a request that was cancelled too, and never opens it again.
#[test]
fn check_refuses_to_ask_again_after_a_cancelled_question() {
    let again = |policy| {
        let first = question(literal("permit-review"), "Is the place free?");
        let mut project = project(first, question(literal(policy), "Is the place free?"));
        project["operations"]["withdraw"] =
            json!({"uses": "casework.cancel-review-request/v1", "connection": "review"});
        let steps = &mut project["workflow"]["steps"];
        steps["await-first"]["onTimeout"] = json!("withdraw");
        steps["decide"]["cases"]["approved"] = json!("done");
        steps["withdraw"] = json!({"type": "call", "operation": "withdraw", "next": "ask-second",
            "input": fields(json!({"request": {"type": "step", "step": "ask-first"},
                "reason": literal("No answer in time.")}))});
        project
    };
    let error = load(&again("permit-review")).err().expect("refused");
    assert_eq!(
        error.code, "coordinator.definition.repeated-question",
        "{error}"
    );
    checked(&again("second-review"));
}

#[test]
fn check_accepts_every_question_that_can_reach_somebody() {
    let first = question(literal("permit-review"), "Is the place free?");
    let twice = project(first.clone(), first.clone());

    let mut other_version = twice.clone();
    other_version["workflow"]["steps"]["ask-second"]["input"]["fields"]["subject"]["fields"]
        ["version"] = literal("4");
    let other_policy = project(
        first.clone(),
        question(literal("second-review"), "Is it free?"),
    );
    // Another connection can be another Casework, or another producer there.
    let mut other_connection = twice.clone();
    other_connection["operations"]["ask-other"] =
        json!({"uses": "casework.submit-review-request/v1", "connection": "other-review"});
    other_connection["workflow"]["steps"]["ask-second"]["operation"] = json!("ask-other");
    // No case can take both branches.
    let mut exclusive = twice.clone();
    let workflow = &mut exclusive["workflow"];
    workflow["start"] = json!("route");
    workflow["steps"]["route"] = json!({"type": "choose", "choose": from_input("route"),
        "cases": {"one": "ask-first", "two": "ask-second"}});
    workflow["steps"]["decide"]["cases"]["approved"] = json!("done");
    // Only a run knows which way it came, and the refusal then still holds.
    let mut on_one_route = exclusive.clone();
    on_one_route["workflow"]["steps"]["decide"]["cases"]["approved"] = json!("ask-second");
    // Only a run knows the two values.
    let unknown = project(
        question(from_input("firstPolicy"), "Is it free?"),
        question(from_input("secondPolicy"), "Is it free?"),
    );
    for accepted in [
        other_version,
        other_policy,
        other_connection,
        exclusive,
        on_one_route,
        unknown,
    ] {
        checked(&accepted);
    }
}

#[test]
fn a_case_stops_before_the_second_question_is_sent() {
    let by_input = |text| {
        project(
            question(from_input("firstPolicy"), "Is the place free?"),
            question(from_input("secondPolicy"), text),
        )
    };
    for text in ["Is the place free?", "Is the place still free?"] {
        let definition = checked(&by_input(text));
        let report = rehearse(
            &definition,
            &both_approved(["permit-review", "second-review"]),
        );
        assert_eq!(report.unwrap()["outcome"], "done");
        let error = rehearse(
            &definition,
            &both_approved(["permit-review", "permit-review"]),
        )
        .expect_err("nobody would see the second question");
        assert_eq!(error.code, "scenario.call-input", "{error}");
        assert_eq!(error.field.as_deref(), Some("/replies/ask-second"));
        assert!(error.to_string().contains("nobody would be asked"));
    }

    // The way that passes both questions stops too, in a workflow that check
    // accepts because another way passes only one of them.
    let same = question(literal("permit-review"), "Is the place free?");
    let mut on_one_route = project(same.clone(), same);
    let workflow = &mut on_one_route["workflow"];
    workflow["start"] = json!("route");
    workflow["steps"]["route"] = json!({"type": "choose", "choose": from_input("route"),
        "cases": {"one": "ask-second", "two": "ask-first"}});
    let mut case = both_approved(["permit-review", "permit-review"]);
    let path = case["expect"]["path"].as_array_mut().unwrap();
    path.insert(0, json!("route"));
    let error = rehearse(&checked(&on_one_route), &case).unwrap_err();
    assert_eq!(error.code, "scenario.call-input", "{error}");
}

/// A run that was admitted earlier keeps its definition. A new version of the
/// program must still restore it, and only the question itself is refused.
#[test]
fn a_saved_definition_with_a_repeated_question_is_still_restored() {
    let definition = checked(&project(
        question(literal("permit-review"), "Is the place free?"),
        question(literal("second-review"), "Is the place free?"),
    ));
    let mut saved: Value = serde_json::from_str(&definition.snapshot().unwrap()).unwrap();
    let steps = &mut saved["workflow"]["steps"];
    steps["ask-second"]["input"] = steps["ask-first"]["input"].clone();
    let restored = Definition::from_snapshot(&saved.to_string()).unwrap();
    let error = rehearse(
        &restored,
        &both_approved(["permit-review", "permit-review"]),
    )
    .unwrap_err();
    assert_eq!(error.code, "scenario.call-input", "{error}");
}
