// SPDX-License-Identifier: Apache-2.0
//! Check and rehearse a correction that repeats the steps before the review.
use registry_coordinator::{definition::Definition, scenarios};
use serde_json::{json, Value};
use std::{fs, path::PathBuf, process::Command};

fn project() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/repeat-checks")
}

fn read(name: &str) -> String {
    fs::read_to_string(project().join(name)).unwrap()
}

fn replace(source: &str, changes: &[(&str, &str)]) -> String {
    let mut source = source.to_owned();
    for (from, to) in changes {
        assert_eq!(source.matches(from).count(), 1, "{from:?}");
        source = source.replace(from, to);
    }
    source
}

fn load(yaml: &str, xml: &str) -> registry_coordinator::Result<Definition> {
    load_with(yaml, xml, &read("functions.rhai"))
}

fn load_with(yaml: &str, xml: &str, functions: &str) -> registry_coordinator::Result<Definition> {
    let copy = tempfile::tempdir().unwrap();
    fs::write(copy.path().join("functions.rhai"), functions).unwrap();
    fs::write(copy.path().join("workflow.yaml"), yaml).unwrap();
    fs::write(copy.path().join("procedure.bpmn"), xml).unwrap();
    Definition::load(copy.path())
}

fn case(name: &str) -> Value {
    registry_platform_yaml::Reader::new("case.yaml")
        .scan(read(&format!("fixtures/{name}.yaml")).as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value()
}

fn rehearse(case: &Value) -> registry_coordinator::Result<Value> {
    rehearse_in(&Definition::load(&project())?, case)
}

fn rehearse_in(definition: &Definition, case: &Value) -> registry_coordinator::Result<Value> {
    let file = tempfile::Builder::new().suffix(".yaml").tempfile().unwrap();
    fs::write(file.path(), case.to_string()).unwrap();
    let case = scenarios::load(file.path())?.cases.remove(0);
    scenarios::run(definition, &case).map(|report| serde_json::to_value(report).unwrap())
}

const REPEATED: &str = "corrected-after-two-questions";
const OVERDUE: &str = "overdue-correction-asks-the-office";

#[test]
fn the_project_checks_and_its_cases_pass() {
    for command in ["check", "test"] {
        let mut run = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
        run.args(["--format", "json", command]).arg(project());
        if command == "check" {
            run.arg("--deny-warnings");
        }
        let output = run.output().unwrap();
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{report}");
    }
}

#[test]
fn a_correction_reads_a_new_report_and_asks_again() {
    let report = rehearse(&case(REPEATED)).unwrap();
    assert_eq!(report["outcome"], "approved");
    for step in ["check-site", "ask-site", "request-review"] {
        assert!(
            report["callAttempts"][step].as_u64().unwrap() >= 2,
            "{step}: {report}"
        );
    }

    // The new report decides the route of the second visit by itself.
    let mut clear = case(REPEATED);
    clear["waits"]["await-site"]["visits"][1][0]["body"]["state"] = json!("clear");
    clear["replies"]["ask-site"].as_array_mut().unwrap().pop();
    clear["waits"]["await-answer"]["values"]
        .as_array_mut()
        .unwrap()
        .pop();
    let path = clear["expect"]["path"].as_array_mut().unwrap();
    let second = path.iter().rposition(|step| step == "ask-site").unwrap();
    path.drain(second..second + 3);
    rehearse(&clear).unwrap();
}

#[test]
fn a_repeated_question_needs_a_new_identity() {
    for (list, field) in [("replies", "requestId"), ("waits", "resultId")] {
        let mut reused = case(REPEATED);
        let items = if list == "replies" {
            &mut reused["replies"]["ask-site"]
        } else {
            &mut reused["waits"]["await-answer"]["values"]
        };
        let member = |item: &mut Value| {
            if list == "replies" {
                item["value"][field].take()
            } else {
                item[field].take()
            }
        };
        let first = member(&mut items[0]);
        for item in items.as_array_mut().unwrap() {
            if list == "replies" {
                item["value"][field] = first.clone();
            } else {
                item[field] = first.clone();
            }
        }
        if list == "replies" {
            for value in reused["waits"]["await-answer"]["values"]
                .as_array_mut()
                .unwrap()
            {
                value["requestId"] = first.clone();
            }
        }
        let error = rehearse(&reused).unwrap_err();
        assert!(
            ["scenario.reply", "scenario.wait-event"].contains(&error.code.as_str()),
            "{field}: {error}"
        );
    }
}

/// The officer's old request would come back, and nobody would be asked.
#[test]
fn a_second_question_needs_another_policy_or_a_newer_version() {
    let functions = replace(
        &read("functions.rhai"),
        &[(
            r#"policy: #{id: "overdue-correction"}"#,
            r#"policy: #{id: "permit-review"}"#,
        )],
    );
    let definition =
        load_with(&read("workflow.yaml"), &read("procedure.bpmn"), &functions).unwrap();
    let mut overdue = case(OVERDUE);
    overdue["replies"]["ask-office"][0]["value"]["policy"]["id"] = json!("permit-review");
    overdue["waits"]["await-office"]["value"]["policy"]["id"] = json!("permit-review");
    let error = rehearse_in(&definition, &overdue).unwrap_err();
    assert_eq!(error.code, "scenario.call-input", "{error}");
    assert_eq!(error.field.as_deref(), Some("/replies/ask-office"));
    assert!(error.message.contains("already asked"), "{error}");
    assert!(error.suggested_action.unwrap().contains("policy"));
}

#[test]
fn no_question_accepts_the_request_of_an_earlier_step() {
    for (name, first, second, wait) in [
        (REPEATED, "ask-site", "request-review", "await-review"),
        (OVERDUE, "request-review", "ask-office", "await-office"),
    ] {
        let mut reused = case(name);
        let id = reused["replies"][first][0]["value"]["requestId"].clone();
        reused["replies"][second][0]["value"]["requestId"] = id.clone();
        let wait = &mut reused["waits"][wait];
        let result = if wait["type"] == "events" {
            &mut wait["values"][0]
        } else {
            &mut wait["value"]
        };
        result["requestId"] = id;
        let error = rehearse(&reused).unwrap_err();
        assert_eq!(error.code, "scenario.reply", "{name}: {error}");
        assert_eq!(
            error.field.as_deref(),
            Some(format!("/replies/{second}").as_str())
        );
    }
}

/// Casework keeps one request for each policy and version of a subject. A plan
/// that stays the same would return the first request on the second visit.
#[test]
fn a_repeated_question_is_about_the_corrected_record() {
    for subject in [
        r#"subject(#{recordId: "plan-7", revisionId: data.revisionId, domainData: data.domainData})"#,
        r#"subject(#{recordId: data.recordId, revisionId: "4", domainData: data.domainData})"#,
    ] {
        let functions = replace(
            &read("functions.rhai"),
            &[(
                "policy: #{id: \"site-question\"},\n        subject: subject(data)",
                &format!("policy: #{{id: \"site-question\"}},\n        subject: {subject}"),
            )],
        );
        let definition =
            load_with(&read("workflow.yaml"), &read("procedure.bpmn"), &functions).unwrap();
        let mut asked = case(REPEATED);
        // The first visit already shows the author what is wrong.
        asked["replies"]["ask-site"].as_array_mut().unwrap().pop();
        let error = rehearse_in(&definition, &asked).unwrap_err();
        assert_eq!(error.code, "scenario.call-input", "{error}");
        assert_eq!(error.field.as_deref(), Some("/replies/ask-site"));
        assert!(error.message.contains("corrected record"), "{error}");
        let repair = error.suggested_action.unwrap();
        assert!(repair.contains("after the decision"), "{repair}");
    }
}

#[test]
fn each_visit_to_a_repeated_report_needs_its_own_reads() {
    let visits = case(REPEATED)["waits"]["await-site"]["visits"].clone();
    let with = |wait: Value| {
        let mut changed = case(REPEATED);
        changed["waits"]["await-site"] = wait;
        rehearse(&changed).unwrap_err()
    };
    let flat = with(json!({"type":"observations","responses":visits[0]}));
    assert_eq!(flat.field.as_deref(), Some("/waits/await-site"));
    assert!(flat.suggested_action.unwrap().contains("visits"));
    let short = with(json!({"type":"observations","visits":[visits[0]]}));
    assert_eq!(short.field.as_deref(), Some("/waits/await-site/visits"));
    let long = with(json!({"type":"observations","visits":[visits[0],visits[1],visits[1]]}));
    assert_eq!(long.field.as_deref(), Some("/waits/await-site/visits/2/0"));
    for wait in [
        json!({"type":"observations","visits":visits,"responses":visits[0]}),
        json!({"type":"observations"}),
    ] {
        let error = with(wait);
        assert!(
            error.message.contains("responses") || error.message.contains("visits"),
            "{error}"
        );
    }

    // A report on the direct route has one visit, so it lists responses.
    let mut single = case(OVERDUE);
    let responses = single["waits"]["await-site"]["responses"].clone();
    single["waits"]["await-site"] = json!({"type":"observations","visits":[responses]});
    rehearse(&single).unwrap();
}

#[test]
fn an_overdue_correction_leads_to_a_question_and_never_an_approval() {
    let report = rehearse(&case(OVERDUE)).unwrap();
    assert_eq!(report["outcome"], "office-answered");
    assert_eq!(report["callAttempts"]["request-review"], 1);
    assert_eq!(report["elapsedSeconds"], 17 * 86400);
    let definition = Definition::load(&project()).unwrap();
    let steps = &definition.workflow.steps;
    assert!(steps.contains_key("ask-office"));

    // The overdue route must not lead back into the repeated steps, here from
    // the office's answer. The ending keeps an incoming route.
    let xml = read("procedure.bpmn");
    let back = replace(
        &xml,
        &[
            (
                r#"sourceRef="await-office" targetRef="office-answered""#,
                r#"sourceRef="await-office" targetRef="request-review""#,
            ),
            (
                "<incoming>F7</incoming><incoming>F11</incoming>",
                "<incoming>F7</incoming><incoming>F11</incoming><incoming>F28</incoming>",
            ),
            (
                r#"name="superseded" sourceRef="decide" targetRef="not-approved""#,
                r#"name="superseded" sourceRef="decide" targetRef="office-answered""#,
            ),
            (
                r#"<endEvent id="office-answered"><incoming>F28</incoming>"#,
                r#"<endEvent id="office-answered"><incoming>F24</incoming>"#,
            ),
            (
                "<incoming>F23</incoming><incoming>F24</incoming>",
                "<incoming>F23</incoming>",
            ),
        ],
    );
    let error = load(&read("workflow.yaml"), &back)
        .err()
        .expect("the overdue route may not resume the checks");
    assert_eq!(error.code, "coordinator.definition.correction", "{error}");
    assert!(error.message.contains("without the fresh read"), "{error}");
}

/// The example sends the approval notice only after an approval. An overdue
/// correction has the officer's old answer, not a new decision.
#[test]
fn an_overdue_correction_cannot_reach_a_protected_action() {
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/revise-application");
    let read = |name: &str| fs::read_to_string(example.join(name)).unwrap();
    let load = |xml: &str| {
        load_with(&read("workflow.yaml"), xml, &read("functions.rhai"))
            .map_err(|error| error.to_string())
    };
    load(&read("procedure.bpmn")).unwrap();
    // The review limit keeps the overdue ending reachable.
    let xml = replace(
        &read("procedure.bpmn"),
        &[
            (
                r#"sourceRef="CorrectionLimit" targetRef="correction-overdue""#,
                r#"sourceRef="CorrectionLimit" targetRef="notify""#,
            ),
            (
                "<bpmn:incoming>Approve</bpmn:incoming>",
                "<bpmn:incoming>Approve</bpmn:incoming><bpmn:incoming>Expired</bpmn:incoming>",
            ),
            (
                r#"name="rejected" sourceRef="decide" targetRef="not-approved""#,
                r#"name="rejected" sourceRef="decide" targetRef="correction-overdue""#,
            ),
            ("<bpmn:incoming>Reject</bpmn:incoming>", ""),
            (
                "<bpmn:incoming>Expired</bpmn:incoming></bpmn:endEvent>",
                "<bpmn:incoming>Reject</bpmn:incoming></bpmn:endEvent>",
            ),
        ],
    );
    let error = load(&xml).err().expect("the notice needs a new approval");
    assert!(error.contains("send-approval without approval"), "{error}");
}

#[test]
fn a_message_before_the_review_is_refused_by_name() {
    let yaml = replace(
        &read("workflow.yaml"),
        &[
            (
                "  submit-review:\n    uses: casework.submit-review-request/v1\n",
                "  notify:\n    uses: messaging.submit-message/v1\n    connection: notices\n  submit-review:\n    uses: casework.submit-review-request/v1\n",
            ),
            (
                "    request-review:\n      type: call\n",
                "    tell-applicant:\n      type: call\n      operation: notify\n      input:\n        type: literal\n        value: {senderProfile: transactional, to: {email: permits@example.invalid}, template: {id: received, version: '1'}, locale: en, data: {}}\n    request-review:\n      type: call\n",
            ),
        ],
    );
    let xml = replace(
        &read("procedure.bpmn"),
        &[
            (
                r#"sourceRef="read-application" targetRef="check-site"/>"#,
                r#"sourceRef="read-application" targetRef="tell-applicant"/><sequenceFlow id="Told" sourceRef="tell-applicant" targetRef="check-site"/>"#,
            ),
            (
                r#"<serviceTask id="check-site" name="Read the site report"><incoming>F2</incoming>"#,
                r#"<serviceTask id="tell-applicant" name="Tell the applicant"><incoming>F2</incoming><outgoing>Told</outgoing></serviceTask><serviceTask id="check-site" name="Read the site report"><incoming>Told</incoming>"#,
            ),
        ],
    );
    let error = load(&yaml, &xml).err().expect("a message cannot repeat");
    assert_eq!(error.code, "coordinator.definition.correction", "{error}");
    assert!(error.message.contains("tell-applicant"), "{error}");
    assert!(
        error.message.contains("messaging.submit-message"),
        "{error}"
    );
    assert!(
        error
            .suggested_action
            .as_deref()
            .unwrap()
            .contains("after the decision"),
        "{error:?}"
    );
}

/// The project with a register read before the site report. Without an
/// answer the run goes on to the report.
fn with_optional_read() -> Definition {
    let mut frozen: Value =
        serde_json::from_str(&Definition::load(&project()).unwrap().snapshot().unwrap()).unwrap();
    let steps = &mut frozen["workflow"]["steps"];
    let mut read = steps["check-site"].clone();
    read["next"] = json!("check-site");
    read["onFailure"] = json!("check-site");
    steps["read-map"] = read;
    steps["read-application"]["next"] = json!("read-map");
    Definition::from_snapshot(&frozen.to_string()).unwrap()
}

#[test]
fn a_repeated_read_can_fail_on_one_visit_and_answer_on_another() {
    let definition = with_optional_read();
    let failure = json!({"type":"retryable","code":"transport-unavailable"});
    let answer =
        json!({"type":"success","value":case(REPEATED)["waits"]["await-site"]["visits"][0][1]});
    for replies in [
        [&failure, &answer],
        [&answer, &failure],
        [&failure, &failure],
    ] {
        let mut changed = case(REPEATED);
        changed["replies"]["read-map"] = json!(replies);
        let path = changed["expect"]["path"].as_array_mut().unwrap();
        for index in [12, 1] {
            path.insert(index, json!("read-map"));
        }
        let report = rehearse_in(&definition, &changed).unwrap();
        assert_eq!(report["callAttempts"]["read-map"], 2, "{replies:?}");

        // Each visit needs its own reply.
        changed["replies"]["read-map"].as_array_mut().unwrap().pop();
        let error = rehearse_in(&definition, &changed).unwrap_err();
        assert!(error.message.contains("no reply for this visit"), "{error}");
    }
}

#[test]
fn a_repeated_report_can_fail_to_open_on_its_first_visits() {
    let mut frozen: Value =
        serde_json::from_str(&with_optional_read().snapshot().unwrap()).unwrap();
    let steps = &mut frozen["workflow"]["steps"];
    let mut wait = steps["await-site"].clone();
    wait["completion"]["step"] = json!("read-map");
    wait["next"] = json!("check-site");
    steps["await-map"] = wait;
    steps["read-map"]["next"] = json!("await-map");
    let definition = Definition::from_snapshot(&frozen.to_string()).unwrap();
    let failure = json!({"type":"retryable","code":"transport-unavailable"});
    let visits = case(REPEATED)["waits"]["await-site"]["visits"].clone();
    for (failures, reads) in [(1, json!([visits[1]])), (2, Value::Null)] {
        let mut changed = case(REPEATED);
        changed["replies"]["read-map"] = json!(vec![&failure; failures]);
        if !reads.is_null() {
            changed["waits"]["await-map"] = json!({"type":"observations","visits":reads});
        }
        let path = changed["expect"]["path"].as_array_mut().unwrap();
        if failures == 1 {
            path.insert(12, json!("await-map"));
        }
        for index in [12, 1] {
            path.insert(index, json!("read-map"));
        }
        let report = rehearse_in(&definition, &changed).unwrap();
        assert_eq!(report["callAttempts"]["read-map"], 2, "{failures}");
    }
}

#[test]
fn an_overdue_route_back_to_the_read_is_refused_at_its_own_arrow() {
    let back = replace(
        &read("procedure.bpmn"),
        &[
            (
                r#"sourceRef="await-office" targetRef="office-answered""#,
                r#"sourceRef="await-office" targetRef="read-application""#,
            ),
            (
                "<incoming>F1</incoming><incoming>F25</incoming>",
                "<incoming>F1</incoming><incoming>F25</incoming><incoming>F28</incoming>",
            ),
            (
                r#"name="superseded" sourceRef="decide" targetRef="not-approved""#,
                r#"name="superseded" sourceRef="decide" targetRef="office-answered""#,
            ),
            (
                r#"<endEvent id="office-answered"><incoming>F28</incoming>"#,
                r#"<endEvent id="office-answered"><incoming>F24</incoming>"#,
            ),
            (
                "<incoming>F23</incoming><incoming>F24</incoming>",
                "<incoming>F23</incoming>",
            ),
        ],
    );
    let error = load(&read("workflow.yaml"), &back)
        .err()
        .expect("the overdue route may not read the application again");
    assert_eq!(error.code, "coordinator.definition.cycle", "{error}");
    assert!(
        error
            .message
            .ends_with("decide -> ask-office -> await-office -> read-application"),
        "{error}"
    );
    assert_eq!(
        error.field.as_deref(),
        Some("/workflow/bindings/await-office")
    );
}

/// The project with a lookup for the applicant between the application and the
/// report. The applicant may lose the mandate before the correction.
fn with_party_lookup() -> Definition {
    let frozen = |definition: Definition| -> Value {
        serde_json::from_str(&definition.snapshot().unwrap()).unwrap()
    };
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/record-lookup");
    let lookup = frozen(Definition::load(&example).unwrap());
    let mut frozen = frozen(Definition::load(&project()).unwrap());
    let identities = frozen["operationIdentities"].as_array_mut().unwrap();
    identities.extend(
        lookup["operationIdentities"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|identity| identity["id"] == "breg.lookup-record/v1")
            .cloned(),
    );
    identities.sort_by_key(|identity| identity["id"].as_str().unwrap().to_owned());
    let flow = &mut frozen["workflow"];
    flow["actingFor"] = json!({"type":"starter","party":{"input":"/applicationId"}});
    flow["operations"]["find-registrant"] =
        lookup["workflow"]["operations"]["find-registrant"].clone();
    flow["connections"]["register"] = json!("breg");
    let steps = &mut flow["steps"];
    let mut find = lookup["workflow"]["steps"]["lookup"].clone();
    find["call"]["as"] = json!("party");
    find["input"]["fields"]["values"] = json!({"type":"literal","value":{"role":"holder"}});
    find["next"] = json!("read-holder");
    find["onDeclaredRefusal"] = json!("holder-refusal");
    steps["find-holder"] = find;
    let mut read = steps["read-application"].clone();
    read["input"]["fields"]["recordId"] =
        json!({"type":"step","step":"find-holder","path":"/recordId"});
    read["next"] = json!("check-site");
    steps["read-holder"] = read;
    steps["holder-refusal"] = json!({"type":"choose",
        "choose":{"type":"step","step":"find-holder","path":"/refusalCode"},
        "cases":{"mandate-not-held":"not-approved","unresolved":"check-site"}});
    steps["read-application"]["next"] = json!("find-holder");
    Definition::from_snapshot(&frozen.to_string()).unwrap()
}

#[test]
fn a_mandate_lost_before_the_correction_replaces_the_earlier_lookup() {
    let holder = json!({"recordId":"00000000-0000-4000-8000-000000000021","revisionId":"1",
        "domainData":{},"provenance":{"recordId":"00000000-0000-4000-8000-000000000021",
            "revisionId":"1","observedAt":"2026-12-01T09:00:00Z"}});
    let mut changed = case(REPEATED);
    changed["replies"]["find-holder"] = json!([
        {"type":"success","value":&holder},
        {"type":"declared-refusal","refusalCode":"mandate-not-held"},
    ]);
    let mut record = changed["replies"]["read-application"][0].clone();
    record["value"]["data"]["recordId"] = holder["recordId"].clone();
    changed["replies"]["read-holder"] = json!([record]);
    // The second visit ends at the refusal, before any report or question.
    for list in [
        "/replies/ask-site",
        "/replies/request-review",
        "/waits/await-site/visits",
        "/waits/await-answer/values",
        "/waits/await-review/values",
    ] {
        let list = changed.pointer_mut(list).unwrap().as_array_mut();
        list.unwrap().truncate(1);
    }
    let path = changed["expect"]["path"].as_array_mut().unwrap();
    let second = path
        .iter()
        .rposition(|step| step == "read-application")
        .unwrap();
    path.truncate(second + 1);
    path.extend(["find-holder", "holder-refusal", "not-approved"].map(Value::from));
    path.splice(1..1, ["find-holder", "read-holder"].map(Value::from));
    changed["expect"]["outcome"]["value"] = json!("not-approved");
    changed["expect"]["workflowElapsedSeconds"] = json!(4 * 86_400);

    let report = rehearse_in(&with_party_lookup(), &changed).unwrap();
    assert_eq!(report["outcome"], "not-approved");
    assert_eq!(report["callAttempts"]["find-holder"], 2);
    assert_eq!(report["callAttempts"]["read-holder"], 1);
}
