// SPDX-License-Identifier: Apache-2.0
//! Check and rehearse a correction that repeats the steps before the review.
use registry_coordinator::{definition::Definition, scenarios};
use serde_json::{json, Value};
use std::{fs, path::PathBuf, process::Command};

#[path = "support/repeat_withdrawals.rs"]
mod repeat_withdrawals;
#[path = "support/review_snapshot.rs"]
mod review_snapshot;
use repeat_withdrawals::TAKE_BACK;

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
fn with_party_lookup(project: Definition) -> Definition {
    let frozen = |definition: Definition| -> Value {
        serde_json::from_str(&definition.snapshot().unwrap()).unwrap()
    };
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/record-lookup");
    let lookup = frozen(Definition::load(&example).unwrap());
    let mut frozen = frozen(project);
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

/// The case with an applicant who loses the mandate before the correction.
/// `lists` hold one entry for each visit that the case no longer reaches.
fn without_mandate_in_the_second_visit(mut changed: Value, lists: &[&str], days: u32) -> Value {
    let holder = json!({"recordId":"00000000-0000-4000-8000-000000000021","revisionId":"1",
        "domainData":{},"provenance":{"recordId":"00000000-0000-4000-8000-000000000021",
            "revisionId":"1","observedAt":"2026-12-01T09:00:00Z"}});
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
    ]
    .iter()
    .chain(lists)
    {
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
    changed["expect"]["workflowElapsedSeconds"] = json!(days * 86_400);
    changed
}

#[test]
fn a_mandate_lost_before_the_correction_replaces_the_earlier_lookup() {
    let [yaml, xml] = taking_back();
    let answered = without_mandate_in_the_second_visit(
        case(REPEATED),
        &["/waits/await-answer/values", "/waits/await-review/values"],
        4,
    );
    // The officer's request for changes comes in the reply to the withdrawal.
    let answered_late = without_mandate_in_the_second_visit(
        taken_back_twice(),
        &["/replies/take-back-question", "/replies/take-back-review"],
        22,
    );
    for (project, case) in [
        (Definition::load(&project()).unwrap(), answered),
        (load(&yaml, &xml).unwrap(), answered_late),
    ] {
        let report = rehearse_in(&with_party_lookup(project), &case).unwrap();
        assert_eq!(report["outcome"], "not-approved");
        assert_eq!(report["callAttempts"]["find-holder"], 2);
        assert_eq!(report["callAttempts"]["read-holder"], 1);
        assert_eq!(report["callAttempts"]["request-review"], 1);
    }
}

/// The project that takes its question and its review back.
fn taking_back() -> [String; 2] {
    ["workflow.yaml", "procedure.bpmn"].map(|name| {
        let changes = TAKE_BACK.iter().filter(|(file, ..)| *file == name);
        let changes: Vec<_> = changes.map(|(_, from, to)| (*from, *to)).collect();
        replace(&read(name), &changes)
    })
}

/// Send the flow `id` from `source` to another step.
fn send(xml: &str, id: &str, source: &str, [from, to]: [&str; 2]) -> String {
    let incoming = format!("<incoming>{id}</incoming>");
    let mut xml = replace(xml, &[(&incoming, "")]);
    let flow = xml.find(&format!(r#"<sequenceFlow id="{id}" "#)).unwrap();
    let end = flow + xml[flow..].find('>').unwrap();
    let ends = |target: &str| format!(r#"sourceRef="{source}" targetRef="{target}""#);
    let sent = replace(&xml[flow..end], &[(&ends(from), &ends(to))]);
    xml.replace_range(flow..end, &sent);
    let node = ["serviceTask", "exclusiveGateway", "subProcess", "endEvent"]
        .iter()
        .find_map(|kind| xml.find(&format!(r#"<{kind} id="{to}""#)))
        .unwrap();
    let inside = node + xml[node..].find('>').unwrap() + 1;
    xml.insert_str(inside, &incoming);
    xml
}

#[track_caller]
fn refused(
    yaml: &str,
    xml: &str,
    code: &str,
    words: &str,
) -> registry_coordinator::CoordinatorError {
    let error = load(yaml, xml).err().expect("this shape is refused");
    assert_eq!(error.code, format!("coordinator.{code}"), "{error}");
    // It may name more than one problem.
    assert!(error.to_string().contains(words), "{error}");
    error
}

#[test]
fn a_correction_may_take_back_its_question_and_its_review() {
    let [yaml, xml] = taking_back();
    load(&yaml, &xml).unwrap();
    // The review is a decision activity as well.
    let activity = "workflow:\n  activities:\n    review:\n      kind: ask-for-decision\n      label: Decide\n      elements: [request-review, await-review, decide]\n      outputs:\n        approval: {onExit: approved}\n";
    load(&replace(&yaml, &[("workflow:\n", activity)]), &xml).unwrap();
}

/// Without `resultOf`, the officer's answer and the withdrawal lead to the
/// same step, and the correction would go on without knowing which it was.
#[test]
fn a_correction_does_not_repeat_a_withdrawal_without_result_of() {
    let [yaml, xml] = taking_back();
    let without = |wait: &str| replace(&yaml, &[(&format!("      resultOf: {wait}\n"), "")]);
    refused(
        &without("await-answer"),
        &xml,
        "definition.correction",
        "run step take-back-question again",
    );
    // The withdrawal of the review leaves the correction, as before.
    load(&without("await-review"), &xml).unwrap();
}

/// On another route, the withdrawal could name the request of an earlier
/// visit, or a request that nobody made.
#[test]
fn only_the_time_limit_of_its_own_wait_leads_to_a_repeated_withdrawal() {
    let [yaml, xml] = taking_back();
    for (withdrawal, id, source, from) in [
        // Past the question.
        ("take-back-question", "F29", "SiteLimit", "unanswered"),
        ("take-back-review", "F29", "SiteLimit", "unanswered"),
        // From the other withdrawal.
        (
            "take-back-review",
            "F33",
            "take-back-question",
            "request-review",
        ),
        // After the answer.
        ("take-back-question", "F13", "site-answer", "not-approved"),
        ("take-back-review", "F24", "decide", "not-approved"),
        // From the overdue correction, with the result of the last visit.
        ("take-back-review", "F26", "RevisionLimit", "ask-office"),
    ] {
        refused(
            &yaml,
            &send(&xml, id, source, [from, withdrawal]),
            "definition.result-of",
            &format!("repeats withdrawal {withdrawal}, and a route reaches it without"),
        );
    }
}

/// The most important rule: after a withdrawal that came first, nothing reads
/// the decision on the previous version. It still stands under the wait.
#[test]
fn no_step_after_a_withdrawal_reads_the_result_of_the_wait() {
    let [yaml, xml] = taking_back();
    let unread = "not available on every incoming path";
    // The question of the overdue route reads the officer's decision.
    let overdue = send(
        &xml,
        "F34",
        "take-back-review",
        ["unanswered", "ask-office"],
    );
    let error = refused(&yaml, &overdue, "mapping.dominance", unread);
    assert!(error.field.unwrap().contains("ask-office"));

    // An ending may show that decision after it was made, and not after the
    // withdrawal.
    let ending = "    office-answered: {type: finish, outcome: office-answered}\n";
    let shows = "    office-answered:\n      type: finish\n      outcome: office-answered\n      output: {type: step, step: await-review, path: /status}\n";
    let yaml_shows = replace(
        &yaml,
        &[
            (ending, shows),
            (
                "    office-answered: {type: 'null'}",
                "    office-answered: {type: string}",
            ),
        ],
    );
    load(&yaml_shows, &xml).unwrap();
    let ends = send(
        &xml,
        "F34",
        "take-back-review",
        ["unanswered", "office-answered"],
    );
    let error = refused(&yaml_shows, &ends, "mapping.dominance", unread);
    assert!(error.field.unwrap().contains("office-answered"));

    // The same for a question: its gateway reads the answer.
    let routed = send(
        &xml,
        "F33",
        "take-back-question",
        ["request-review", "site-answer"],
    );
    let error = refused(&yaml, &routed, "mapping.dominance", unread);
    assert!(error.field.unwrap().contains("site-answer"));
}

/// A withdrawn review has no decision on this version.
#[test]
fn a_withdrawn_review_leaves_the_correction_for_good() {
    let [yaml, xml] = taking_back();
    for step in [
        "read-application",
        "check-site",
        "ask-site",
        "request-review",
        "await-review",
        "decide",
    ] {
        refused(
            &yaml,
            &send(&xml, "F34", "take-back-review", ["unanswered", step]),
            "definition.result-of",
            "leads back into the correction",
        );
    }
    // A step in between does not hide the way back.
    let detour = send(
        &xml,
        "F34",
        "take-back-review",
        ["unanswered", "ask-office"],
    );
    let detour = send(
        &detour,
        "F32",
        "OfficeLimit",
        ["unanswered", "request-review"],
    );
    refused(
        &yaml,
        &detour,
        "definition.result-of",
        "leads back into the correction",
    );
}

/// A withdrawn question goes on, but not back to a step of the same visit.
#[test]
fn a_withdrawn_question_is_not_asked_again_in_the_same_visit() {
    let [yaml, xml] = taking_back();
    for step in ["read-application", "check-site", "ask-site"] {
        refused(
            &yaml,
            &send(&xml, "F33", "take-back-question", ["request-review", step]),
            "definition.cycle",
            step,
        );
    }
    // Nor does it stand in for the decision of the officer.
    refused(
        &yaml,
        &send(
            &xml,
            "F33",
            "take-back-question",
            ["request-review", "decide"],
        ),
        "definition.correction",
        "current review",
    );
}

#[test]
fn a_withdrawal_does_not_deliver_the_result_of_another_question() {
    let [yaml, xml] = taking_back();
    for (own, other) in [
        ("await-answer", "await-review"),
        ("await-review", "await-answer"),
    ] {
        // Both withdrawals would otherwise name the same wait.
        let changed = replace(
            &yaml,
            &[(
                &format!("      resultOf: {own}\n"),
                &format!("      resultOf: {other}\n"),
            )],
        );
        refused(
            &changed,
            &xml,
            "definition.result-of",
            "another review request",
        );
    }
}

#[test]
fn a_second_wait_in_a_correction_does_not_deliver_a_result() {
    let [yaml, xml] = taking_back();
    let start = yaml.find("    take-back-question:\n").unwrap();
    let end = yaml.find("    take-back-review:\n").unwrap();
    let mut second = yaml.clone();
    second.replace_range(
        start..end,
        "    take-back-question:\n      type: wait-for\n      cutoff: completedAt\n      resultOf: await-answer\n      completion: {step: ask-site, name: result}\n",
    );
    let task = r#"<serviceTask id="take-back-question" name="Take the question back"><incoming>F30</incoming><outgoing>F33</outgoing></serviceTask>"#;
    let wait = r#"<subProcess id="take-back-question"><incoming>F30</incoming><outgoing>F33</outgoing>
      <startEvent id="again_s"><outgoing>again_1</outgoing></startEvent>
      <intermediateCatchEvent id="again_m"><incoming>again_1</incoming><outgoing>again_2</outgoing><messageEventDefinition messageRef="ask-site.result"/></intermediateCatchEvent>
      <endEvent id="again_e"><incoming>again_2</incoming></endEvent>
      <sequenceFlow id="again_1" sourceRef="again_s" targetRef="again_m"/>
      <sequenceFlow id="again_2" sourceRef="again_m" targetRef="again_e"/>
    </subProcess>
    <boundaryEvent id="AgainLimit" attachedToRef="take-back-question" cancelActivity="true"><outgoing>F35</outgoing><timerEventDefinition><timeDuration>P7D</timeDuration></timerEventDefinition></boundaryEvent>"#;
    let xml = replace(
        &xml,
        &[
            (task, wait),
            (
                r#"<sequenceFlow id="F29""#,
                r#"<sequenceFlow id="F35" sourceRef="AgainLimit" targetRef="unanswered"/>
    <sequenceFlow id="F29""#,
            ),
            (
                "<incoming>F34</incoming><incoming>F32</incoming>",
                "<incoming>F34</incoming><incoming>F35</incoming><incoming>F32</incoming>",
            ),
        ],
    );
    refused(
        &second,
        &xml,
        "definition.result-of",
        "a second wait cannot deliver its result",
    );
}

/// Both reviews time out on both visits. On the first visit the withdrawal of
/// the question comes first and the officer has asked for changes. On the
/// second, both offices answered before the withdrawal.
fn taken_back_twice() -> Value {
    let mut case = case(REPEATED);
    let result = |case: &Value, wait: &str, visit: usize, at: &str| {
        let mut result = case["waits"][wait]["values"][visit].clone();
        result["completedAt"] = json!(at);
        result
    };
    let mut withdrawn = result(&case, "await-answer", 0, "2026-12-08T09:01:00Z");
    withdrawn["status"] = json!("cancelled");
    withdrawn.as_object_mut().unwrap().remove("outcome");
    let answered =
        |result| json!({"type":"success","value":{"outcome":"already-terminal","result":result}});
    let question = json!([
        {"type":"success","value":{"outcome":"cancelled","result":withdrawn}},
        answered(result(&case, "await-answer", 1, "2026-12-29T09:00:00Z")),
    ]);
    let review = json!([
        answered(result(&case, "await-review", 0, "2026-12-20T09:00:00Z")),
        answered(result(&case, "await-review", 1, "2027-01-12T09:00:00Z")),
    ]);
    case["replies"]["take-back-question"] = question;
    case["replies"]["take-back-review"] = review;
    for wait in ["await-answer", "await-review"] {
        case["waits"][wait] = json!({"type":"timeout"});
    }
    let read = &mut case["replies"]["read-application"][1];
    read["at"] = json!("2026-12-23T09:00:00Z");
    read["value"]["data"]["domainData"]["submittedAt"] = json!("2026-12-22T12:00:00Z");
    let checks = [
        "read-application",
        "check-site",
        "await-site",
        "report-state",
        "site-finding",
        "ask-site",
        "await-answer",
        "take-back-question",
    ];
    let review = [
        "request-review",
        "await-review",
        "take-back-review",
        "decide",
    ];
    let path = [
        &checks[..],
        &review,
        &checks,
        &["site-answer"],
        &review,
        &["approved"],
    ]
    .concat();
    case["expect"]["path"] = json!(path);
    case["expect"]["workflowElapsedSeconds"] = json!(43 * 86400);
    case
}

#[test]
fn an_example_gives_one_reply_for_each_time_a_withdrawal_runs() {
    let [yaml, xml] = taking_back();
    let definition = load(&yaml, &xml).unwrap();
    let report = rehearse_in(&definition, &taken_back_twice()).unwrap();
    assert_eq!(report["outcome"], "approved");
    for step in ["take-back-question", "take-back-review"] {
        assert_eq!(report["callAttempts"][step], 2, "{report}");
        let mut short = taken_back_twice();
        short["replies"][step].as_array_mut().unwrap().pop();
        let error = rehearse_in(&definition, &short).unwrap_err();
        assert_eq!(error.code, "scenario.reply", "{error}");
        assert_eq!(
            error.field.as_deref(),
            Some(format!("/replies/{step}").as_str())
        );
        assert!(error.message.contains("no reply for this visit"), "{error}");
    }
}

/// Only an answer can start a correction. A withdrawal that came first is none.
#[test]
fn an_example_does_not_return_after_a_withdrawal_that_came_first() {
    let [yaml, xml] = taking_back();
    let definition = load(&yaml, &xml).unwrap();
    let mut withdrawn = taken_back_twice();
    let first = withdrawn["replies"]["take-back-question"][0].clone();
    for step in ["take-back-question", "take-back-review"] {
        withdrawn["replies"][step] = json!([first, first]);
    }
    let error = rehearse_in(&definition, &withdrawn).unwrap_err();
    assert_eq!(error.code, "config.duplicate-item", "{error}");
}

/// The offline examples hold a repeated withdrawal to the request of its own
/// visit, as a run does.
#[test]
fn an_example_refuses_the_result_of_the_previous_visit() {
    let [yaml, xml] = taking_back();
    let definition = load(&yaml, &xml).unwrap();
    let mut stale = taken_back_twice();
    let first = stale["replies"]["take-back-review"][0].clone();
    stale["replies"]["take-back-review"][1] = first;
    let error = rehearse_in(&definition, &stale).unwrap_err();
    assert_eq!(error.code, "scenario.wait-event", "{error}");
    assert!(
        error
            .field
            .as_deref()
            .is_some_and(|field| field.starts_with("/replies/take-back-review/1/value/result")),
        "{error}"
    );
}

/// The officer asks for changes just before the first withdrawal, and nobody
/// answers the second review.
fn withdrawn_in_the_second_visit() -> Value {
    let mut case = taken_back_twice();
    let reply = &mut case["replies"]["take-back-review"][1]["value"];
    reply["outcome"] = json!("cancelled");
    reply["result"]["status"] = json!("cancelled");
    reply["result"].as_object_mut().unwrap().remove("outcome");
    let expect = case["expect"].as_object_mut().unwrap();
    let path = expect["path"].as_array_mut().unwrap();
    path.truncate(path.len() - 2);
    path.push(json!("unanswered"));
    expect["outcome"]["value"] = json!("unanswered");
    expect.remove("followUpAbsent");
    expect.insert("followUp".into(), json!("permits"));
    case
}

#[test]
fn an_example_refuses_a_withdrawal_reply_that_a_run_refuses() {
    let [yaml, xml] = taking_back();
    let definition = load(&yaml, &xml).unwrap();
    let case = withdrawn_in_the_second_visit();
    let report = rehearse_in(&definition, &case).unwrap();
    assert_eq!(report["outcome"], "unanswered");

    let refused = |change: &dyn Fn(&mut Value), member: &str| {
        let mut wrong = case.clone();
        change(&mut wrong["replies"]["take-back-review"]);
        let error = rehearse_in(&definition, &wrong).unwrap_err();
        assert_eq!(error.code, "scenario.reply", "{error}");
        let place = format!("/replies/take-back-review/1/value/result{member}");
        assert_eq!(error.field.as_deref(), Some(place.as_str()), "{error}");
    };
    // The request of the first visit.
    refused(
        &|replies| {
            let first = replies[0]["value"]["result"]["requestId"].clone();
            replies[1]["value"]["result"]["requestId"] = first;
        },
        "/requestId",
    );
    // An approval that the reply calls a withdrawal.
    refused(
        &|replies| {
            replies[1]["value"]["result"]["status"] = json!("approved");
            replies[1]["value"]["result"]["outcome"] = json!("approved");
        },
        "/status",
    );
    // A result without an identity, and one that nobody could still read.
    refused(
        &|replies| {
            replies[1]["value"]["result"]["resultId"] = json!(uuid::Uuid::nil());
        },
        "",
    );
    refused(
        &|replies| {
            let completed = replies[1]["value"]["result"]["completedAt"].clone();
            replies[1]["value"]["result"]["availableUntil"] = completed;
        },
        "",
    );
    // A withdrawn request has no answer.
    refused(
        &|replies| replies[1]["value"]["result"]["outcome"] = json!("approved"),
        "",
    );
}

/// An answer from the future would give the applicant a time limit that no
/// real case has.
#[test]
fn an_example_refuses_an_answer_after_the_withdrawal_that_reports_it() {
    let [yaml, xml] = taking_back();
    let definition = load(&yaml, &xml).unwrap();
    let completed = |at: &str| {
        let mut case = taken_back_twice();
        case["replies"]["take-back-question"][1]["value"]["result"]["completedAt"] = json!(at);
        rehearse_in(&definition, &case)
    };
    completed("2026-12-30T09:00:00Z").unwrap();
    let error = completed("2026-12-30T09:00:01Z").unwrap_err();
    assert_eq!(error.code, "scenario.wait-event", "{error}");
    assert_eq!(
        error.field.as_deref(),
        Some("/replies/take-back-question/1/value/result/completedAt"),
        "{error}"
    );
}

/// A procedure with a correction and without `resultOf` keeps its digest.
#[test]
fn a_correction_without_result_of_keeps_its_digest_and_snapshot() {
    let definition = Definition::load(&project()).unwrap();
    let snapshot = definition.snapshot().unwrap();
    assert!(!snapshot.contains("resultOf"));
    assert_eq!(
        definition.digest,
        "sha256:4427687dc1f580d00ab16a21498622465525c59c4212f64277023b26d061236d"
    );
    assert_eq!(
        registry_platform_config::sha256_uri(snapshot.as_bytes()),
        "sha256:a76fe504689c9c7d8376deca3844d4e840b42ac4326ca4c0d91e536823821109"
    );
    let snapshot = review_snapshot::with_previous_description(&definition, &snapshot, 4);
    // The snapshot also names the offices. Without them its bytes keep this digest.
    let frozen: Value = serde_json::from_str(&snapshot).unwrap();
    let offices = format!(
        r#""offices":{},"#,
        frozen["workflow"]["presentation"]["offices"]
    );
    assert_eq!(snapshot.matches(&offices).count(), 1, "{offices}");
    assert_eq!(
        registry_platform_config::sha256_uri(snapshot.replace(&offices, "").as_bytes()),
        "sha256:2da89767f0d5d32f518aaf0e5cb92252cba322bf6883551bd40962903574acf9"
    );
}
