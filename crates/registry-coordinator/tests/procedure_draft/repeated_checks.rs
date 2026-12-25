// SPDX-License-Identifier: Apache-2.0
//! A decision can follow checks of the record. When the applicant sends a newer
//! version, every one of those checks runs again before the office decides.
use super::{
    cautions::cautions,
    correction::service_with_revision,
    disposition::{
        action_contract, install_service, standalone, write_files, DIGEST, POLICY_DIGEST, RECORD,
    },
    officer_decision::{promote, read_yaml, try_example},
    plan, run, save, words, workflow_file,
};
use serde_json::{json, Value};
use std::fs;

const DAY: u32 = 86_400;
const DIGEST_2: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000002";

fn question(text: &str, policy: &str, answers: [&str; 2]) -> Value {
    let field = |field: &str| json!({"slot": "request", "field": field});
    json!({
        "label": text,
        "kind": "ask-for-answer",
        "operation": "decide-copy-request",
        "inputs": {"request": "copy-request"},
        "question": {
            "text": text,
            "show": {"proposedCopy": field("proposedCopy")},
            "reference": field("requestId"),
            "subject": {
                "source": "copies",
                "type": "copy-request",
                "idFrom": field("requestId"),
                "versionFrom": field("version"),
                "digestFrom": field("contentDigest")
            },
            "answers": {(answers[0]): {"label": answers[0]}, (answers[1]): {"label": answers[1]}},
            "offices": {"intake": {"policy": {"id": policy, "version": "1", "digest": POLICY_DIGEST}}}
        }
    })
}

pub(super) fn installation() -> tempfile::TempDir {
    install_service(&service(), &action_contract())
}

pub(super) fn service() -> Value {
    let mut service = service_with_revision("status", "submittedAt");
    let text = json!({"type": "string"});
    service["operations"]["read-site-report"] = json!({
        "uses": "external.get/v1",
        "connection": "sites",
        "path": "reports/site",
        "responseSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["status", "body"],
            "properties": {
                "status": {"type": "integer", "const": 200},
                "body": {
                    "type": "object",
                    "required": ["requestId", "version", "state"],
                    "properties": {
                        "requestId": text,
                        "version": text,
                        "state": {"type": "string", "enum": ["pending", "clear", "unclear"]}
                    }
                }
            }
        },
        "completions": {
            "report": {"type": "bounded-poll", "intervalSeconds": DAY, "pendingResult": "pending"}
        }
    });
    service["offers"]["site-report"] = json!({
        "label": "Check the site",
        "kind": "check-report",
        "operation": "read-site-report",
        "inputs": {"request": "copy-request"},
        "query": {
            "requestId": {"slot": "request", "field": "requestId"},
            "version": {"slot": "request", "field": "version"}
        },
        "decision": "/body/state"
    });
    service["offers"]["site-question"] = question(
        "Is the site plan acceptable?",
        "site-question",
        ["acceptable", "not-acceptable"],
    );
    service["offers"]["late-reason"] = question(
        "Was there a valid reason for the delay?",
        "late-reason",
        ["valid", "not-valid"],
    );
    let offices = &mut service["offers"]["decision"]["review"]["offices"];
    offices["intake"] = json!({"policy":
        {"id": "intake-copy-decision", "version": "1", "digest": POLICY_DIGEST}});
    service
}

pub(super) fn ending(id: &str, from: &str, exit: &str, label: &str) -> Value {
    json!({"id": id, "from": from, "exit": exit, "label": label, "meaning": super::meaning(exit),
        "followUp": {"office": "intake", "work": "Follow up the copy request."}})
}

/// Read, check the site, ask about an unclear site, then decide.
pub(super) fn journey() -> Value {
    json!({
        "start": "copies.submitted",
        "limitSeconds": 60 * DAY,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {"id": "work-2", "offer": "copies.site-report", "from": "work-1", "exit": "next",
             "waitSeconds": 3 * DAY},
            {"id": "work-3", "offer": "copies.site-question", "from": "work-2", "exit": "unclear",
             "office": "intake", "waitSeconds": 5 * DAY},
            {"id": "work-4", "offer": "copies.decision", "from": "work-2", "exit": "clear",
             "office": "central", "waitSeconds": 14 * DAY, "correctionWaitSeconds": 14 * DAY},
            {"id": "work-5", "offer": "copies.record-approval", "from": "work-4", "exit": "approved"}
        ],
        "joins": [{"from": "work-3", "exit": "acceptable", "to": "work-4"}],
        "endings": [
            ending("end-1", "work-5", "next", "Disposition recorded"),
            ending("end-2", "work-4", "rejected", "Copy refused"),
            ending("end-3", "work-4", "correction-overdue", "Correction overdue"),
            ending("end-4", "work-4", "cancelled", "Request cancelled"),
            ending("end-5", "work-4", "superseded", "Newer version submitted"),
            ending("end-6", "work-4", "pending-at-limit", "No decision in time"),
            ending("end-7", "work-2", "pending-at-limit", "No site report in time"),
            ending("end-8", "work-3", "not-acceptable", "Site plan refused"),
            ending("end-9", "work-3", "closed-without-answer", "Site question closed"),
            ending("end-10", "work-3", "pending-at-limit", "No answer about the site")
        ]
    })
}

pub(super) fn read(version: u32) -> Value {
    json!({
        "id": "work-1", "query": {"recordId": RECORD}, "result": "next",
        "output": {
            "requestId": RECORD, "version": version.to_string(),
            "contentDigest": if version == 1 { DIGEST } else { DIGEST_2 },
            "proposedCopy": format!("Copy v{version}"), "recipient": "Applicant A",
            "internalNote": "Keep internal"
        }
    })
}

pub(super) fn corrected(version: u32) -> Value {
    let mut read = read(version);
    read["revision"] = json!({"status": "submitted", "afterSeconds": DAY});
    read
}

pub(super) fn site(version: u32, result: &str, pending: Option<u32>) -> Value {
    let mut report = json!({"id": "work-2", "result": result,
        "query": {"requestId": RECORD, "version": version.to_string()}});
    if let Some(pending) = pending {
        report["pending"] = json!(pending);
    }
    report
}

pub(super) fn answer(id: &str, version: u32, result: &str) -> Value {
    json!({"id": id, "query": {"proposedCopy": format!("Copy v{version}")}, "result": result})
}

pub(super) fn decide(version: u32, result: &str) -> Value {
    let mut item = json!({"id": "work-4", "result": result,
        "query": {"proposedCopy": format!("Copy v{version}"), "recipient": "Applicant A"}});
    if result != "pending-at-limit" {
        item["response"] = json!({"status": result, "afterSeconds": DAY});
    }
    item
}

fn record(version: u32) -> Value {
    json!({"id": "work-5", "result": "next", "query": {"requestId": RECORD,
        "proposedCopy": format!("Copy v{version}"), "recipient": "Applicant A",
        "disposition": "approved"}})
}

pub(super) fn example(id: &str, reads: &[Value], ending: &str) -> Value {
    json!({"id": id, "start": {"requestId": RECORD},
        "events": {"copies.submitted": {"/data/recordId": RECORD}},
        "reads": reads, "ending": ending, "office": "intake"})
}

/// The first version needs a question. The second is clear at once.
pub(super) fn corrected_after_a_question() -> Value {
    example(
        "corrected-after-a-question",
        &[
            read(1),
            site(1, "unclear", Some(1)),
            answer("work-3", 1, "acceptable"),
            decide(1, "changes-requested"),
            corrected(2),
            site(2, "clear", None),
            decide(2, "approved"),
            record(2),
        ],
        "end-1",
    )
}

/// Both versions need the report, the question and the decision.
fn asked_twice() -> Value {
    example(
        "asked-twice",
        &[
            read(1),
            site(1, "unclear", None),
            answer("work-3", 1, "acceptable"),
            decide(1, "changes-requested"),
            corrected(2),
            site(2, "unclear", Some(2)),
            answer("work-3", 2, "not-acceptable"),
        ],
        "end-8",
    )
}

pub(super) fn first_round() -> Vec<Value> {
    let mut examples = vec![
        example(
            "no-report",
            &[read(1), site(1, "pending-at-limit", None)],
            "end-7",
        ),
        example(
            "question-closed",
            &[
                read(1),
                site(1, "unclear", None),
                answer("work-3", 1, "closed-without-answer"),
            ],
            "end-9",
        ),
        example(
            "question-open",
            &[
                read(1),
                site(1, "unclear", None),
                answer("work-3", 1, "pending-at-limit"),
            ],
            "end-10",
        ),
    ];
    for (result, end) in [
        ("rejected", "end-2"),
        ("cancelled", "end-4"),
        ("superseded", "end-5"),
        ("pending-at-limit", "end-6"),
    ] {
        examples.push(example(
            result,
            &[read(1), site(1, "clear", None), decide(1, result)],
            end,
        ));
    }
    examples
}

pub(super) fn overdue_read() -> Value {
    let mut late = read(1);
    late["result"] = json!("correction-overdue");
    late["revision"] = json!({"afterSeconds": 14 * DAY});
    late
}

pub(super) fn examples() -> Vec<Value> {
    let mut examples = first_round();
    examples.push(corrected_after_a_question());
    examples.push(asked_twice());
    examples.push(example(
        "overdue",
        &[
            read(1),
            site(1, "clear", None),
            decide(1, "changes-requested"),
            overdue_read(),
        ],
        "end-3",
    ));
    examples
}

pub(super) fn point<'a>(report: &'a Value, from: &str, exit: &str) -> &'a Value {
    let mut points = report["points"].as_array().unwrap().iter();
    points
        .find(|point| point["from"] == from && point["exit"] == exit)
        .unwrap()
}

pub(super) fn refused(report: &Value, path: &str, parts: &[&str]) {
    let error = &report["diagnostics"][0];
    assert_eq!(error["path"], path, "{error}");
    let text = words(error);
    for part in parts {
        assert!(text.contains(part), "{part}: {error}");
    }
}

#[test]
fn a_newer_version_goes_through_every_check_again() {
    let temp = installation();
    let root = temp.path();
    let planned = plan(root, &journey(), true);
    let correction = &point(&planned, "work-4", "correction-overdue")["correction"];
    assert_eq!(correction["read"], "work-1");
    assert_eq!(correction["repeats"], json!(["work-2", "work-3"]));

    // Before the answer leads anywhere, the decision is offered to it.
    let mut open = journey();
    open["joins"] = json!([]);
    let open = plan(root, &open, true);
    let offered = |exit: &str| {
        let to = &point(&open, "work-3", exit)["destinations"];
        to.as_array().unwrap().iter().any(|to| to["id"] == "work-4")
    };
    assert!(offered("acceptable"), "{open}");
    assert!(planned.get("rehearsalBlocker").is_none(), "{planned}");
    save(root, &planned);

    let twice = try_example(root, &corrected_after_a_question(), true);
    let steps = twice["case"]["path"].as_array().unwrap();
    for (step, visits) in [("work-1", 2), ("work-2", 2), ("work-3", 1), ("work-4", 2)] {
        assert_eq!(
            steps.iter().filter(|s| *s == step).count(),
            visits,
            "{step}"
        );
    }

    let promoted = promote(root, &examples(), true);
    let checked = standalone(&promoted["files"]);
    run(checked.path(), "check", &["--deny-warnings"], true);
    run(checked.path(), "test", &[], true);

    // Each visit has its own request, report and answer.
    let fixture = read_yaml(&checked.path().join("fixtures/asked-twice.yaml"));
    let requests = &fixture["replies"]["work-3"];
    assert_ne!(
        requests[0]["value"]["requestId"],
        requests[1]["value"]["requestId"]
    );
    assert_eq!(requests[1]["value"]["subject"]["version"], "2");
    let visits = fixture["waits"]["wait-work-2"]["visits"]
        .as_array()
        .unwrap();
    assert_eq!(
        visits
            .iter()
            .map(|v| v.as_array().unwrap().len())
            .collect::<Vec<_>>(),
        [1, 3]
    );

    // Saving and reopening keep the same choices and predictions.
    let copy = installation();
    write_files(copy.path(), &promoted["files"]);
    let reopened = run(copy.path(), "author", &["--draft"], true);
    assert_eq!(reopened["choices"]["examples"], json!(examples()));
    assert_eq!(
        reopened["choices"]["placements"][3],
        journey()["placements"][3]
    );
}

#[test]
fn an_answer_about_the_earlier_version_is_never_used_again() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));

    // The second visit cannot leave out the report or the decision.
    for (skipped, path, parts) in [
        (
            "work-2",
            "/reads/4/result",
            ["work-1", "work-2", "Check the site", "work-4"],
        ),
        (
            "work-4",
            "/reads/5/result",
            [
                "work-2",
                "work-4",
                "Decide on the proposed copy request",
                "work-5",
            ],
        ),
    ] {
        let mut stale = corrected_after_a_question();
        let reads = stale["reads"].as_array_mut().unwrap();
        let last = reads
            .iter()
            .rposition(|read| read["id"] == skipped)
            .unwrap();
        reads.remove(last);
        let report = try_example(root, &stale, false);
        refused(&report, &format!("/expect{path}"), &parts);
        assert_eq!(report["diagnostics"][0]["source"]["file"], "example.json");
    }
    // A report about the first version does not answer for the second.
    let mut stale = corrected_after_a_question();
    stale["reads"][5]["query"]["version"] = json!("1");
    let report = try_example(root, &stale, false);
    refused(&report, "/expect/reads/5", &["work-2"]);

    // The accepted request of the first visit cannot stand for the second.
    let promoted = promote(root, &examples(), true);
    let checked = standalone(&promoted["files"]);
    let path = checked.path().join("fixtures/asked-twice.yaml");
    let mut fixture = read_yaml(&path);
    let first = fixture["replies"]["work-3"][0]["value"]["requestId"].clone();
    fixture["replies"]["work-3"][1]["value"]["requestId"] = first.clone();
    fixture["waits"]["wait-work-3"]["values"][1]["requestId"] = first;
    fs::write(&path, serde_norway::to_string(&fixture).unwrap()).unwrap();
    run(checked.path(), "test", &[], false);
}

#[test]
fn an_approval_belongs_to_the_version_that_the_office_decided_on() {
    let temp = installation();
    let root = temp.path();
    let promoted = {
        save(root, &plan(root, &journey(), true));
        promote(root, &examples(), true)
    };
    let workflow = workflow_file(&promoted);
    let bindings = &workflow["workflow"]["bindings"];
    assert_eq!(bindings["work-5"]["ifUnchanged"], "work-1");
    let mut stale = corrected_after_a_question();
    stale["reads"][7] = record(1);
    let report = try_example(root, &stale, false);
    refused(&report, "/expect/reads/7", &["proposedCopy"]);
}

#[test]
fn a_correction_never_repeats_an_action() {
    let temp = installation();
    let root = temp.path();
    let second = |from: &str, source: &str| {
        json!({"id": "work-4", "offer": "copies.decision", "from": from, "exit": "next",
            "office": "intake", "waitSeconds": DAY, "correctionWaitSeconds": DAY,
            "sources": [{"role": "copy-request", "from": source}]})
    };
    let mut edit = journey();
    edit["endings"] = json!([]);
    edit["joins"] = json!([]);
    let read = edit["placements"][0].clone();
    let decision = json!({"id": "work-2", "offer": "copies.decision", "from": "work-1",
        "exit": "next", "office": "central", "waitSeconds": DAY});
    let approval = json!({"id": "work-3", "offer": "copies.record-approval", "from": "work-2",
        "exit": "approved"});
    edit["placements"] = json!([read, decision, approval, second("work-3", "work-1")]);
    refused(
        &plan(root, &edit, false),
        "/placements/3/correctionWaitSeconds",
        &[
            "work-4",
            "work-3",
            "Record approved disposition",
            "again",
            "after",
        ],
    );

    // The same decision without a correction stays possible.
    edit["placements"][3]
        .as_object_mut()
        .unwrap()
        .remove("correctionWaitSeconds");
    let planned = plan(root, &edit, true);
    assert!(point(&planned, "work-4", "changes-requested")
        .get("correction")
        .is_none());
}

#[test]
fn a_repeated_question_is_about_the_version_that_the_correction_brings() {
    let temp = installation();
    let root = temp.path();
    let mut edit = journey();
    edit["endings"] = json!([]);
    edit["joins"] = json!([]);
    edit["placements"] = json!([
        edit["placements"][0],
        {"id": "work-2", "offer": "copies.read-request", "from": "work-1", "exit": "next"},
        {"id": "work-3", "offer": "copies.site-question", "from": "work-2", "exit": "next",
         "office": "intake", "waitSeconds": DAY,
         "sources": [{"role": "copy-request", "from": "work-2"}]},
        {"id": "work-4", "offer": "copies.decision", "from": "work-3", "exit": "acceptable",
         "office": "central", "waitSeconds": DAY, "correctionWaitSeconds": DAY,
         "sources": [{"role": "copy-request", "from": "work-1"}]}
    ]);
    refused(
        &plan(root, &edit, false),
        "/placements/3/correctionWaitSeconds",
        &[
            "work-3",
            "Is the site plan acceptable?",
            "work-2",
            "work-1",
            "source",
        ],
    );
    edit["placements"][2]["sources"][0]["from"] = json!("work-1");
    plan(root, &edit, true);
}

#[test]
fn one_correction_cannot_repeat_another() {
    let temp = installation();
    let root = temp.path();
    let mut edit = journey();
    edit["endings"] = json!([]);
    edit["joins"] = json!([]);
    edit["placements"] = json!([
        edit["placements"][0],
        {"id": "work-2", "offer": "copies.decision", "from": "work-1", "exit": "next",
         "office": "central", "waitSeconds": DAY, "correctionWaitSeconds": DAY},
        {"id": "work-3", "offer": "copies.decision", "from": "work-2", "exit": "approved",
         "office": "intake", "waitSeconds": DAY, "correctionWaitSeconds": DAY,
         "sources": [{"role": "copy-request", "from": "work-1"}]}
    ]);
    refused(
        &plan(root, &edit, false),
        "/placements/2/correctionWaitSeconds",
        &[
            "work-2",
            "Decide on the proposed copy request",
            "work-3",
            "read",
        ],
    );
}

/// The start can send the version too, and a check can ask with that.
pub(super) fn started_with_a_version() -> tempfile::TempDir {
    let mut service = service();
    let reference = &mut service["types"]["copy-request-reference"];
    let id = reference["properties"]["requestId"].clone();
    let version = json!({"title": "Revision", "type": "string", "pattern": "^[1-9][0-9]*$"});
    reference["required"] = json!(["requestId", "version", "otherRequestId"]);
    reference["properties"] = json!({"requestId": id, "version": version, "otherRequestId": id});
    let start = &mut service["starts"]["submitted"];
    let data = &mut start["event"]["properties"]["data"];
    data["required"] = json!(["recordId", "version", "otherRequestId"]);
    data["properties"] = json!({"recordId": id, "version": version, "otherRequestId": id});
    for field in ["version", "otherRequestId"] {
        start["input"]["fields"][field] =
            json!({"type": "input", "path": format!("/data/{field}")});
    }
    let mut early = service["offers"]["site-report"].clone();
    early["label"] = json!("Check the site of the application");
    early["inputs"] = json!({"reference": "copy-request-reference"});
    for field in ["requestId", "version"] {
        early["query"][field]["slot"] = json!("reference");
    }
    service["offers"]["early-report"] = early;
    let mut other = service["offers"]["read-request"].clone();
    other["label"] = json!("Read the neighbour's request");
    other["record"]["idFrom"] = json!({"slot": "reference", "field": "otherRequestId"});
    service["offers"]["read-other-request"] = other;
    install_service(&service, &action_contract())
}

#[test]
fn a_check_that_still_asks_about_the_first_version_is_pointed_out() {
    const FIRST_VERSION: &str = "procedure.decision.check-of-first-version";
    let temp = started_with_a_version();
    let root = temp.path();
    let from = |id: &str| json!([{"role": "copy-request", "from": id}]);
    let decision = |before: &str, read: &str| {
        json!({"id": "work-9", "offer": "copies.decision", "from": before, "exit": "clear",
            "office": "central", "waitSeconds": DAY, "correctionWaitSeconds": DAY,
            "sources": from(read)})
    };
    let place = |id: &str, offer: &str, from: &str, exit: &str| {
        let mut place = json!({"id": id, "offer": format!("copies.{offer}"), "from": from,
            "exit": exit});
        if offer.ends_with("report") {
            place["waitSeconds"] = json!(DAY);
        }
        place
    };
    let found = |placements: Value| {
        let mut edit = journey();
        edit["endings"] = json!([]);
        edit["joins"] = json!([]);
        edit["placements"] = placements;
        let report = plan(root, &edit, true);
        let found = cautions(&report).into_iter().cloned().collect::<Vec<_>>();
        found
    };
    let read = place("work-1", "read-request", "start", "next");
    // Before the reading, the check does not run again. After it, the check
    // runs again and sends the version of the start again.
    let mut before = place("work-1", "read-request", "work-2", "clear");
    let mut direct = decision("work-1", "work-1");
    direct["exit"] = json!("next");
    let early = place("work-2", "early-report", "start", "next");
    let late = place("work-2", "early-report", "work-1", "next");
    for (placements, at) in [
        (json!([early, before, direct]), 0),
        (json!([read, late, decision("work-2", "work-1")]), 1),
    ] {
        let found = found(placements);
        let [warning] = &found[..] else {
            panic!("{found:?}")
        };
        assert_eq!(warning["code"], FIRST_VERSION, "{warning}");
        assert_eq!(warning["path"], format!("/placements/{at}"), "{warning}");
        let text = words(warning);
        for part in [
            "work-2",
            "Check the site of the application",
            "work-9",
            "Decide on the proposed copy request",
            "first version",
            r#"after \"Read the proposed copy request\""#,
            "source",
        ] {
            assert!(text.contains(part), "{part}: {warning}");
        }
    }
    // Following the repair, or deciding without a correction, settles it.
    let site = place("work-2", "site-report", "work-1", "next");
    assert_eq!(
        found(json!([read, site, decision("work-2", "work-1")])),
        Vec::<Value>::new()
    );
    let mut once = direct.clone();
    once.as_object_mut()
        .unwrap()
        .remove("correctionWaitSeconds");
    before["from"] = json!("work-2");
    assert_eq!(found(json!([early, before, once])), Vec::<Value>::new());
    // A check of another record has no version that this correction changes.
    let mut other = place("work-3", "read-other-request", "work-1", "next");
    other["sources"] = json!([{"role": "copy-request-reference", "from": "start"}]);
    let mut neighbour = place("work-2", "site-report", "work-3", "next");
    neighbour["sources"] = from("work-3");
    assert_eq!(
        found(json!([
            read,
            other,
            neighbour,
            decision("work-2", "work-1")
        ])),
        Vec::<Value>::new()
    );
    // With two readings to choose from, the open choice comes first.
    neighbour.as_object_mut().unwrap().remove("sources");
    assert_eq!(
        found(json!([
            read,
            other,
            neighbour,
            decision("work-2", "work-1")
        ])),
        Vec::<Value>::new()
    );
}

#[test]
fn an_example_without_the_reading_is_refused_where_the_check_repeats() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let twice = [site(1, "clear", None), site(1, "clear", None)];
    let unread = example("no-reading", &twice, "end-1");
    let report = promote(root, std::slice::from_ref(&unread), false);
    refused(&report, "/examples/0/reads/1", &["work-2"]);
    // Trying it asks first what the check sends, and nothing has been read.
    let report = try_example(root, &unread, false);
    refused(&report, "/expect/reads/0", &["work-2", "work-1"]);
}

#[test]
fn some_example_has_to_send_a_second_version() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let mut once = examples();
    once.retain(|e| e["id"] != "corrected-after-a-question" && e["id"] != "asked-twice");
    once.push(example(
        "approved",
        &[
            read(1),
            site(1, "unclear", None),
            answer("work-3", 1, "acceptable"),
            decide(1, "approved"),
            record(1),
        ],
        "end-1",
    ));
    let refusal = answer("work-3", 1, "not-acceptable");
    once.push(example(
        "site-refused",
        &[read(1), site(1, "unclear", None), refusal],
        "end-8",
    ));
    let report = promote(root, &once, false);
    refused(
        &report,
        "/examples",
        &[
            "work-4",
            "Decide on the proposed copy request",
            "after a correction, with a second version",
        ],
    );
    let report = run(root, "author", &["--draft"], true);
    let open = |report: &Value| {
        let mut cases = report["requiredCases"].as_array().unwrap().clone();
        cases.retain(|case| case["coveredBy"] == json!([]));
        cases
    };
    assert_eq!(
        open(&report),
        [
            json!({"kind": "correction", "step": "work-4", "coveredBy": [],
            "label": "after a correction, with a second version"})
        ]
    );
    once.push(corrected_after_a_question());
    promote(root, &once, true);
    let report = run(root, "author", &["--draft"], true);
    assert_eq!(open(&report), Vec::<Value>::new());
}
