// SPDX-License-Identifier: Apache-2.0
//! An office can request corrections on a BReg record read, wait up to a named
//! period for a later submitted revision of that same record, hand over expiry
//! to a chosen office, and return to fresh review while preserving other
//! decisions and guarded dispositions.
use super::{
    disposition::{
        action_contract, base_service, install_service, standalone, write_files, DIGEST, OTHER,
        RECORD,
    },
    officer_decision::{promote, read_yaml, try_example},
    plan, run, save, workflow_file,
};
use serde_json::{json, Value};
use std::fs;

const DAY: u32 = 86_400;
const DIGEST_2: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000002";
const DIGEST_3: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000003";

pub(super) fn service_with_revision(status_field: &str, submitted_at_field: &str) -> Value {
    let mut service = base_service();
    service["offers"]["read-request"]["record"]["revision"] = json!({
        "statusField": status_field,
        "submittedAtField": submitted_at_field
    });
    service
}

pub(super) fn installation() -> tempfile::TempDir {
    install_service(
        &service_with_revision("status", "submittedAt"),
        &action_contract(),
    )
}

fn ending(id: &str, from: &str, exit: &str, label: &str, office: &str) -> Value {
    json!({
        "id": id,
        "from": from,
        "exit": exit,
        "label": label,
        "meaning": super::meaning(exit),
        "followUp": {"office": office, "work": "Follow up the copy request."}
    })
}

pub(super) fn journey(correction_days: u32, expiry_office: &str) -> Value {
    json!({
        "start": "copies.submitted",
        "limitSeconds": 30 * DAY,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {
                "id": "work-2",
                "offer": "copies.decision",
                "from": "work-1",
                "exit": "next",
                "office": "central",
                "waitSeconds": 14 * DAY,
                "correctionWaitSeconds": correction_days * DAY
            },
            {"id": "work-3", "offer": "copies.record-approval", "from": "work-2", "exit": "approved"}
        ],
        "endings": [
            ending("end-1", "work-3", "next", "Disposition recorded", "central"),
            ending("end-2", "work-2", "rejected", "Copy refused", "intake"),
            ending("end-3", "work-2", "correction-overdue", "Correction overdue", expiry_office),
            ending("end-4", "work-2", "cancelled", "Request cancelled", "intake"),
            ending("end-5", "work-2", "superseded", "Newer version submitted", "intake"),
            ending("end-6", "work-2", "pending-at-limit", "No decision in time", "intake")
        ]
    })
}

fn read_sample(version: &str, digest: &str, copy: &str, recipient: &str) -> Value {
    json!({
        "id": "work-1",
        "query": {"recordId": RECORD},
        "result": "next",
        "output": {
            "requestId": RECORD,
            "version": version,
            "contentDigest": digest,
            "proposedCopy": copy,
            "recipient": recipient,
            "internalNote": "Keep internal"
        }
    })
}

fn review_sample(copy: &str, recipient: &str, result: &str, after_seconds: Option<u32>) -> Value {
    let mut item = json!({
        "id": "work-2",
        "query": {"proposedCopy": copy, "recipient": recipient},
        "result": result
    });
    if let Some(after) = after_seconds {
        item["response"] = json!({"status": result, "afterSeconds": after});
    }
    item
}

fn disposition_sample(copy: &str, recipient: &str) -> Value {
    json!({
        "id": "work-3",
        "query": {
            "requestId": RECORD,
            "proposedCopy": copy,
            "recipient": recipient,
            "disposition": "approved"
        },
        "result": "next"
    })
}

fn base_example(id: &str, reads: Vec<Value>, ending: Option<&str>, office: &str) -> Value {
    let mut doc = json!({
        "id": id,
        "start": {"requestId": RECORD},
        "events": {"copies.submitted": {"/data/recordId": RECORD}},
        "reads": reads,
        "office": office
    });
    if let Some(end) = ending {
        doc["ending"] = json!(end);
    }
    doc
}

pub(super) fn correct_twice_example() -> Value {
    let mut rev2 = read_sample("2", DIGEST_2, "Revised copy v2", "Applicant A");
    rev2["revision"] = json!({"status": "submitted", "afterSeconds": DAY});
    let mut rev3 = read_sample("3", DIGEST_3, "Final copy v3", "Applicant A");
    rev3["revision"] = json!({"status": "submitted", "afterSeconds": 2 * DAY});
    base_example(
        "correct-twice",
        vec![
            read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
            review_sample(
                "Initial copy v1",
                "Applicant A",
                "changes-requested",
                Some(DAY),
            ),
            rev2,
            review_sample(
                "Revised copy v2",
                "Applicant A",
                "changes-requested",
                Some(DAY),
            ),
            rev3,
            review_sample("Final copy v3", "Applicant A", "approved", Some(DAY)),
            disposition_sample("Final copy v3", "Applicant A"),
        ],
        Some("end-1"),
        "central",
    )
}

fn overdue_example(id: &str, office: &str, revision: Value, version: &str, digest: &str) -> Value {
    let mut repeat = read_sample(version, digest, "Initial copy v1", "Applicant A");
    repeat["result"] = json!("correction-overdue");
    repeat["revision"] = revision;
    base_example(
        id,
        vec![
            read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
            review_sample(
                "Initial copy v1",
                "Applicant A",
                "changes-requested",
                Some(DAY),
            ),
            repeat,
        ],
        Some("end-3"),
        office,
    )
}

fn day_ten_example() -> Value {
    let mut rev2 = read_sample("2", DIGEST_2, "Day ten copy", "Applicant A");
    rev2["revision"] = json!({"status": "submitted", "afterSeconds": 10 * DAY});
    base_example(
        "day-ten",
        vec![
            read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
            review_sample(
                "Initial copy v1",
                "Applicant A",
                "changes-requested",
                Some(DAY),
            ),
            rev2,
            review_sample("Day ten copy", "Applicant A", "approved", Some(DAY)),
            disposition_sample("Day ten copy", "Applicant A"),
        ],
        Some("end-1"),
        "central",
    )
}

pub(super) fn full_examples(expiry_office: &str) -> Vec<Value> {
    vec![
        correct_twice_example(),
        day_ten_example(),
        overdue_example(
            "correction-overdue",
            expiry_office,
            json!({"afterSeconds": 14 * DAY}),
            "1",
            DIGEST,
        ),
        base_example(
            "rejected",
            vec![
                read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
                review_sample("Initial copy v1", "Applicant A", "rejected", None),
            ],
            Some("end-2"),
            "intake",
        ),
        base_example(
            "cancelled",
            vec![
                read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
                review_sample("Initial copy v1", "Applicant A", "cancelled", None),
            ],
            Some("end-4"),
            "intake",
        ),
        base_example(
            "superseded",
            vec![
                read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
                review_sample("Initial copy v1", "Applicant A", "superseded", None),
            ],
            Some("end-5"),
            "intake",
        ),
        base_example(
            "undecided",
            vec![
                read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
                review_sample("Initial copy v1", "Applicant A", "pending-at-limit", None),
            ],
            Some("end-6"),
            "intake",
        ),
    ]
}

fn step_count(case: &Value, step: &str) -> usize {
    case["path"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item.as_str() == Some(step))
        .count()
}

#[test]
fn author_correction_flow_supports_two_returns_guarded_write_package_and_reopen() {
    let temp = installation();
    let root = temp.path();

    // Start from empty installation via coordinatorctl author --draft.
    let empty = run(root, "author", &["--draft"], true);
    let read_activity = empty["activities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "copies.read-request")
        .unwrap();
    assert_eq!(
        read_activity["request"]["revision"],
        json!({"statusField": "status", "submittedAtField": "submittedAt", "statuses": {"submitted": "submitted", "draft": "draft", "withdrawn": "withdrawn"}})
    );

    // Before enabling correctionWaitSeconds, changes-requested advertises the choice.
    let mut without_corr = journey(14, "intake");
    without_corr["placements"][1]
        .as_object_mut()
        .unwrap()
        .remove("correctionWaitSeconds");
    without_corr["endings"][2]["exit"] = json!("changes-requested");
    let before = plan(root, &without_corr, true);
    let changes_point = before["points"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["from"] == "work-2" && p["exit"] == "changes-requested")
        .unwrap();
    assert_eq!(
        changes_point["correction"],
        json!({
            "read": "work-1",
            "statusField": "status",
            "submittedAtField": "submittedAt",
            "statuses": {"submitted": "submitted", "draft": "draft", "withdrawn": "withdrawn"},
            "minimumSeconds": 1,
            "expiredExit": "correction-overdue"
        })
    );

    // Plan with correctionWaitSeconds on work-2 and guarded disposition on approved.
    let choices = journey(14, "intake");
    let planned = plan(root, &choices, true);
    assert!(planned.get("rehearsalBlocker").is_none(), "{planned}");
    let overdue_point = planned["points"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["from"] == "work-2" && p["exit"] == "correction-overdue")
        .unwrap();
    // More work can follow, like after any other result.
    assert!(overdue_point.get("endingOnly").is_none(), "{overdue_point}");
    assert!(
        !planned["points"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["from"] == "work-2" && p["exit"] == "changes-requested"),
        "changes-requested is routed to wait-for-revision once correctionWaitSeconds is set"
    );
    let xml = planned["files"]["procedure.bpmn"].as_str().unwrap();
    assert!(xml.contains(r#"<message id="work-1.revision"/>"#), "{xml}");
    assert!(xml.contains(r#"id="revision-work-2""#), "{xml}");
    assert!(xml.contains(r#"rs:correction="true""#), "{xml}");
    assert!(xml.contains(r#"attachedToRef="revision-work-2""#), "{xml}");

    // Save and reopen draft unchanged.
    save(root, &planned);
    let reopened_draft = run(root, "author", &["--draft"], true);
    assert_eq!(reopened_draft["choices"], choices);
    assert_eq!(reopened_draft["files"], planned["files"]);

    // Guided example with two returns -> 3 reviews, latest approval alone drives disposition.
    let twice = try_example(root, &correct_twice_example(), true);
    assert_eq!(twice["case"]["outcome"], "end-1");
    assert_eq!(step_count(&twice["case"], "work-1"), 3);
    assert_eq!(step_count(&twice["case"], "work-2"), 3);
    assert_eq!(step_count(&twice["case"], "work-3"), 1);
    assert_eq!(twice["case"]["followUp"], "central");

    // Promote, check, test, and package via native CLI.
    let examples = full_examples("intake");
    let promoted = promote(root, &examples, true);
    let promoted_wf = workflow_file(&promoted);
    assert_eq!(
        promoted_wf["workflow"]["bindings"]["revision-work-2"],
        json!({
            "type": "wait-for-revision",
            "read": "work-1",
            "request": "work-2",
            "statusField": "status",
            "submittedAtField": "submittedAt",
            "statuses": {"submitted": "submitted", "draft": "draft", "withdrawn": "withdrawn"}
        })
    );
    assert_eq!(
        promoted_wf["workflow"]["bindings"]["work-3"]["ifUnchanged"],
        json!("work-1")
    );

    let checked = standalone(&promoted["files"]);
    for name in [
        "dependencies.yaml",
        "packs/copies/pack.yaml",
        "packs/copies/service.yaml",
        "packs/copies/actions.contract.json",
    ] {
        let target = checked.path().join(name);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(root.join(name), target).unwrap();
    }

    let explained = run(
        checked.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    );
    let window = &explained["correctionWindows"]["work-1"];
    assert_eq!(window["step"], "revision-work-2");
    assert_eq!(window["request"], "work-2");
    assert_eq!(window["statusField"], "status");
    assert_eq!(window["submittedAtField"], "submittedAt");
    assert_eq!(window["timeoutSeconds"], 14 * DAY);
    assert_eq!(window["expired"], "end-3");

    let tested = run(checked.path(), "test", &[], true);
    assert_eq!(tested["fixtures"].as_array().unwrap().len(), 7);

    let pkg_dir = tempfile::tempdir().unwrap();
    let pkg_out = pkg_dir.path().join("pkg");
    run(
        checked.path(),
        "package",
        &["--output", pkg_out.to_str().unwrap()],
        true,
    );
    assert!(pkg_out.join("definition.json").is_file());

    // Reopen checked project: change duration (14d -> 5d) and expiry office (intake -> central).
    let reopened = run(checked.path(), "author", &["--draft"], true);
    assert_eq!(
        reopened["choices"]["placements"][1]["correctionWaitSeconds"],
        14 * DAY
    );
    assert_eq!(reopened["choices"]["examples"].as_array().unwrap().len(), 7);

    let mut revised = reopened["choices"].clone();
    revised["placements"][1]["correctionWaitSeconds"] = json!(5 * DAY);
    revised["endings"][2]["followUp"]["office"] = json!("central");
    let replanned = plan(checked.path(), &revised, true);
    save(checked.path(), &replanned);

    // Valid samples (two-return within 5d, rejected, etc.) still pass unchanged!
    try_example(checked.path(), &correct_twice_example(), true);

    // Day-10 sample now misses the 5-day correction window until re-predicted as overdue!
    try_example(checked.path(), &day_ten_example(), false);
    let mut day_ten_overdue = day_ten_example();
    let disp = day_ten_overdue["reads"]
        .as_array_mut()
        .unwrap()
        .pop()
        .unwrap();
    let _approved = day_ten_overdue["reads"]
        .as_array_mut()
        .unwrap()
        .pop()
        .unwrap();
    day_ten_overdue["reads"][2]["result"] = json!("correction-overdue");
    day_ten_overdue["comparisonReads"] = json!([disp]);
    day_ten_overdue["ending"] = json!("end-3");
    day_ten_overdue["office"] = json!("central");
    let retried = try_example(checked.path(), &day_ten_overdue, true);
    assert_eq!(retried["case"]["outcome"], "end-3");
    assert_eq!(retried["case"]["followUp"], "central");
    assert_eq!(step_count(&retried["case"], "work-2"), 1);
    assert_eq!(step_count(&retried["case"], "work-3"), 0);

    // Update only the affected samples and promote version 2!
    let mut v2_examples = full_examples("central");
    v2_examples[1] = day_ten_overdue;
    v2_examples[2] = overdue_example(
        "correction-overdue",
        "central",
        json!({"afterSeconds": 5 * DAY}),
        "1",
        DIGEST,
    );
    revised["examples"] = json!(v2_examples);
    let replanned_v2 = plan(checked.path(), &revised, true);
    save(checked.path(), &replanned_v2);
    let promoted_v2 = promote(checked.path(), &v2_examples, true);

    let checked_v2 = tempfile::tempdir().unwrap();
    write_files(checked_v2.path(), &promoted_v2["files"]);
    for name in [
        "dependencies.yaml",
        "packs/copies/pack.yaml",
        "packs/copies/service.yaml",
        "packs/copies/actions.contract.json",
    ] {
        let target = checked_v2.path().join(name);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(root.join(name), target).unwrap();
    }
    let check_v2 = run(
        checked_v2.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    );
    assert_eq!(check_v2["workflowVersion"], "2");
    assert_eq!(
        check_v2["correctionWindows"]["work-1"]["timeoutSeconds"],
        5 * DAY
    );
    assert_eq!(check_v2["followUp"]["end-3"]["office"], "central");
    run(checked_v2.path(), "test", &[], true);
    let reopened_v2 = run(checked_v2.path(), "author", &["--draft"], true);
    assert_eq!(
        reopened_v2["choices"]["placements"][1]["correctionWaitSeconds"],
        5 * DAY
    );

    // BPMN modeller round-trip (caption on revision message and layout preservation) reopens cleanly.
    let bpmn_path = checked_v2.path().join("procedure.bpmn");
    let bpmn = fs::read_to_string(&bpmn_path).unwrap();
    fs::write(
        &bpmn_path,
        bpmn.replace(
            r#"<message id="work-1.revision"/>"#,
            r#"<message id="work-1.revision" name="Corrected copy request"/>"#,
        ),
    )
    .unwrap();
    let reopened_exchanged = run(checked_v2.path(), "author", &["--draft"], true);
    assert_eq!(
        reopened_exchanged["choices"]["placements"][1]["correctionWaitSeconds"],
        5 * DAY
    );
    assert!(reopened_exchanged["files"]["procedure.bpmn"]
        .as_str()
        .unwrap()
        .contains(r#"name="Corrected copy request""#));
}

#[test]
fn draft_unchanged_other_subject_and_duplicate_never_create_a_second_review() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(14, "intake"), true));

    // Draft and withdrawn revisions expire without creating a second review.
    for status in ["draft", "withdrawn"] {
        let doc = overdue_example(
            "non-submitted",
            "intake",
            json!({"status": status, "afterSeconds": 14 * DAY}),
            "2",
            DIGEST_2,
        );
        let report = try_example(root, &doc, true);
        assert_eq!(report["case"]["outcome"], "end-3");
        assert_eq!(step_count(&report["case"], "work-2"), 1);
        assert_eq!(step_count(&report["case"], "work-3"), 0);

        // Attempting to proceed to a second review on a draft/withdrawn revision fails.
        let mut bad = day_ten_example();
        bad["reads"][2]["revision"]["status"] = json!(status);
        try_example(root, &bad, false);
    }

    // Unchanged revision cannot proceed to a second review (with or without status: submitted).
    let mut unchanged_next = day_ten_example();
    unchanged_next["reads"][2]["output"]["version"] = json!("1");
    unchanged_next["reads"][2]["revision"] = json!({"afterSeconds": DAY});
    try_example(root, &unchanged_next, false);
    unchanged_next["reads"][2]["revision"] = json!({"status": "submitted", "afterSeconds": DAY});
    try_example(root, &unchanged_next, false);

    // Earlier revision (version 1 after version 2) cannot proceed to a third review.
    let mut earlier_revision = correct_twice_example();
    earlier_revision["reads"][4]["output"]["version"] = json!("1");
    try_example(root, &earlier_revision, false);

    // Other subject on return cannot proceed to a second review.
    let mut other_subject = day_ten_example();
    other_subject["reads"][2]["output"]["requestId"] = json!(OTHER);
    try_example(root, &other_subject, false);

    // Inclusive boundary: exactly 14 days counts; 14 days + 1 second does not.
    let mut exact_limit = day_ten_example();
    exact_limit["reads"][2]["revision"] = json!({"status": "submitted", "afterSeconds": 14 * DAY});
    assert_eq!(
        try_example(root, &exact_limit, true)["case"]["outcome"],
        "end-1"
    );

    let mut one_second_late = day_ten_example();
    one_second_late["reads"][2]["revision"] =
        json!({"status": "submitted", "afterSeconds": 14 * DAY + 1});
    try_example(root, &one_second_late, false);

    // Timely submission observed late still counts.
    let mut observed_late = day_ten_example();
    observed_late["reads"][2]["revision"] = json!({
        "status": "submitted",
        "afterSeconds": 10 * DAY,
        "observedAfterSeconds": 15 * DAY
    });
    assert_eq!(
        try_example(root, &observed_late, true)["case"]["outcome"],
        "end-1"
    );

    // Run deadline hitting during correction wait hands over to deadlineFollowUp.
    let mut run_limit_wait = read_sample("1", DIGEST, "Initial copy v1", "Applicant A");
    run_limit_wait["result"] = json!("procedure-deadline");
    run_limit_wait["revision"] = json!({"afterSeconds": 14 * DAY});
    let deadline_doc = base_example(
        "run-limit",
        vec![
            read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
            review_sample(
                "Initial copy v1",
                "Applicant A",
                "changes-requested",
                Some(20 * DAY),
            ),
            run_limit_wait,
        ],
        None,
        "intake",
    );
    // Decision wait is 14d, so use two returns to reach day 30 cleanly:
    let _ = deadline_doc;
    let mut rev2 = read_sample("2", DIGEST_2, "Revised copy v2", "Applicant A");
    rev2["revision"] = json!({"status": "submitted", "afterSeconds": 12 * DAY});
    let mut rev3_deadline = read_sample("2", DIGEST_2, "Revised copy v2", "Applicant A");
    rev3_deadline["result"] = json!("procedure-deadline");
    rev3_deadline["revision"] = json!({"afterSeconds": 14 * DAY});
    let run_limit_doc = base_example(
        "run-limit",
        vec![
            read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
            review_sample(
                "Initial copy v1",
                "Applicant A",
                "changes-requested",
                Some(4 * DAY),
            ),
            rev2,
            review_sample(
                "Revised copy v2",
                "Applicant A",
                "changes-requested",
                Some(4 * DAY),
            ),
            rev3_deadline,
        ],
        None,
        "intake",
    );
    let run_limit_report = try_example(root, &run_limit_doc, true);
    assert_eq!(run_limit_report["case"]["state"], "deadline-exceeded");
    assert_eq!(run_limit_report["case"]["followUp"], "intake");
    assert_eq!(step_count(&run_limit_report["case"], "work-2"), 2);
    assert_eq!(step_count(&run_limit_report["case"], "work-3"), 0);

    // Duplicate review identity in a generated fixture is rejected by native coordinatorctl test.
    let promoted = promote(root, &full_examples("intake"), true);
    let checked = standalone(&promoted["files"]);
    let fixture_path = checked.path().join("fixtures/correct-twice.yaml");
    let mut fixture = read_yaml(&fixture_path);
    let first_req = fixture["replies"]["work-2"][0]["value"]["requestId"].clone();
    fixture["replies"]["work-2"][1]["value"]["requestId"] = first_req.clone();
    fixture["waits"]["wait-work-2"]["values"][1]["requestId"] = first_req;
    fs::write(&fixture_path, serde_norway::to_string(&fixture).unwrap()).unwrap();
    run(checked.path(), "test", &[], false);
}

#[test]
fn custom_register_field_names_and_guard_refusals_are_enforced() {
    // Custom register field names work end-to-end.
    let custom = install_service(
        &service_with_revision("lifecycle", "lodgedOn"),
        &action_contract(),
    );
    let planned = plan(custom.path(), &journey(14, "intake"), true);
    save(custom.path(), &planned);
    let promoted = promote(custom.path(), &full_examples("intake"), true);
    let checked = standalone(&promoted["files"]);
    let explained = run(
        checked.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    );
    assert_eq!(
        explained["correctionWindows"]["work-1"]["statusField"],
        "lifecycle"
    );
    assert_eq!(
        explained["correctionWindows"]["work-1"]["submittedAtField"],
        "lodgedOn"
    );
    run(checked.path(), "test", &[], true);

    // Invalid service declarations are refused.
    let same_field = install_service(
        &service_with_revision("status", "status"),
        &action_contract(),
    );
    run(same_field.path(), "author", &["--draft"], false);

    let mut fact_conflict = service_with_revision("status", "proposedCopy");
    let _ = &mut fact_conflict;
    let conflict = install_service(&fact_conflict, &action_contract());
    run(conflict.path(), "author", &["--draft"], false);

    // Each code must be distinct, and the submitted one is required.
    for statuses in [
        json!({"submitted": "LODGED", "draft": "LODGED"}),
        json!({"draft": "IN_PREP"}),
        json!({"submitted": "LODGED", "approved": "DONE"}),
    ] {
        let mut service = service_with_revision("lifecycle", "lodgedOn");
        service["offers"]["read-request"]["record"]["revision"]["statuses"] = statuses;
        let refused = install_service(&service, &action_contract());
        run(refused.path(), "author", &["--draft"], false);
    }

    // An example cannot use a state the register has no code for.
    let mut service = service_with_revision("lifecycle", "lodgedOn");
    service["offers"]["read-request"]["record"]["revision"]["statuses"] =
        json!({"submitted": "LODGED"});
    let partial = install_service(&service, &action_contract());
    save(
        partial.path(),
        &plan(partial.path(), &journey(14, "intake"), true),
    );
    let overdue = |status: &str| {
        let revision = json!({"status": status, "afterSeconds": 14 * DAY});
        overdue_example("overdue", "intake", revision, "2", DIGEST_2)
    };
    try_example(partial.path(), &overdue("withdrawn"), false);

    // Invalid planner topologies are refused.
    let temp = installation();
    let root = temp.path();
    // Disposition cannot be placed on correction-overdue.
    let mut bad_disp = journey(14, "intake");
    bad_disp["placements"][2]["exit"] = json!("correction-overdue");
    bad_disp["endings"][2]["exit"] = json!("approved");
    plan(root, &bad_disp, false);

    // Cannot route changes-requested once correctionWaitSeconds is set.
    let mut bad_changes = journey(14, "intake");
    bad_changes["endings"][2]["exit"] = json!("changes-requested");
    plan(root, &bad_changes, false);

    // correction-overdue ending requires followUp before rehearsal.
    let mut no_follow = journey(14, "intake");
    no_follow["endings"][2]
        .as_object_mut()
        .unwrap()
        .remove("followUp");
    let blocked = plan(root, &no_follow, true);
    assert_eq!(blocked["rehearsalBlocker"], "question-follow-up");

    // correctionWaitSeconds must be strictly below limitSeconds.
    let mut too_long = journey(30, "intake");
    let blocked_limit = plan(root, &too_long, true);
    assert_eq!(blocked_limit["rehearsalBlocker"], "deadline-conflict");
    too_long["placements"][1]["correctionWaitSeconds"] = json!(14 * DAY);
    too_long["placements"][1]
        .as_object_mut()
        .unwrap()
        .remove("waitSeconds");
    plan(root, &too_long, false);

    // Record read without revision block cannot enable correctionWaitSeconds.
    let without_rev = install_service(&base_service(), &action_contract());
    plan(without_rev.path(), &journey(14, "intake"), false);
}

/// The names and codes one register uses for a revision's state.
struct Register {
    status_field: &'static str,
    submitted_at_field: &'static str,
    submitted: &'static str,
    draft: &'static str,
    withdrawn: &'static str,
}

#[test]
fn status_fact_const_submitted_and_post_disposition_function_compose_with_two_returns() {
    two_returns_with_a_status_fact(&Register {
        status_field: "status",
        submitted_at_field: "submittedAt",
        submitted: "submitted",
        draft: "draft",
        withdrawn: "withdrawn",
    });
}

#[test]
fn a_register_with_its_own_state_codes_supports_the_same_two_returns() {
    two_returns_with_a_status_fact(&Register {
        status_field: "caseState",
        submitted_at_field: "receivedOn",
        submitted: "LODGED",
        draft: "IN_PREP",
        withdrawn: "PULLED",
    });
}

fn two_returns_with_a_status_fact(register: &Register) {
    let Register {
        submitted,
        draft,
        withdrawn,
        ..
    } = *register;
    let statuses = json!({"submitted": submitted, "draft": draft, "withdrawn": withdrawn});
    let mut service = service_with_revision(register.status_field, register.submitted_at_field);
    if submitted != "submitted" {
        service["offers"]["read-request"]["record"]["revision"]["statuses"] = statuses.clone();
    }
    // Include statusField inside record.facts with a const submitted code AND add a
    // post-disposition service function to verify the full chain after two returns.
    service["types"]["copy-request"]["properties"]["stage"] =
        json!({"title": "Lifecycle stage", "type": "string", "const": submitted});
    service["types"]["copy-request"]["required"]
        .as_array_mut()
        .unwrap()
        .push(json!("stage"));
    service["offers"]["read-request"]["record"]["facts"]["stage"] =
        json!(format!("/data/domainData/{}", register.status_field));
    service["operations"]["issue-copy-grant"] = json!({
        "uses": "service.invoke-function/v1",
        "connection": "custody",
        "serviceFunction": "issue-disclosure-grant"
    });
    service["offers"]["request-grant"] = json!({
        "label": "Request disclosure grant",
        "kind": "action",
        "operation": "issue-copy-grant",
        "inputs": {"request": "copy-request"},
        "function": {
            "type": "after-disposition",
            "after": "record-approval",
            "refusals": ["custody.document-not-ready"]
        }
    });

    let temp = install_service(&service, &action_contract());
    let root = temp.path();

    let mut choices = journey(14, "intake");
    choices["placements"].as_array_mut().unwrap().push(json!({
        "id": "work-4",
        "offer": "copies.request-grant",
        "from": "work-3",
        "exit": "next"
    }));
    choices["endings"][0]["from"] = json!("work-4");
    choices["endings"][0]["label"] = json!("Grant requested");
    choices["endings"].as_array_mut().unwrap().push(ending(
        "end-7",
        "work-4",
        "refused",
        "Grant refused",
        "intake",
    ));

    let planned = plan(root, &choices, true);
    assert!(planned.get("rehearsalBlocker").is_none(), "{planned}");
    save(root, &planned);

    let add_stage = |mut sample: Value, stage: &str| {
        sample["output"]["stage"] = json!(stage);
        sample
    };
    let grant_sample = |revision: &str| {
        json!({
            "id": "work-4",
            "query": {
                "recordId": RECORD,
                "revision": revision
            },
            "result": "next",
            "output": {
                "receiptId": "00000000-0004-4000-8000-000000000001",
                "recordId": RECORD,
                "revision": revision
            }
        })
    };

    // Two returns -> rev 3 approved -> disposition bumps to rev 4 -> function forwards rev 4.
    let mut rev2 = add_stage(
        read_sample("2", DIGEST_2, "Revised copy v2", "Applicant A"),
        submitted,
    );
    rev2["revision"] = json!({"status": "submitted", "afterSeconds": DAY});
    let mut rev3 = add_stage(
        read_sample("3", DIGEST_3, "Final copy v3", "Applicant A"),
        submitted,
    );
    rev3["revision"] = json!({"status": "submitted", "afterSeconds": 2 * DAY});
    let twice_with_fn = base_example(
        "correct-twice-grant",
        vec![
            add_stage(
                read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
                submitted,
            ),
            review_sample(
                "Initial copy v1",
                "Applicant A",
                "changes-requested",
                Some(DAY),
            ),
            rev2,
            review_sample(
                "Revised copy v2",
                "Applicant A",
                "changes-requested",
                Some(DAY),
            ),
            rev3,
            review_sample("Final copy v3", "Applicant A", "approved", Some(DAY)),
            disposition_sample("Final copy v3", "Applicant A"),
            grant_sample("4"),
        ],
        Some("end-1"),
        "central",
    );
    let twice_report = try_example(root, &twice_with_fn, true);
    assert_eq!(twice_report["case"]["outcome"], "end-1");
    assert_eq!(step_count(&twice_report["case"], "work-2"), 3);
    assert_eq!(step_count(&twice_report["case"], "work-3"), 1);
    assert_eq!(step_count(&twice_report["case"], "work-4"), 1);

    // Draft revision with statusField in record.facts expires cleanly and round-trips on reopen.
    let mut draft_repeat = add_stage(
        read_sample("2", DIGEST_2, "Initial copy v1", "Applicant A"),
        draft,
    );
    draft_repeat["result"] = json!("correction-overdue");
    draft_repeat["revision"] = json!({"status": "draft", "afterSeconds": 14 * DAY});
    let draft_overdue = base_example(
        "draft-overdue",
        vec![
            add_stage(
                read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
                submitted,
            ),
            review_sample(
                "Initial copy v1",
                "Applicant A",
                "changes-requested",
                Some(DAY),
            ),
            draft_repeat,
        ],
        Some("end-3"),
        "intake",
    );
    assert_eq!(
        try_example(root, &draft_overdue, true)["case"]["outcome"],
        "end-3"
    );

    // A withdrawal keeps the wait open in the same way. The example names the
    // state, while the fact holds the register's code.
    let mut withdrawn_overdue = draft_overdue.clone();
    withdrawn_overdue["id"] = json!("withdrawn-overdue");
    withdrawn_overdue["reads"][2]["output"]["stage"] = json!(withdrawn);
    withdrawn_overdue["reads"][2]["revision"]["status"] = json!("withdrawn");
    let report = try_example(root, &withdrawn_overdue, true);
    assert_eq!(report["case"]["outcome"], "end-3");
    withdrawn_overdue["reads"][2]["output"]["stage"] = json!("ARCHIVED");
    try_example(root, &withdrawn_overdue, false);

    let grant_refused = base_example(
        "grant-refused",
        vec![
            add_stage(
                read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
                submitted,
            ),
            review_sample("Initial copy v1", "Applicant A", "approved", None),
            disposition_sample("Initial copy v1", "Applicant A"),
            json!({
                "id": "work-4",
                "query": {
                    "recordId": RECORD,
                    "revision": "2"
                },
                "result": "refused",
                "refusalCode": "custody.document-not-ready"
            }),
        ],
        Some("end-7"),
        "intake",
    );
    let mut examples = vec![
        twice_with_fn,
        draft_overdue,
        grant_refused,
        base_example(
            "rejected",
            vec![
                add_stage(
                    read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
                    submitted,
                ),
                review_sample("Initial copy v1", "Applicant A", "rejected", None),
            ],
            Some("end-2"),
            "intake",
        ),
        base_example(
            "cancelled",
            vec![
                add_stage(
                    read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
                    submitted,
                ),
                review_sample("Initial copy v1", "Applicant A", "cancelled", None),
            ],
            Some("end-4"),
            "intake",
        ),
        base_example(
            "superseded",
            vec![
                add_stage(
                    read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
                    submitted,
                ),
                review_sample("Initial copy v1", "Applicant A", "superseded", None),
            ],
            Some("end-5"),
            "intake",
        ),
        base_example(
            "undecided",
            vec![
                add_stage(
                    read_sample("1", DIGEST, "Initial copy v1", "Applicant A"),
                    submitted,
                ),
                review_sample("Initial copy v1", "Applicant A", "pending-at-limit", None),
            ],
            Some("end-6"),
            "intake",
        ),
    ];
    let promoted = promote(root, &examples, true);
    let checked = standalone(&promoted["files"]);
    for name in [
        "dependencies.yaml",
        "packs/copies/pack.yaml",
        "packs/copies/service.yaml",
        "packs/copies/actions.contract.json",
    ] {
        let target = checked.path().join(name);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(root.join(name), target).unwrap();
    }
    let explained = run(
        checked.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    );
    let window = &explained["correctionWindows"]["work-1"];
    assert_eq!(window["statusField"], register.status_field);
    assert_eq!(window["submittedAtField"], register.submitted_at_field);
    assert_eq!(window["statuses"], statuses);
    run(checked.path(), "test", &[], true);
    let reopened = run(checked.path(), "author", &["--draft"], true);
    examples.sort_by_key(|e| e["id"].to_string());
    let mut restored = reopened["choices"]["examples"].as_array().unwrap().clone();
    restored.sort_by_key(|e| e["id"].to_string());
    assert_eq!(restored, examples);
}

#[test]
fn inconsistent_correction_read_prediction_next_on_expiry_is_rejected() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(14, "intake"), true));

    // Changing only reads[2].result on the expiry example to "next" must fail
    // both --example and --promote rather than silently producing an expiry fixture.
    let mut examples = full_examples("intake");
    examples[2]["reads"][2]["result"] = json!("next");
    let refused_example = try_example(root, &examples[2], false);
    assert_eq!(
        refused_example["diagnostics"][0]["path"], "/expect/reads/2/result",
        "{refused_example}"
    );
    promote(root, &examples, false);

    // Conversely, predicting "correction-overdue" when another read follows must fail.
    let mut bad_non_last = day_ten_example();
    bad_non_last["reads"][2]["result"] = json!("correction-overdue");
    let refused_non_last = try_example(root, &bad_non_last, false);
    assert_eq!(
        refused_non_last["diagnostics"][0]["path"], "/expect/reads/2/result",
        "{refused_non_last}"
    );
}

#[test]
fn ordinary_get_result_named_correction_overdue_is_not_treated_as_a_correction_timer() {
    let mut service = base_service();
    let reference = json!({"title": "Copy request reference", "type": "string", "format": "uuid"});
    service["operations"]["check-status"] = json!({
        "uses": "external.get/v1",
        "connection": "status-service",
        "path": "requests/status",
        "responseSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["status", "body"],
            "properties": {
                "status": {"type": "integer", "const": 200},
                "body": {
                    "type": "object",
                    "required": ["requestId", "state"],
                    "properties": {
                        "requestId": reference,
                        "state": {"type": "string", "enum": ["clear", "correction-overdue"]}
                    }
                }
            }
        }
    });
    service["offers"]["status-check"] = json!({
        "label": "Check submission status",
        "kind": "action",
        "operation": "check-status",
        "inputs": {"reference": "copy-request-reference"},
        "query": {"requestId": {"slot": "reference", "field": "requestId"}},
        "decision": "/body/state"
    });
    let temp = install_service(&service, &action_contract());
    let root = temp.path();

    // Place a follow-up activity on work-1's "correction-overdue" exit AND join
    // work-2's "correction-overdue" exit to a shared ending.
    let choices = json!({
        "start": "copies.submitted",
        "limitSeconds": 30 * DAY,
        "placements": [
            {"id": "work-1", "offer": "copies.status-check", "from": "start", "exit": "next"},
            {"id": "work-2", "offer": "copies.status-check", "from": "work-1", "exit": "correction-overdue"},
            {"id": "work-3", "offer": "copies.status-check", "from": "work-1", "exit": "clear"}
        ],
        "endings": [
            {"id": "end-1", "from": "work-2", "exit": "clear", "label": "Recovered", "meaning": "other"},
            {"id": "end-2", "from": "work-3", "exit": "clear", "label": "Clear", "meaning": "other"},
            {"id": "end-3", "from": "work-3", "exit": "correction-overdue", "label": "Still overdue", "meaning": "other"}
        ],
        "joins": [
            {"from": "work-2", "exit": "correction-overdue", "to": "end-3"}
        ]
    });

    let planned = plan(root, &choices, true);
    assert!(planned.get("rehearsalBlocker").is_none(), "{planned}");
    let overdue_point = planned["points"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["from"] == "work-1" && p["exit"] == "correction-overdue")
        .unwrap();
    assert!(overdue_point.get("endingOnly").is_none(), "{overdue_point}");
    let xml = planned["files"]["procedure.bpmn"].as_str().unwrap();
    assert!(!xml.contains("correction-limit-work-1"), "{xml}");
    assert!(!xml.contains("correction-limit-work-2"), "{xml}");
    assert!(
        xml.contains(r#"<conditionExpression>correction-overdue</conditionExpression>"#),
        "{xml}"
    );

    save(root, &planned);
    let reopened_draft = run(root, "author", &["--draft"], true);
    assert_eq!(reopened_draft["choices"], choices);
    assert_eq!(reopened_draft["files"], planned["files"]);

    let get_sample = |id: &str, result: &str| json!({"id": id, "query": {"requestId": RECORD}, "result": result});
    let ex = |id: &str, reads: Vec<Value>, end: &str| {
        json!({
            "id": id,
            "start": {"requestId": RECORD},
            "events": {"copies.submitted": {"/data/recordId": RECORD}},
            "reads": reads,
            "ending": end
        })
    };
    let examples = vec![
        ex(
            "recovered",
            vec![
                get_sample("work-1", "correction-overdue"),
                get_sample("work-2", "clear"),
            ],
            "end-1",
        ),
        ex(
            "joined-overdue",
            vec![
                get_sample("work-1", "correction-overdue"),
                get_sample("work-2", "correction-overdue"),
            ],
            "end-3",
        ),
        ex(
            "clear",
            vec![get_sample("work-1", "clear"), get_sample("work-3", "clear")],
            "end-2",
        ),
    ];
    for sample in &examples {
        let tried = try_example(root, sample, true);
        assert_eq!(tried["case"]["outcome"], sample["ending"], "{sample}");
    }

    let promoted = promote(root, &examples, true);
    let checked = standalone(&promoted["files"]);
    for name in [
        "dependencies.yaml",
        "packs/copies/pack.yaml",
        "packs/copies/service.yaml",
        "packs/copies/actions.contract.json",
    ] {
        let target = checked.path().join(name);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(root.join(name), target).unwrap();
    }
    run(
        checked.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    );
    run(checked.path(), "test", &[], true);
    let reopened = run(checked.path(), "author", &["--draft"], true);
    assert_eq!(reopened["choices"]["placements"], choices["placements"]);
    assert_eq!(reopened["choices"]["joins"], choices["joins"]);
    assert_eq!(reopened["choices"]["examples"], json!(examples));
}

#[cfg(feature = "schema")]
#[test]
fn service_schema_accepts_camelcase_record_facts_and_reviewed_copy_starter() {
    let raw_schema = registry_coordinator::authoring::service_schema().unwrap();
    let schema_json: Value = serde_json::from_str(&raw_schema).unwrap();
    let compiled = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema_json)
        .unwrap();

    // Verify reviewed-copy starter service.yaml validates against the generated schema.
    let starter = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/reviewed-copy/packs/copies/service.yaml");
    let starter_bytes = fs::read(&starter).unwrap();
    let starter_doc = registry_platform_yaml::Reader::new("service.yaml")
        .scan(&starter_bytes)
        .unwrap()
        .unwrap()
        .to_json_value();
    assert!(
        compiled.is_valid(&starter_doc),
        "reviewed-copy service.yaml failed schema validation: {:?}",
        compiled.validate(&starter_doc).err().map(|errs| errs
            .map(|e| format!("{}: {}", e.instance_path, e))
            .collect::<Vec<_>>())
    );

    // Verify a service with record.revision also validates.
    let with_rev = service_with_revision("status", "submittedAt");
    assert!(
        compiled.is_valid(&with_rev),
        "service with record.revision failed schema validation: {:?}",
        compiled.validate(&with_rev).err().map(|errs| errs
            .map(|e| format!("{}: {}", e.instance_path, e))
            .collect::<Vec<_>>())
    );
}

// A second copy of the service, so that both packs name the record alike.
fn with_archive() -> tempfile::TempDir {
    let temp = installation();
    let root = temp.path();
    let mut pins = read_yaml(&root.join("dependencies.yaml"));
    pins["releases"]["archive"] = pins["releases"]["copies"].clone();
    fs::write(root.join("dependencies.yaml"), pins.to_string()).unwrap();
    fs::create_dir(root.join("packs/archive")).unwrap();
    for name in ["service.yaml", "actions.contract.json", "pack.yaml"] {
        fs::copy(
            root.join("packs/copies").join(name),
            root.join("packs/archive").join(name),
        )
        .unwrap();
    }
    temp
}

fn decided_by(pack: &str) -> Value {
    let mut choices = journey(14, "intake");
    choices["placements"].as_array_mut().unwrap().truncate(2);
    choices["placements"][1]["offer"] = json!(format!("{pack}.decision"));
    choices["endings"][0] = ending("end-1", "work-2", "approved", "Copy approved", "central");
    choices
}

fn correction(report: &Value, exit: &str) -> Value {
    let points = report["points"].as_array().unwrap();
    let point = points
        .iter()
        .find(|p| p["from"] == "work-2" && p["exit"] == exit)
        .unwrap();
    point["correction"].clone()
}

#[test]
fn a_correction_wait_is_offered_only_after_a_read_of_the_same_pack() {
    let temp = with_archive();
    for (pack, offered) in [("copies", true), ("archive", false)] {
        let mut choices = decided_by(pack);
        choices["placements"][1]
            .as_object_mut()
            .unwrap()
            .remove("correctionWaitSeconds");
        choices["endings"][2]["exit"] = json!("changes-requested");
        let report = plan(temp.path(), &choices, true);
        assert_eq!(
            correction(&report, "changes-requested")["read"] == "work-1",
            offered,
            "{pack}"
        );
    }
}

#[test]
fn a_saved_wait_after_a_read_of_another_pack_opens_with_its_repair() {
    let temp = with_archive();
    let root = temp.path();
    let choices = decided_by("archive");
    let planned = plan(root, &choices, true);
    save(root, &planned);
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["choices"], choices);
    assert_eq!(opened["files"], planned["files"]);
    assert_eq!(
        correction(&opened, "correction-overdue")["waitSeconds"],
        14 * DAY
    );
    // The wait stays visible. The decision names the information it lacks.
    assert_eq!(opened["rehearsalBlocker"], "missing-input");
    assert_eq!(
        opened["missingInputs"],
        json!([{"id": "work-2", "roles": ["copy-request"]}])
    );
    let example = base_example("approved", Vec::new(), Some("end-1"), "central");
    let refused = try_example(root, &example, false);
    let finding = &refused["diagnostics"][0];
    let message = finding["message"].as_str().unwrap();
    assert!(
        message.contains("needs \"Proposed copy request\""),
        "{finding}"
    );
    let repair = finding["suggestedAction"].as_str().unwrap();
    assert!(
        repair.contains("Put the step that supplies it before this one on every way"),
        "{finding}"
    );
    // With the decision of the pack that read the record, the wait can run.
    let repaired = plan(root, &decided_by("copies"), true);
    assert!(repaired.get("rehearsalBlocker").is_none(), "{repaired}");
    assert_eq!(
        repaired["choices"]["placements"][1]["correctionWaitSeconds"],
        14 * DAY
    );
}
