// SPDX-License-Identifier: Apache-2.0
//! An overdue correction can lead to more work, like any other result. It never
//! leads to the approved action without a new decision.
use super::{
    disposition::{
        action_contract, install_service, service_with_second_subject_and_decision, standalone,
        write_files, OTHER, POLICY_DIGEST, RECORD,
    },
    officer_decision::{promote, try_example},
    plan,
    repeated_checks::{
        answer, corrected_after_a_question, decide, ending, example, first_round, installation,
        journey, overdue_read, point, read, refused, service, site,
    },
    run, save, words,
};
use serde_json::{json, Value};
use std::fs;

const DAY: u32 = 86_400;

/// Ask for the reason of the delay. With a valid one, another office decides on
/// the version that the first office returned.
fn reasoned() -> Value {
    let mut edit = journey();
    let placements = edit["placements"].as_array_mut().unwrap();
    placements.extend([
        json!({"id": "work-6", "offer": "copies.late-reason", "from": "work-4",
            "exit": "correction-overdue", "office": "intake", "waitSeconds": 5 * DAY}),
        json!({"id": "work-7", "offer": "copies.decision", "from": "work-6", "exit": "valid",
            "office": "intake", "waitSeconds": 5 * DAY}),
        json!({"id": "work-8", "offer": "copies.record-approval", "from": "work-7",
            "exit": "approved"}),
    ]);
    let endings = edit["endings"].as_array_mut().unwrap();
    endings[2] = ending("end-3", "work-6", "not-valid", "No valid reason");
    endings.push(ending(
        "end-11",
        "work-6",
        "pending-at-limit",
        "No answer about the delay",
    ));
    let joins = edit["joins"].as_array_mut().unwrap();
    for (from, exit, to) in [
        ("work-6", "closed-without-answer", "end-4"),
        ("work-8", "next", "end-1"),
        ("work-7", "rejected", "end-2"),
        ("work-7", "changes-requested", "end-2"),
        ("work-7", "cancelled", "end-4"),
        ("work-7", "superseded", "end-5"),
        ("work-7", "pending-at-limit", "end-6"),
    ] {
        joins.push(json!({"from": from, "exit": exit, "to": to}));
    }
    edit
}

fn overdue(id: &str, more: &[Value], ending: &str) -> Value {
    let mut reads = vec![
        read(1),
        site(1, "clear", None),
        decide(1, "changes-requested"),
        overdue_read(),
    ];
    reads.extend_from_slice(more);
    example(id, &reads, ending)
}

fn again(result: &str) -> Vec<Value> {
    let mut decision = decide(1, result);
    decision["id"] = json!("work-7");
    vec![answer("work-6", 1, "valid"), decision]
}

fn examples() -> Vec<Value> {
    let mut examples = first_round();
    examples.push(corrected_after_a_question());
    let mut approved = again("approved");
    approved.push(
        json!({"id": "work-8", "result": "next", "query": {"requestId": RECORD,
        "proposedCopy": "Copy v1", "recipient": "Applicant A", "disposition": "approved"}}),
    );
    examples.push(overdue("reason-accepted", &approved, "end-1"));
    examples.push(overdue(
        "reason-refused",
        &[answer("work-6", 1, "not-valid")],
        "end-3",
    ));
    let silent = answer("work-6", 1, "pending-at-limit");
    examples.push(overdue("reason-unanswered", &[silent], "end-11"));
    let closed = answer("work-6", 1, "closed-without-answer");
    examples.push(overdue("reason-closed", &[closed], "end-4"));
    for (result, end) in [
        ("rejected", "end-2"),
        ("changes-requested", "end-2"),
        ("cancelled", "end-4"),
        ("superseded", "end-5"),
        ("pending-at-limit", "end-6"),
    ] {
        examples.push(overdue(&format!("late-{result}"), &again(result), end));
    }
    // The first decision approves too, and the site may not be acceptable.
    let refused = [
        read(1),
        site(1, "unclear", None),
        answer("work-3", 1, "not-acceptable"),
    ];
    examples.push(example("site-refused", &refused, "end-8"));
    let mut direct = vec![read(1), site(1, "clear", None), decide(1, "approved")];
    let mut record = approved.pop().unwrap();
    record["id"] = json!("work-5");
    direct.push(record);
    examples.push(example("approved", &direct, "end-1"));
    examples
}

#[test]
fn an_office_can_check_the_reason_for_an_overdue_correction() {
    let temp = installation();
    let root = temp.path();
    let open = plan(root, &journey(), true);
    let overdue = point(&open, "work-4", "correction-overdue");
    assert!(overdue.get("endingOnly").is_none(), "{overdue}");
    let offered = overdue["available"].as_array().unwrap();
    let offer = |id: &str| offered.iter().find(|offer| offer["id"] == id).unwrap();
    assert_eq!(offer("copies.late-reason")["missing"], json!([]));
    assert_eq!(
        offer("copies.record-approval")["missing"],
        json!(["decision.approved"])
    );

    let planned = plan(root, &reasoned(), true);
    assert!(planned.get("rehearsalBlocker").is_none(), "{planned}");
    save(root, &planned);
    let tried = try_example(root, examples().last().unwrap(), true);
    assert_eq!(tried["case"]["outcome"], "end-1");

    let promoted = promote(root, &examples(), true);
    let checked = standalone(&promoted["files"]);
    run(checked.path(), "check", &["--deny-warnings"], true);
    run(checked.path(), "test", &[], true);

    let copy = installation();
    write_files(copy.path(), &promoted["files"]);
    let reopened = run(copy.path(), "author", &["--draft"], true);
    assert_eq!(reopened["choices"]["examples"], json!(examples()));
}

#[test]
fn an_overdue_correction_never_leads_to_the_approved_action() {
    let temp = installation();
    let root = temp.path();
    // Neither directly, nor after an answer that is not a decision.
    let mut edit = reasoned();
    edit["joins"] = json!([]);
    edit["endings"] = json!([]);
    edit["placements"].as_array_mut().unwrap().truncate(6);
    for (from, exit) in [("work-4", "correction-overdue"), ("work-6", "valid")] {
        let mut wrong = edit.clone();
        let placements = wrong["placements"].as_array_mut().unwrap();
        if from == "work-4" {
            placements.pop();
        }
        placements.push(json!({"id": "work-7", "offer": "copies.record-approval",
            "from": from, "exit": exit}));
        let report = plan(root, &wrong, false);
        let place = format!(
            "/placements/{}",
            wrong["placements"].as_array().unwrap().len() - 1
        );
        refused(
            &report,
            &place,
            &["work-7", "Record approved disposition", "decision"],
        );
    }

    // A drawing edited by hand is refused when the project is checked.
    save(root, &plan(root, &reasoned(), true));
    let promoted = promote(root, &examples(), true);
    let copy = installation();
    write_files(copy.path(), &promoted["files"]);
    run(copy.path(), "check", &[], true);
    let path = copy.path().join("procedure.bpmn");
    let drawing = fs::read_to_string(&path).unwrap();
    let late = r#"sourceRef="correction-limit-work-4" targetRef="work-6""#;
    assert_eq!(drawing.matches(late).count(), 1);
    let edited = drawing.replace(late, &late.replace("work-6", "work-5"));
    fs::write(&path, edited).unwrap();
    let report = run(copy.path(), "check", &[], false);
    assert!(
        report["diagnostics"]
            .to_string()
            .contains("A route reaches work-5 without approved"),
        "{report}"
    );
}

/// A second decision about the same request, under a policy of its own.
fn with_renewal() -> Value {
    let mut service = service();
    let mut renewal = service["offers"]["decision"].clone();
    renewal["label"] = json!("Decide on the renewal");
    renewal["review"]["offices"] = json!({"central": {"policy":
        {"id": "copy-renewal", "version": "1", "digest": POLICY_DIGEST}}});
    service["offers"]["renewal"] = renewal;
    service
}

/// An office that asks for a correction doubts the version that another office
/// approved. Without the correction, that approval no longer counts.
#[test]
fn an_earlier_approval_ends_with_an_overdue_correction_of_the_same_version() {
    let temp = install_service(&with_renewal(), &action_contract());
    let root = temp.path();
    let with = |exit: &str| {
        let mut edit = journey();
        edit["joins"] = json!([]);
        edit["endings"] = json!([]);
        edit["placements"] = json!([
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {"id": "work-2", "offer": "copies.decision", "from": "work-1", "exit": "next",
             "office": "central", "waitSeconds": DAY},
            {"id": "work-3", "offer": "copies.renewal", "from": "work-2", "exit": "approved",
             "office": "central", "waitSeconds": DAY, "correctionWaitSeconds": DAY},
            {"id": "work-4", "offer": "copies.record-approval", "from": "work-3", "exit": exit}
        ]);
        edit
    };
    // The approval of work-2 still counts on a route without this doubt.
    plan(root, &with("approved"), true);
    refused(
        &plan(root, &with("correction-overdue"), false),
        "/placements/3",
        &["work-4", "Record approved disposition", "decision"],
    );
}

/// Two readings of a record normally hold the same version. An approval given on
/// the other reading ends too, and the repair does not lead back to it.
#[test]
fn an_approval_on_another_reading_of_the_record_ends_too() {
    let temp = install_service(&with_renewal(), &action_contract());
    let root = temp.path();
    let from = |id: &str| json!([{"role": "copy-request", "from": id}]);
    let with = |exit: &str, sources: Option<&str>| {
        let mut edit = journey();
        edit["joins"] = json!([]);
        edit["endings"] = json!([]);
        edit["placements"] = json!([
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {"id": "work-2", "offer": "copies.decision", "from": "work-1", "exit": "next",
             "office": "central", "waitSeconds": DAY},
            {"id": "work-3", "offer": "copies.read-request", "from": "work-2", "exit": "approved"},
            {"id": "work-4", "offer": "copies.renewal", "from": "work-3", "exit": "next",
             "office": "central", "waitSeconds": DAY, "correctionWaitSeconds": DAY,
             "sources": from("work-3")},
            {"id": "work-5", "offer": "copies.record-approval", "from": "work-4", "exit": exit}
        ]);
        if let Some(read) = sources {
            edit["placements"][4]["sources"] = from(read);
        }
        edit
    };
    plan(root, &with("approved", Some("work-1")), true);
    for sources in [Some("work-1"), None] {
        let report = plan(root, &with("correction-overdue", sources), false);
        let repair = "Ask for that decision and place";
        refused(
            &report,
            "/placements/4",
            &["work-5", "Copy approved", repair],
        );
        let repair = &report["diagnostics"][0]["suggestedAction"];
        assert!(!repair.to_string().contains("was approved"), "{report}");
    }
}

#[test]
fn an_office_is_not_asked_twice_about_the_same_version() {
    let temp = installation();
    let root = temp.path();
    let mut edit = reasoned();
    edit["joins"] = json!([]);
    edit["endings"] = json!([]);
    edit["placements"].as_array_mut().unwrap().truncate(6);
    edit["placements"][5] = json!({"id": "work-6", "offer": "copies.decision", "from": "work-4",
        "exit": "correction-overdue", "office": "central", "waitSeconds": DAY});
    let again = |report: &Value| {
        let problems = report["problems"].as_array().unwrap().clone();
        let mut problems = problems.into_iter();
        problems.find(|problem| problem["reason"] == "same-office-again")
    };
    let problem = again(&plan(root, &edit, true)).expect("a problem");
    assert_eq!(problem["path"], "/placements/5/office");
    let said = words(&problem);
    for part in [
        "work-6",
        "work-4",
        "central",
        "same version",
        "another office",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    edit["placements"][5]["office"] = json!("intake");
    assert_eq!(again(&plan(root, &edit, true)), None);

    // One result of a check leads to the same check of the same reading.
    edit["placements"][5] = json!({"id": "work-6", "offer": "copies.site-question",
        "from": "work-3", "exit": "not-acceptable", "office": "intake", "waitSeconds": DAY});
    let problem = again(&plan(root, &edit, true)).expect("a problem");
    assert_eq!(problem["path"], "/placements/5/office");
    let places = problem["related"].as_array().unwrap().iter();
    let named = places.map(|place| place["message"].as_str().unwrap());
    let steps = named.filter(|id| id.starts_with("work-"));
    assert_eq!(steps.collect::<Vec<_>>(), ["work-6", "work-3"]);
}

#[test]
fn work_after_an_overdue_correction_starts_after_that_wait() {
    let temp = installation();
    let root = temp.path();
    let mut edit = reasoned();
    // Fourteen days for the correction and five for the answer.
    edit["limitSeconds"] = json!(18 * DAY);
    let report = plan(root, &edit, true);
    let problems = report["problems"].as_array().unwrap();
    let late = problems
        .iter()
        .find(|p| p["reason"] == "deadline-conflict")
        .unwrap();
    assert_eq!(late["step"], "work-6", "{late}");
}

/// The later reading can still hold the version that the office has decided on.
#[test]
fn the_same_office_deciding_on_a_later_reading_is_pointed_out() {
    let temp = installation();
    let root = temp.path();
    let mut edit = reasoned();
    edit["joins"] = json!([]);
    edit["endings"] = json!([]);
    let placements = edit["placements"].as_array_mut().unwrap();
    placements.truncate(6);
    placements.extend([
        json!({"id": "work-7", "offer": "copies.read-request", "from": "work-6", "exit": "valid"}),
        json!({"id": "work-8", "offer": "copies.site-report", "from": "work-7", "exit": "next",
            "waitSeconds": DAY, "sources": [{"role": "copy-request", "from": "work-7"}]}),
        json!({"id": "work-9", "offer": "copies.decision", "from": "work-8", "exit": "clear",
            "office": "central", "waitSeconds": DAY,
            "sources": [{"role": "copy-request", "from": "work-7"}]}),
    ]);
    let found = |edit: &Value| {
        let report = plan(root, edit, true);
        let diagnostics = report["diagnostics"].as_array().unwrap().clone();
        let mut warnings = diagnostics.into_iter();
        warnings.find(|warning| warning["code"] == "procedure.decision.same-office-again")
    };
    let warning = found(&edit).expect("a warning");
    assert_eq!(warning["severity"], "warning");
    assert_eq!(warning["path"], "/placements/8/office");
    let text = words(&warning);
    for part in [
        "work-9",
        "work-4",
        "central",
        "newer version",
        "another office",
    ] {
        assert!(text.contains(part), "{part}: {warning}");
    }
    edit["placements"][8]["office"] = json!("intake");
    assert_eq!(found(&edit), None);

    // A question goes to its office in the same way.
    edit["joins"] = json!([{"from": "work-3", "exit": "acceptable", "to": "work-4"}]);
    edit["placements"][8] = json!({"id": "work-9", "offer": "copies.site-question",
        "from": "work-8", "exit": "unclear", "office": "intake", "waitSeconds": DAY,
        "sources": [{"role": "copy-request", "from": "work-7"}]});
    let warning = found(&edit).expect("a warning");
    assert_eq!(warning["path"], "/placements/8/office");
    let text = words(&warning);
    for part in ["work-9", "work-3", "intake", "newer version"] {
        assert!(text.contains(part), "{part}: {warning}");
    }
}

const SAME_RECORD: &str = "procedure.decision.same-record";

fn same_record(report: &Value) -> Vec<&Value> {
    let found = report["diagnostics"].as_array().unwrap().iter();
    found.filter(|d| d["code"] == SAME_RECORD).collect()
}

/// The second record is named by another field, so only its identifier shows
/// whether it is the approved one. The case then stops before the office is
/// asked, and an overdue correction cannot leave the first approval in use.
/// The author hears about that stop before a real case meets it.
#[test]
fn an_approval_ends_when_the_doubted_record_turns_out_to_be_the_same() {
    let mut both = with_renewal();
    let second = service_with_second_subject_and_decision();
    for place in ["types", "starts"] {
        both[place] = second[place].clone();
    }
    let mut other = both["offers"]["read-request"].clone();
    other["label"] = json!("Read the second proposed copy request");
    other["record"]["idFrom"]["field"] = json!("otherRequestId");
    both["offers"]["read-other-request"] = other;
    let with = |exit: &str| {
        let mut edit = journey();
        edit["joins"] = json!([]);
        edit["placements"] = json!([
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {"id": "work-2", "offer": "copies.decision", "from": "work-1", "exit": "next",
             "office": "central", "waitSeconds": 5 * DAY},
            {"id": "work-3", "offer": "copies.read-other-request", "from": "work-2",
             "exit": "approved"},
            {"id": "work-4", "offer": "copies.renewal", "from": "work-3", "exit": "next",
             "office": "central", "waitSeconds": 14 * DAY, "correctionWaitSeconds": 14 * DAY,
             "sources": [{"role": "copy-request", "from": "work-3"}]},
            {"id": "work-5", "offer": "copies.record-approval", "from": "work-4", "exit": exit,
             "sources": [{"role": "copy-request", "from": "work-1"}]}
        ]);
        let mut endings = vec![ending("end-1", "work-5", "next", "Approval recorded")];
        let open = [
            ("work-2", "rejected"),
            ("work-2", "changes-requested"),
            ("work-2", "cancelled"),
            ("work-2", "superseded"),
            ("work-2", "pending-at-limit"),
            ("work-4", "approved"),
            ("work-4", "rejected"),
            ("work-4", "correction-overdue"),
            ("work-4", "cancelled"),
            ("work-4", "superseded"),
            ("work-4", "pending-at-limit"),
        ];
        for (from, result) in open {
            if (from, result) != ("work-4", exit) {
                let id = format!("end-{}", endings.len() + 1);
                endings.push(ending(&id, from, result, &format!("{from} {result}")));
            }
        }
        edit["endings"] = json!(endings);
        edit
    };
    let trial = |other: &str, result: &str| {
        let query = json!({"proposedCopy": "Copy v1", "recipient": "Applicant A"});
        let mut second = read(1);
        second["id"] = json!("work-3");
        second["query"]["recordId"] = json!(other);
        second["output"]["requestId"] = json!(other);
        let mut reads = vec![
            read(1),
            json!({"id": "work-2", "query": query, "result": "approved"}),
            second.clone(),
        ];
        if result == "correction-overdue" {
            reads.push(
                json!({"id": "work-4", "query": query, "result": "changes-requested",
                "response": {"status": "changes-requested", "afterSeconds": DAY}}),
            );
            second["result"] = json!(result);
            second["revision"] = json!({"afterSeconds": 14 * DAY});
            reads.push(second);
        } else {
            reads.push(json!({"id": "work-4", "query": query, "result": result}));
        }
        reads.push(
            json!({"id": "work-5", "result": "next", "query": {"requestId": RECORD,
            "proposedCopy": "Copy v1", "recipient": "Applicant A", "disposition": "approved"}}),
        );
        let mut trial = example("second-record", &reads, "end-1");
        trial["start"]["otherRequestId"] = json!(other);
        trial["events"]["copies.submitted"]["/data/otherRequestId"] = json!(other);
        trial
    };
    // An approval of the second record says nothing against the first one.
    for (exit, other, accepted) in [
        ("approved", RECORD, true),
        ("correction-overdue", OTHER, true),
        ("correction-overdue", RECORD, false),
    ] {
        let temp = install_service(&both, &action_contract());
        let root = temp.path();
        let report = plan(root, &with(exit), true);
        let found = same_record(&report);
        assert_eq!(found.len(), usize::from(exit == "correction-overdue"));
        for warning in found {
            assert_eq!(warning["severity"], "warning", "{warning}");
            assert_eq!(warning["path"], "/placements/3", "{warning}");
            assert_eq!(warning["source"]["file"], "choices.json", "{warning}");
            let text = words(warning);
            for part in ["work-4", "work-3", "work-1", "the case stops here"] {
                assert!(text.contains(part), "{part}: {warning}");
            }
        }
        save(root, &report);
        let report = try_example(root, &trial(other, exit), accepted);
        if !accepted {
            let error = &report["diagnostics"][0];
            assert_eq!(error["code"], "coordinator.transform.execution", "{error}");
        }
    }

    // The change that the warning names: act on the first approval, then read.
    let mut edit = with("correction-overdue");
    edit["endings"] = json!([]);
    let placements = edit["placements"].as_array_mut().unwrap();
    let mut action = placements.pop().unwrap();
    action["from"] = json!("work-2");
    action["exit"] = json!("approved");
    placements[2]["from"] = json!("work-5");
    placements[2]["exit"] = json!("next");
    placements.insert(2, action);
    let temp = install_service(&both, &action_contract());
    let report = plan(temp.path(), &edit, true);
    assert!(same_record(&report).is_empty(), "{report}");
}
