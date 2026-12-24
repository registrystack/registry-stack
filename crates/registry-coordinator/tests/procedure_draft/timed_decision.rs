// SPDX-License-Identifier: Apache-2.0
//! The office's sample decision stays the same while the owner changes how
//! long the procedure waits. The owner predicts the route again each time.
use super::{
    officer_decision::{
        alone, example, examples, install, installation, journey, promote, read_yaml, try_example,
        vary,
    },
    plan, run, save, words, workflow_file,
};
use serde_json::{json, Value};
use std::{fs, path::Path};

const DAY: u32 = 86_400;

// The office approves this application a given time after it was asked.
fn later(after: u32) -> Value {
    let mut timed = example("day-ten", &["approved", "paid"], ("end-1", "central"));
    timed["reads"][0]["response"] = json!({"status":"approved","afterSeconds":after});
    timed
}

// The owner now predicts that the procedure stops waiting first. The officer's
// sample is untouched, and the fee that no longer applies is kept beside it.
fn overtaken(mut timed: Value) -> Value {
    let fee = timed["reads"].as_array_mut().unwrap().pop().unwrap();
    timed["reads"][0]["result"] = json!("pending-at-limit");
    timed["comparisonReads"] = json!([fee]);
    timed["ending"] = json!("end-7");
    timed["office"] = json!("coastal");
    timed
}

fn waiting(days: u32) -> Value {
    let mut choices = journey();
    choices["placements"][0]["waitSeconds"] = json!(days * DAY);
    choices
}

fn with(timed: &Value) -> Vec<Value> {
    let mut all = examples();
    all.push(timed.clone());
    all
}

fn wait_limit(report: &Value, days: u32) {
    let diagram = report["files"]["procedure.bpmn"].as_str().unwrap();
    assert!(diagram.contains(&format!("P{days}D")), "{days} days");
}

#[test]
fn the_same_day_ten_decision_is_predicted_again_whenever_the_wait_changes() {
    let approved = later(10 * DAY);
    let missed = overtaken(approved.clone());
    let mut current = installation();
    let mut choices = waiting(14);
    let mut request = None;
    let mut decisions = Vec::new();
    for (version, days) in [14, 8, 7, 14].into_iter().enumerate() {
        let root = current.path();
        choices["placements"][0]["waitSeconds"] = json!(days * DAY);
        let report = plan(root, &choices, true);
        wait_limit(&report, days);
        // Changing the wait changes nothing that the office receives.
        let sent = workflow_file(&report)["workflow"]["bindings"]["work-1"]["input"].clone();
        assert_eq!(*request.get_or_insert_with(|| sent.clone()), sent);
        save(root, &report);
        let saved = run(root, "author", &["--draft"], true);
        assert_eq!(saved["choices"], report["choices"]);

        let (right, wrong) = if days == 14 {
            (&approved, &missed)
        } else {
            (&missed, &approved)
        };
        // Coordinator never corrects a prediction. The earlier pass no longer
        // counts, and only the owner can say where the case goes now.
        try_example(root, wrong, false);
        promote(root, &with(wrong), false);
        let tried = try_example(root, right, true);
        assert_eq!(tried["case"]["outcome"], right["ending"]);
        assert_eq!(tried["case"]["followUp"], right["office"]);

        // Review the prediction in the draft, then save the checked version.
        choices["examples"] = json!(with(right));
        let report = plan(root, &choices, true);
        save(root, &report);
        let kept = run(root, "author", &["--draft"], true);
        assert_eq!(kept["choices"]["examples"], choices["examples"]);
        let checked = install(&promote(root, &with(right), true)["files"]);
        let root = checked.path();
        let valid = run(root, "check", &["--deny-warnings"], true);
        assert_eq!(valid["workflowVersion"], (version + 1).to_string());
        let tests = run(root, "test", &[], true);
        assert_eq!(tests["fixtures"].as_array().unwrap().len(), 8);

        let reopened = run(root, "author", &["--draft"], true);
        let mut kept = reopened["choices"]["examples"].as_array().unwrap().clone();
        let mut expected = with(right);
        for list in [&mut kept, &mut expected] {
            list.sort_by_key(|example| example["id"].to_string());
        }
        assert_eq!(kept, expected);
        let recorded = read_yaml(&root.join("fixtures/day-ten.yaml"));
        decisions.push(recorded["waits"]["wait-work-1"]["value"].clone());
        choices = reopened["choices"].clone();
        current = checked;
    }
    assert_eq!(decisions[0]["completedAt"], "2026-01-11T00:00:00Z");
    assert!(decisions.iter().all(|decision| *decision == decisions[0]));
}

fn tried(root: &Path, input: &Value) -> Value {
    fs::write(root.join("example.json"), input.to_string()).unwrap();
    run(root, "author", &["--example"], true)["case"]["outcome"].clone()
}

#[test]
fn a_decision_counts_at_the_limit_and_not_one_second_later() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &waiting(7), true));
    let limit = 7 * DAY;
    let mistimed = |input: &Value, reason: &str| {
        let report = try_example(root, input, false);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["path"], "/expect/reads/0/result", "{report}");
        assert!(
            finding["message"].as_str().unwrap().contains(reason),
            "{report}"
        );
    };
    for on_time in [1, limit - 1, limit] {
        assert_eq!(tried(root, &later(on_time)), "end-1", "{on_time}");
        mistimed(&overtaken(later(on_time)), "recorded in time");
    }
    for late in [limit + 1, 10 * DAY] {
        assert_eq!(tried(root, &overtaken(later(late))), "end-7", "{late}");
        mistimed(&later(late), "recorded after this wait ended");
    }
    // A wrong fee request is about the fee, not the time of the decision.
    let mut wrong = later(DAY);
    wrong["reads"][1]["query"]["application"] = json!("application-22");
    let report = try_example(root, &wrong, false);
    assert_eq!(
        report["diagnostics"][0]["path"], "/expect/reads/1",
        "{report}"
    );
    assert!(
        !report["diagnostics"][0].to_string().contains("recorded"),
        "{report}"
    );
}

#[test]
fn a_sample_decision_must_agree_with_the_predicted_result() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &waiting(14), true));
    let refused = |edit: &dyn Fn(&mut Value)| {
        let mut timed = later(10 * DAY);
        edit(&mut timed);
        try_example(root, &timed, false)
    };
    for after in [
        json!(0),
        json!(-1),
        json!(1.5),
        json!("864000"),
        json!(31_536_001),
    ] {
        refused(&|e| e["reads"][0]["response"]["afterSeconds"] = after.clone());
    }
    // The owner can predict the decision or that time runs out, nothing else.
    refused(&|e| e["reads"][0]["response"]["status"] = json!("rejected"));
    for status in ["answered", "pending-at-limit", "grant"] {
        refused(&|e| e["reads"][0]["response"]["status"] = json!(status));
    }
    // A read has no office to wait for.
    refused(&|e| {
        e["reads"][1]["response"] = json!({"status":"paid","afterSeconds":DAY});
    });
}

#[test]
fn every_status_can_be_recorded_later() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &waiting(14), true));
    for (status, ending, office) in [
        ("rejected", "end-3", "central"),
        ("changes-requested", "end-4", "intake"),
        ("cancelled", "end-5", "intake"),
        ("superseded", "end-6", "intake"),
    ] {
        let mut timed = example("later", &[status], (ending, office));
        timed["reads"][0]["response"] = json!({"status":status,"afterSeconds":3 * DAY});
        assert_eq!(tried(root, &timed), ending);
    }
}

#[test]
fn retained_samples_never_answer_a_read_or_count_as_coverage() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &waiting(7), true));
    let late = overtaken(later(10 * DAY));

    // A sample is not a reply, so a route that needs it still fails.
    let mut unanswered = later(DAY);
    let fee = unanswered["reads"].as_array_mut().unwrap().pop().unwrap();
    unanswered["comparisonReads"] = json!([fee]);
    try_example(root, &unanswered, false);

    // Its value changes nothing about the run.
    let mut unpaid = late.clone();
    unpaid["comparisonReads"][0]["result"] = json!("unpaid");
    assert_eq!(tried(root, &unpaid), "end-7");

    // Without a prediction for Ready to issue, the sample cannot supply it.
    let mut partial = with(&late);
    partial.retain(|example| example["id"] != "approved");
    let report = promote(root, &partial, false);
    assert!(
        report.to_string().contains("reaches each ending"),
        "{report}"
    );

    let refused = |edit: &dyn Fn(&mut Value)| {
        let mut changed = late.clone();
        edit(&mut changed);
        try_example(root, &changed, false);
    };
    refused(&|e| e["comparisonReads"] = json!([]));
    refused(&|e| {
        let copy = e["comparisonReads"][0].clone();
        e["comparisonReads"].as_array_mut().unwrap().push(copy);
    });
    // One activity is either on the predicted route or beside it.
    refused(&|e| e["comparisonReads"][0] = e["reads"][0].clone());
    refused(&|e| e["comparisonReads"][0]["id"] = json!("work-9"));
    refused(&|e| e["comparisonReads"][0]["result"] = json!("waived"));
    refused(&|e| e["comparisonReads"][0]["query"] = json!({"applicant":"application-21"}));
}

// The office approved, but this procedure had already stopped waiting.
#[test]
fn a_late_approval_covers_no_decision_and_not_the_approval() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &waiting(7), true));
    let mut only_late = examples();
    only_late.retain(|e| !["approved", "unpaid", "undecided"].contains(&e["id"].as_str().unwrap()));
    only_late.push(overtaken(later(10 * DAY)));
    let report = promote(root, &only_late, false);
    let missing = report["diagnostics"][0]["message"].as_str().unwrap();
    assert!(
        words(&report["diagnostics"][0]).contains("work-1"),
        "{report}"
    );
    assert!(missing.contains("approved"), "{report}");
    assert!(!missing.contains("pending-at-limit"), "{report}");
    // The late approval is a valid example of no decision in time.
    let mut complete = examples();
    complete.retain(|e| e["id"] != "undecided");
    complete.push(overtaken(later(10 * DAY)));
    promote(root, &complete, true);
}

// Missing the limit does not excuse a sample for another request or policy.
#[test]
fn a_late_decision_still_belongs_to_the_accepted_request() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &waiting(7), true));
    let late = overtaken(later(10 * DAY));
    let checked = alone(&promote(root, &with(&late), true)["files"]);
    let root = checked.path();
    let path = root.join("fixtures/day-ten.yaml");
    let original = read_yaml(&path);
    let refused = |field: &str, edit: &dyn Fn(&mut Value)| {
        let mut fixture = original.clone();
        edit(&mut fixture["waits"]["wait-work-1"]["value"]);
        fs::write(&path, fixture.to_string()).unwrap();
        let report = run(root, "test", &[], false).to_string();
        assert!(report.contains(field), "{field}: {report}");
    };
    refused("policy", &|r| {
        r["policy"]["id"] = json!("coastal-permit-decision")
    });
    refused("policy", &|r| {
        r["policy"]["digest"] = json!(format!("sha256:{:064x}", 7))
    });
    refused("subject", &|r| r["subject"]["version"] = json!("4"));
    refused("requestId", &|r| {
        r["requestId"] = json!("00000000-0000-4000-8000-0000000000ff");
    });
    refused("submissionDigest", &|r| {
        r["submissionDigest"] = json!(format!("sha256:{:064x}", 8));
    });
    // Nobody reads a late result, so it may have expired by then.
    let mut expired = original.clone();
    expired["waits"]["wait-work-1"]["at"] = json!("2027-01-01T00:00:00Z");
    fs::write(&path, expired.to_string()).unwrap();
    run(root, "test", &[], true);
    // An approval carries no information, however late it is.
    refused("wait-work-1", &|r| {
        r["result"] = json!({"conditions":"none"})
    });

    // A sample may not claim an activity that the case already visits.
    let mut fixture = original.clone();
    fixture["comparisonReads"][0]["id"] = json!("work-1");
    fs::write(&path, fixture.to_string()).unwrap();
    let report = run(root, "check", &[], false);
    assert_eq!(report["diagnostics"][0]["path"], "/comparisonReads/0/id");
}

// A second office decides after the first. The procedure allows 30 days, and
// the two waits of 14 and 20 days each fit but do not fit together.
fn two_decisions() -> Value {
    let mut choices = journey();
    let mut second = choices["placements"][0].clone();
    second["id"] = json!("work-3");
    second["from"] = json!("work-1");
    second["exit"] = json!("approved");
    second["office"] = json!("coastal");
    second["waitSeconds"] = json!(20 * DAY);
    choices["placements"][1]["from"] = json!("work-3");
    choices["placements"]
        .as_array_mut()
        .unwrap()
        .insert(1, second);
    choices["joins"] = json!([
        {"from":"work-3","exit":"rejected","to":"end-3"},
        {"from":"work-3","exit":"changes-requested","to":"end-4"},
        {"from":"work-3","exit":"cancelled","to":"end-5"},
        {"from":"work-3","exit":"superseded","to":"end-6"},
        {"from":"work-3","exit":"pending-at-limit","to":"end-7"}
    ]);
    choices
}

// The first office approves, and the second has its own result.
fn second_result(id: &str, result: &str, end: (&str, &str)) -> Value {
    let mut input = example(id, &["approved"], end);
    let mut again = input["reads"][0].clone();
    again["id"] = json!("work-3");
    again["result"] = json!(result);
    input["reads"].as_array_mut().unwrap().push(again);
    input
}

fn route(first: u32, second: u32) -> Value {
    let mut input = second_result("day-ten", "approved", ("end-1", "central"));
    for (index, after) in [first, second].into_iter().enumerate() {
        input["reads"][index]["response"] = json!({"status":"approved","afterSeconds":after});
    }
    let fee = later(1)["reads"][1].clone();
    input["reads"].as_array_mut().unwrap().push(fee);
    input
}

// The owner now predicts that the whole procedure ends during the second
// decision. The office of that deadline takes over, and nothing else happens.
fn expired(mut input: Value) -> Value {
    let fee = input["reads"].as_array_mut().unwrap().pop().unwrap();
    input["reads"][1]["result"] = json!("procedure-deadline");
    input["comparisonReads"] = json!([fee]);
    input.as_object_mut().unwrap().remove("ending");
    input["office"] = json!("intake");
    input
}

// Two offices can each answer in time and still use up the whole procedure.
#[test]
fn a_route_that_reaches_the_procedure_deadline_says_so() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &two_decisions(), true));
    assert_eq!(tried(root, &route(10 * DAY, 20 * DAY - 1)), "end-1");
    // Both decisions meet their own limits. Together they take 31 days of 30.
    let report = try_example(root, &route(12 * DAY, 19 * DAY), false);
    let finding = &report["diagnostics"][0];
    assert!(
        finding["message"]
            .as_str()
            .unwrap()
            .contains("reached its deadline"),
        "{report}"
    );
    assert_eq!(finding["path"], "/expect/reads/1/result", "{report}");
}

// A sample that is only kept must still make sense when it is used again.
#[test]
fn a_retained_sample_holds_only_what_its_activity_can_return() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &waiting(7), true));
    let kept = overtaken(later(10 * DAY));
    for (field, value) in [
        ("output", json!({"reference":"x"})),
        ("output", json!({})),
        ("echo", json!({"other":"application-21"})),
        ("pending", json!(3)),
        ("observations", json!({"code":"x"})),
        ("response", json!({"status":"approved","afterSeconds":1})),
    ] {
        let mut input = kept.clone();
        input["comparisonReads"][0][field] = value;
        let report = try_example(root, &input, false);
        assert!(
            report.to_string().contains("comparison sample"),
            "{field}: {report}"
        );
    }
    // YAML would fold these two characters, so they could not be read back.
    for separator in ['\u{2028}', '\u{2029}'] {
        let mut input = kept.clone();
        input["comparisonReads"][0]["query"]["application"] =
            json!(format!("application{separator}21"));
        try_example(root, &input, false);
    }
}

#[test]
fn an_example_can_end_at_the_procedure_deadline() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &two_decisions(), true));
    let refused = |input: &Value| {
        let report = try_example(root, input, false);
        report["diagnostics"][0].clone()
    };
    // The first office uses 12 of the 30 days. The deadline wins a tie.
    for (second, on_time) in [(18 * DAY - 1, true), (18 * DAY, false), (19 * DAY, false)] {
        let (right, wrong) = if on_time {
            (route(12 * DAY, second), expired(route(12 * DAY, second)))
        } else {
            (expired(route(12 * DAY, second)), route(12 * DAY, second))
        };
        let report = try_example(root, &right, true);
        if !on_time {
            let case = &report["case"];
            assert_eq!(case["state"], "deadline-exceeded", "{report}");
            assert_eq!(case["outcome"], Value::Null, "{report}");
            assert_eq!(case["followUp"], "intake", "{report}");
            assert_eq!(
                case["path"],
                json!([
                    "work-1",
                    "wait-work-1",
                    "result-work-1",
                    "work-3",
                    "wait-work-3"
                ])
            );
        }
        let finding = refused(&wrong);
        let reason = if on_time {
            "continued before"
        } else {
            "reached its deadline"
        };
        assert!(
            finding["message"].as_str().unwrap().contains(reason),
            "{finding}"
        );
        assert_eq!(finding["path"], "/expect/reads/1/result", "{finding}");
    }

    // The second office may also never decide. Its own limit comes later here,
    // at the same moment, or earlier.
    let mut silent = expired(route(12 * DAY, DAY));
    silent["reads"][1]
        .as_object_mut()
        .unwrap()
        .remove("response");
    for (first, expires) in [(12 * DAY, true), (10 * DAY, true), (10 * DAY - 1, false)] {
        silent["reads"][0]["response"]["afterSeconds"] = json!(first);
        let mut waited = silent.clone();
        waited["reads"][1]["result"] = json!("pending-at-limit");
        waited["ending"] = json!("end-7");
        waited["office"] = json!("coastal");
        let (right, wrong) = if expires {
            (&silent, &waited)
        } else {
            (&waited, &silent)
        };
        try_example(root, right, true);
        let finding = refused(wrong);
        let reason = if expires {
            "reached its deadline"
        } else {
            "continued before"
        };
        assert!(
            finding["message"].as_str().unwrap().contains(reason),
            "{first}: {finding}"
        );
        assert_eq!(finding["path"], "/expect/reads/1/result", "{finding}");
    }
}

#[test]
fn a_prediction_of_the_procedure_deadline_is_one_clear_choice() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &two_decisions(), true));
    let right = expired(route(12 * DAY, 19 * DAY));
    let refused = |reason: &str, edit: &dyn Fn(&mut Value)| {
        let mut input = right.clone();
        edit(&mut input);
        let report = try_example(root, &input, false);
        assert!(
            report["diagnostics"][0]["message"]
                .as_str()
                .unwrap()
                .contains(reason),
            "{reason}: {report}"
        );
    };
    // No ending is reached, and an example without one predicts the deadline.
    refused("has no ending", &|e| e["ending"] = json!("end-1"));
    refused("has no ending", &|e| {
        e["reads"][1]["result"] = json!("approved")
    });
    // Only the last activity can still be open, and only a decision.
    refused("last", &|e| {
        e["reads"][0]["result"] = json!("procedure-deadline")
    });
    refused("last", &|e| {
        let mut fee = e["comparisonReads"][0].clone();
        fee["result"] = json!("procedure-deadline");
        e["reads"].as_array_mut().unwrap().push(fee);
        e.as_object_mut().unwrap().remove("comparisonReads");
    });
    // The owner names the office of the whole procedure, not of an ending.
    refused("office", &|e| {
        e.as_object_mut().unwrap().remove("office");
    });
    for office in ["central", "coastal"] {
        refused("follow-up", &|e| e["office"] = json!(office));
    }
    // A procedure without that duty cannot be tried at all.
    let mut choices = two_decisions();
    choices.as_object_mut().unwrap().remove("deadlineFollowUp");
    save(root, &plan(root, &choices, true));
    refused("deadline", &|_| {});
}

/// The time for the whole case can bring a warning. The owner decides about it,
/// and the saved version stays readable, also one that was saved before
/// Coordinator had the warning.
#[test]
fn a_saved_procedure_with_a_long_case_can_be_checked_and_opened_again() {
    let temp = installation();
    let root = temp.path();
    let mut choices = journey();
    choices["limitSeconds"] = json!(100 * DAY);
    save(root, &plan(root, &choices, true));
    let refused = promote(root, &examples(), false);
    assert_eq!(refused["diagnostics"][0]["code"], "coordinator.case.long");

    let promoted = run(root, "author", &["--promote"], true);
    let checked = install(&promoted["files"]);
    let report = run(checked.path(), "check", &[], true);
    assert_eq!(report["diagnostics"][0]["code"], "coordinator.case.long");
    let reopened = run(checked.path(), "author", &["--draft"], true);
    assert_eq!(reopened["choices"]["limitSeconds"], 100 * DAY);
}

#[test]
fn an_owner_hears_which_waits_can_take_longer_than_the_procedure() {
    let temp = installation();
    let root = temp.path();
    let long = |report: &Value| {
        let found = report["diagnostics"].as_array().unwrap().iter();
        let found = found.filter(|w| w["code"] == "coordinator.wait.longer-than-case");
        found.cloned().collect::<Vec<_>>()
    };
    let mut choices = two_decisions();
    // 14 and 20 days, and one second more than both.
    choices["limitSeconds"] = json!(34 * DAY + 1);
    assert!(long(&plan(root, &choices, true)).is_empty());
    choices["limitSeconds"] = json!(34 * DAY);
    let report = plan(root, &choices, true);
    let found = long(&report);
    assert_eq!(found.len(), 1, "{report}");
    assert_eq!(found[0]["path"], "/limitSeconds");
    assert_eq!(found[0]["source"]["file"], "choices.json");
    let message = found[0]["message"].as_str().unwrap();
    assert!(
        message.contains("up to 34 days, and the whole procedure has 34 days: \""),
        "{message}"
    );
    let places = found[0]["related"].as_array().unwrap().iter();
    let places = places.map(|place| (place["message"].clone(), place["path"].clone()));
    assert_eq!(
        places.collect::<Vec<_>>(),
        [
            (json!("work-1"), json!("/placements/0/waitSeconds")),
            (json!("work-3"), json!("/placements/1/waitSeconds"))
        ]
    );
    // Opening the draft and trying a case say the same.
    save(root, &report);
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(long(&opened), found);
    let tried = try_example(root, &route(10 * DAY, 20 * DAY - 1), true);
    assert_eq!(long(&tried), found);
}

#[test]
fn a_deadline_example_covers_no_decision_work_or_ending() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &two_decisions(), true));
    let mut all = examples();
    all.retain(|e| !["approved", "unpaid"].contains(&e["id"].as_str().unwrap()));
    for (id, fee, end) in [
        ("approved", "paid", ("end-1", "central")),
        ("unpaid", "unpaid", ("end-2", "intake")),
    ] {
        let mut input = second_result(id, "approved", end);
        let mut read = later(1)["reads"][1].clone();
        read["result"] = json!(fee);
        input["reads"].as_array_mut().unwrap().push(read);
        all.push(input);
    }
    for (id, result, end) in [
        ("second-rejected", "rejected", ("end-3", "central")),
        ("second-changes", "changes-requested", ("end-4", "intake")),
        ("second-cancelled", "cancelled", ("end-5", "intake")),
        ("second-superseded", "superseded", ("end-6", "intake")),
        ("second-undecided", "pending-at-limit", ("end-7", "coastal")),
    ] {
        all.push(second_result(id, result, end));
    }
    let mut late = expired(route(12 * DAY, 19 * DAY));
    late["id"] = json!("both-slow");
    all.push(late.clone());
    let mut silent = late.clone();
    silent["id"] = json!("second-silent");
    silent["reads"][1]
        .as_object_mut()
        .unwrap()
        .remove("response");
    all.push(silent);

    // A sample kept from an earlier prediction of the deadline is not one now.
    let rejected = all.iter_mut().find(|e| e["id"] == "rejected").unwrap();
    rejected["comparisonReads"] = json!([late["reads"][1]]);

    // The office approved, but nobody saw where that approval leads.
    let without = |gone: &[&str]| {
        let mut most = all.clone();
        most.retain(|e| !gone.contains(&e["id"].as_str().unwrap()));
        words(&promote(root, &most, false)["diagnostics"][0])
    };
    let missing = without(&["approved", "unpaid"]);
    assert!(
        missing.contains("work-3") && missing.contains("approved"),
        "{missing}"
    );
    let missing = without(&["second-undecided"]);
    assert!(
        missing.contains("work-3") && missing.contains("pending-at-limit"),
        "{missing}"
    );
    assert!(without(&["unpaid"]).contains("each ending"));

    // Both offices can take their full time, and the case has less than that.
    let refused = promote(root, &all, false);
    assert_eq!(refused["diagnostics"].as_array().unwrap().len(), 1);
    assert_eq!(
        refused["diagnostics"][0]["code"],
        "coordinator.wait.longer-than-case"
    );
    let promoted = run(root, "author", &["--promote"], true);
    let checked = install(&promoted["files"]);
    let root = checked.path();
    run(root, "check", &[], true);
    let tested = run(root, "test", &[], true);
    assert_eq!(tested["fixtures"].as_array().unwrap().len(), all.len());
    let fixture = read_yaml(&root.join("fixtures/both-slow.yaml"));
    assert_eq!(fixture["expect"]["state"], "deadline-exceeded");
    assert_eq!(fixture["expect"]["outcome"], json!({"type":"none"}));
    assert_eq!(fixture["expect"]["workflowElapsedSeconds"], 30 * DAY);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["choices"]["examples"], json!(all));

    // A deadline that comes sooner than predicted is named where it came.
    let standalone = alone(&promoted["files"]);
    let mut later_stop = fixture.clone();
    later_stop["expect"]["path"]
        .as_array_mut()
        .unwrap()
        .push(json!("result-work-3"));
    fs::write(
        standalone.path().join("fixtures/both-slow.yaml"),
        later_stop.to_string(),
    )
    .unwrap();
    let report = run(standalone.path(), "test", &[], false);
    let finding = &report["diagnostics"][0];
    assert_eq!(finding["path"], "/waits/wait-work-3", "{report}");
    assert!(
        finding["message"]
            .as_str()
            .unwrap()
            .contains("reached its deadline"),
        "{report}"
    );

    // Reopening never turns an edited fixture into another prediction.
    let path = root.join("fixtures/both-slow.yaml");
    for (pointer, value) in [
        ("/expect/state", json!("completed")),
        ("/expect/workflowElapsedSeconds", json!(30 * DAY - 1)),
        ("/expect/followUp", json!("central")),
        ("/expect/outcome", json!({"type":"named","value":"end-7"})),
    ] {
        let mut edited = fixture.clone();
        *edited.pointer_mut(pointer).unwrap() = value;
        fs::write(&path, edited.to_string()).unwrap();
        run(root, "author", &["--draft"], false);
    }
}

// The reminder belongs to the second decision, 7 days after it was asked.
#[test]
fn a_reminder_is_expected_only_when_due_before_the_procedure_deadline() {
    let temp = installation();
    let root = temp.path();
    let path = root.join("dependencies.yaml");
    let mut dependencies = read_yaml(&path);
    dependencies["workLists"]["coastal"]["reminder"] = json!({
        "connection":"notices","senderProfile":"transactional",
        "to":{"email":"coastal@example.invalid"},"locale":"en",
        "template":{"id":"check-current-reviews","version":"1"}
    });
    fs::write(&path, dependencies.to_string()).unwrap();
    let mut choices = two_decisions();
    choices["limitSeconds"] = json!(21 * DAY);
    choices["placements"][1]["reminderAfterSeconds"] = json!(7 * DAY);
    save(root, &plan(root, &choices, true));
    for (first, due) in [(14 * DAY - 1, true), (14 * DAY, false)] {
        let mut input = expired(route(first, 19 * DAY));
        try_example(root, &input, !due);
        input["reads"][1]["reminder"] = json!("accepted");
        try_example(root, &input, due);
    }

    // A decision 10 seconds after the reminder is on time, but the read that
    // finds it comes 30 seconds after the reminder. The deadline still wins.
    for (left, expires) in [(31, false), (30, true)] {
        let mut input = route(14 * DAY - left, 7 * DAY + 10);
        input["reads"][1]["reminder"] = json!("accepted");
        let late = expired(input.clone());
        try_example(root, &input, !expires);
        try_example(root, &late, expires);
    }
}

// Three offices in a row. The owner expects the deadline during the third
// decision, but the second one already uses up the time.
#[test]
fn a_deadline_that_comes_sooner_points_to_the_decision_it_interrupts() {
    let temp = installation();
    let root = temp.path();
    vary(root, |service| {
        let offices = &mut service["offers"]["decision"]["review"]["offices"];
        offices["intake"] = offices["central"].clone();
        offices["intake"]["policy"]["id"] = json!("intake-permit-decision");
    });
    let mut choices = two_decisions();
    let mut third = choices["placements"][1].clone();
    third["office"] = json!("intake");
    third["id"] = json!("work-4");
    third["from"] = json!("work-3");
    choices["placements"][2]["from"] = json!("work-4");
    choices["placements"]
        .as_array_mut()
        .unwrap()
        .insert(2, third);
    let mut joins = choices["joins"].as_array().unwrap().clone();
    for join in choices["joins"].as_array().unwrap() {
        let mut again = join.clone();
        again["from"] = json!("work-4");
        joins.push(again);
    }
    choices["joins"] = json!(joins);
    save(root, &plan(root, &choices, true));
    let stops_in_third = |second: u32| {
        let mut input = expired(route(12 * DAY, second));
        let mut open = input["reads"][1].clone();
        open["id"] = json!("work-4");
        input["reads"][1]["result"] = json!("approved");
        input["reads"].as_array_mut().unwrap().push(open);
        input
    };
    try_example(root, &stops_in_third(12 * DAY), true);
    let report = try_example(root, &stops_in_third(18 * DAY), false);
    let finding = &report["diagnostics"][0];
    assert_eq!(finding["path"], "/expect/reads/1/result", "{report}");
    assert!(
        finding["message"]
            .as_str()
            .unwrap()
            .contains("reached its deadline"),
        "{report}"
    );
}
