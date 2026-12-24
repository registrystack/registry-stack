// SPDX-License-Identifier: Apache-2.0
//! What happens when an office does not answer an owner's question in time. The
//! owner keeps the case open, and an office can be told, or the case closes.
use super::{
    cautions::cautions,
    officer_decision::read_yaml,
    owner_question::{
        activity, asked, decided, example, examples, install, installation, journey, place,
        prepare, promote, try_example, two_offices, CLOSES_CASE,
    },
    plan, run, save, words, workflow_file,
};
use serde_json::{json, Value};
use std::path::Path;

const DAY: u64 = 86_400;
const LINE: &str = "Please answer within 10 days of the date of this request.";
const CASE_CLOSES: &str = "The case closes. No notice is sent. Permits office has this work left: Tell the applicant. The task of the office that was asked stays open, but an answer no longer changes anything.";

/// Give an office a prepared notice.
fn notice(root: &Path, office: &str, recipient: &str) {
    prepare(root, |all| {
        all["workLists"][office]["reminder"] = json!({
            "connection":"notices","senderProfile":"transactional",
            "to":{"email":recipient},"locale":"en",
            "template":{"id":"answer-is-late","version":"1"}
        });
    });
}

pub(super) fn installed() -> tempfile::TempDir {
    let dir = installation();
    notice(dir.path(), "permits", "permits@example.invalid");
    dir
}

/// Leave the step open until the case ends, without the way for no answer.
pub(super) fn wait_on(choices: &mut Value, index: usize, days: u64) {
    let step = choices["placements"][index].as_object_mut().unwrap();
    step.remove("waitSeconds");
    step.insert("reminderAfterSeconds".into(), json!(days * DAY));
    step.insert(
        "whenLate".into(),
        json!({"type":"keep-waiting","tell":"permits"}),
    );
    let id = choices["placements"][index]["id"].clone();
    let endings = choices["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["from"] != id || end["exit"] != "pending-at-limit");
}

/// The place check keeps waiting, and the permits office is told after days.
pub(super) fn patient(days: u64) -> Value {
    let mut choices = journey();
    choices["limitSeconds"] = json!(60 * DAY);
    wait_on(&mut choices, 0, days);
    choices
}

/// An answer that the office gives this many days after the question.
fn on_day(mut read: Value, day: u64, notice: Option<&str>) -> Value {
    read["response"] = json!({"status":read["result"],"afterSeconds":day * DAY});
    if let Some(status) = notice {
        read["reminder"] = json!(status);
    }
    read
}

/// No answer at all, until the case itself ends.
fn never(mut read: Value) -> Value {
    read["result"] = json!("procedure-deadline");
    read["reminder"] = json!("accepted");
    read
}

fn unanswered(id: &str, reads: Vec<Value>) -> Value {
    let mut case = example(id, reads, "");
    case.as_object_mut().unwrap().remove("ending");
    case
}

pub(super) fn kept(examples: Vec<Value>) -> Vec<Value> {
    let kept = examples.into_iter();
    kept.filter(|e| e["ending"] != "end-6").collect()
}

// Test 32, offline: ten days, and an answer on day 15.
#[test]
fn an_answer_after_the_owners_days_still_counts() {
    let temp = installed();
    let root = temp.path();
    let report = plan(root, &patient(10), true);
    assert_eq!(report["choices"], patient(10));
    save(root, &report);
    let reads = vec![
        on_day(place("free", None), 15, Some("accepted")),
        decided("approved"),
    ];
    let tried = try_example(root, &example("day-fifteen", reads, "end-1"), true);
    assert_eq!(tried["case"]["outcome"], "end-1", "{tried}");
    let reminders = tried["case"]["reminders"].as_array().unwrap();
    assert_eq!(reminders.len(), 1, "{tried}");
    assert_eq!(reminders[0]["step"], "work-1", "{tried}");
}

// Test 33.
#[test]
fn the_named_office_is_told_once_and_only_about_an_open_question() {
    let temp = installed();
    let root = temp.path();
    save(root, &plan(root, &patient(10), true));
    let late = |id: &str, day, notice| {
        let reads = vec![
            on_day(place("free", None), day, notice),
            decided("approved"),
        ];
        example(id, reads, "end-1")
    };
    try_example(root, &late("early", 9, None), true);
    try_example(root, &late("early", 9, Some("accepted")), false);
    try_example(root, &late("silent", 15, None), false);
    // Whether the notice goes out changes nothing about the case.
    for status in ["accepted", "refused", "retryable", "uncertain"] {
        try_example(root, &late("told", 15, Some(status)), true);
    }

    let mut cases = kept(examples());
    cases.push(late("told", 40, Some("accepted")));
    let promoted = promote(root, &cases, true);
    let project = workflow_file(&promoted);
    assert_eq!(
        project["workflow"]["bindings"]["notify-work-1"]["input"],
        json!({"type":"literal","value":{
            "senderProfile":"transactional","to":{"email":"permits@example.invalid"},
            "template":{"id":"answer-is-late","version":"1"},"locale":"en","data":{}}})
    );
    let checked = install(root, &promoted["files"]);
    let told = read_yaml(&checked.path().join("fixtures/told.yaml"));
    assert_eq!(
        told["expect"]["reminders"],
        json!([{"step":"wait-work-1","visit":1,"elapsedSeconds":10 * DAY,"status":"accepted"}])
    );
    run(checked.path(), "test", &[], true);
}

// Test 35, for a first step and for a later one.
#[test]
fn without_any_answer_the_case_ends_at_its_own_limit() {
    let temp = installed();
    let root = temp.path();
    let mut choices = two_offices();
    choices["limitSeconds"] = json!(60 * DAY);
    wait_on(&mut choices, 0, 10);
    wait_on(&mut choices, 1, 10);
    let report = plan(root, &choices, true);
    save(root, &report);
    let shown = json!({"place":"Harbour square","place-answer":"Yes, it is free"});
    let first = unanswered("first", vec![never(place("free", None))]);
    let later = unanswered(
        "later",
        vec![
            on_day(place("free", None), 20, Some("accepted")),
            never(asked("work-2", shown, "wide", None)),
        ],
    );
    for case in [first, later] {
        let tried = try_example(root, &case, true);
        assert_eq!(tried["case"]["outcome"], Value::Null, "{tried}");
        assert_eq!(tried["case"]["state"], "deadline-exceeded", "{tried}");
        assert_eq!(tried["case"]["followUp"], "permits", "{tried}");
    }
    // The owner sees no ending that the planner added, and none is to be tried.
    assert_eq!(report["choices"], choices);
    assert!(!report["requiredCases"].to_string().contains("late-work"));
    assert!(!workflow_file(&report).to_string().contains("late-work"));
}

#[test]
fn a_version_that_keeps_waiting_hands_over_at_the_limit_and_reopens() {
    let temp = installed();
    let root = temp.path();
    save(root, &plan(root, &patient(10), true));
    let mut cases = kept(examples());
    cases.push(unanswered("never", vec![never(place("free", None))]));
    let promoted = promote(root, &cases, true);
    let project = workflow_file(&promoted);
    assert_eq!(
        project["workflow"]["bindings"]["late-work-1"],
        json!({"type":"finish","outcome":"late-work-1",
            "followUp":{"office":"permits","work":"Review the unfinished application."}})
    );
    let diagram = promoted["files"]["procedure.bpmn"].as_str().unwrap();
    // One second before the limit of the case, which is 60 days.
    assert!(diagram.contains("PT5183999S"), "{diagram}");
    let checked = install(root, &promoted["files"]);
    prepare(checked.path(), |_| {});
    run(checked.path(), "test", &[], true);
    let reopened = run(checked.path(), "author", &["--draft"], true);
    let mut expected = patient(10);
    expected["examples"] = json!(cases);
    assert_eq!(reopened["choices"], expected);
}

// Test 36.
#[test]
fn a_late_step_is_refused_with_its_place_and_a_repair() {
    type Edit = fn(&mut Value);
    let cases: &[(&str, Edit, &str)] = &[
        (
            "/placements/0/whenLate/type",
            |step| step["whenLate"] = json!({"type":"ask-office"}),
            "keep-waiting",
        ),
        (
            "/placements/0/waitSeconds",
            |step| step["waitSeconds"] = json!(DAY),
            "no time limit of its own",
        ),
        (
            "/placements/0/whenLate/tell",
            |step| step["whenLate"]["tell"] = json!("fire-safety"),
            "no prepared notice",
        ),
        (
            "/placements/0/reminderAfterSeconds",
            |step| {
                step["whenLate"].as_object_mut().unwrap().remove("tell");
            },
            "goes to no office",
        ),
        (
            "/placements/0/whenLate/tell",
            |step| {
                step.as_object_mut().unwrap().remove("reminderAfterSeconds");
            },
            "Nothing says when",
        ),
    ];
    for (path, edit, says) in cases {
        let temp = installed();
        let mut choices = patient(10);
        edit(&mut choices["placements"][0]);
        let report = plan(temp.path(), &choices, false);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["path"], *path, "{report}");
        assert_eq!(finding["source"]["file"], "choices.json", "{report}");
        assert!(words(finding).contains(says), "{says}: {report}");
        assert!(finding["suggestedAction"].is_string(), "{report}");
    }
    // The work of a service has no such choice.
    let temp = installed();
    let mut choices = journey();
    choices["placements"][1]["whenLate"] = json!({"type":"close-case"});
    let report = plan(temp.path(), &choices, false);
    assert_eq!(
        report["diagnostics"][0]["path"], "/placements/1/whenLate",
        "{report}"
    );
}

#[test]
fn a_step_without_a_choice_can_be_saved_but_not_tried() {
    let temp = installed();
    let root = temp.path();
    let mut choices = journey();
    choices["placements"][0]
        .as_object_mut()
        .unwrap()
        .remove("whenLate");
    let report = plan(root, &choices, true);
    let problems = report["problems"].as_array().unwrap();
    let open = problems.iter().find(|p| p["reason"] == "late-choice");
    let open = open.unwrap_or_else(|| panic!("{}", report["problems"]));
    assert_eq!(open["step"], "work-1");
    assert_eq!(open["path"], "/placements/0");
    let action = open["suggestedAction"].as_str().unwrap();
    for choice in ["keep the case open", "close the case"] {
        assert!(action.contains(choice), "{action}");
    }
    save(root, &report);
    try_example(root, &examples()[0], false);
    let refused = promote(root, &examples(), false);
    assert!(
        words(&refused["diagnostics"][0]).contains("keep the case open"),
        "{refused}"
    );
}

#[test]
fn a_notice_has_to_come_before_the_limit_of_the_case() {
    let temp = installed();
    let root = temp.path();
    for days in [60, 61] {
        let report = plan(root, &patient(days), true);
        assert_eq!(report["rehearsalBlocker"], "deadline-conflict");
        assert_eq!(report["deadlineConflict"], "work-1");
        let problems = report["problems"].as_array().unwrap();
        let found = problems
            .iter()
            .find(|p| p["reason"] == "deadline-conflict")
            .unwrap();
        assert_eq!(found["path"], "/placements/0/reminderAfterSeconds");
        let after = format!("can come as late as {days} days after the start");
        let longer = format!(
            "to at least one minute more than {days} days, or shorten the time until the notice"
        );
        assert!(
            found["message"].as_str().unwrap().contains(&after),
            "{found}"
        );
        assert!(
            found["suggestedAction"].as_str().unwrap().contains(&longer),
            "{found}"
        );
    }
    // Only the days until the notice count, never the whole wait.
    let report = plan(root, &patient(59), true);
    assert!(report.get("rehearsalBlocker").is_none(), "{report}");
}

// The simulator only misses a reply, and the owner has to see at which step.
#[test]
fn a_notice_that_goes_out_needs_its_result_at_its_own_step() {
    let temp = installed();
    let root = temp.path();
    save(root, &plan(root, &patient(10), true));
    let silent = on_day(place("free", None), 15, None);
    let mut open = never(place("free", None));
    open.as_object_mut().unwrap().remove("reminder");
    let cases = [
        example("silent", vec![silent, decided("approved")], "end-1"),
        unanswered("open", vec![open]),
    ];
    for case in &cases {
        let refused = try_example(root, case, false);
        let finding = &refused["diagnostics"][0];
        assert_eq!(
            finding["code"], "coordinator.scenario.reminder-reply",
            "{refused}"
        );
        assert_eq!(finding["path"], "/expect/reads/0/reminder", "{refused}");
        assert_eq!(finding["source"]["file"], "example.json");
        assert_eq!(
            finding["message"],
            "In this example the notice about \"Check the place\" goes out, because the office has not answered by then."
        );
        assert_eq!(refused["case"]["status"], "not-playable", "{refused}");
    }
    let mut collection = kept(examples());
    let index = collection.len();
    collection.push(cases[0].clone());
    let refused = promote(root, &collection, false);
    let finding = &refused["diagnostics"][0];
    assert_eq!(
        finding["path"],
        format!("/examples/{index}/reads/0/reminder"),
        "{refused}"
    );
    assert_eq!(finding["source"]["file"], "examples.json");
}

// Test 37.
#[test]
fn both_choices_are_saved_and_follow_the_limit_and_the_notice() {
    let temp = installed();
    let root = temp.path();
    let mut silent = patient(10);
    let step = silent["placements"][0].as_object_mut().unwrap();
    step.remove("reminderAfterSeconds");
    step["whenLate"] = json!({"type":"keep-waiting"});
    for choices in [patient(10), silent, journey()] {
        let report = plan(root, &choices, true);
        save(root, &report);
        let reopened = run(root, "author", &["--draft"], true);
        assert_eq!(reopened["choices"], choices);
        assert_eq!(reopened["files"], report["files"]);
    }
    // A draft without a limit of the case has no timer yet, and keeps the choice.
    let mut open = patient(10);
    for key in ["limitSeconds", "deadlineFollowUp"] {
        open.as_object_mut().unwrap().remove(key);
    }
    let report = plan(root, &open, true);
    assert_eq!(report["choices"], open);
    save(root, &report);
    assert_eq!(run(root, "author", &["--draft"], true)["choices"], open);

    let timer = |limit: u64| {
        let mut choices = patient(10);
        choices["limitSeconds"] = json!(limit);
        plan(root, &choices, true)["files"]["procedure.bpmn"].clone()
    };
    assert!(timer(30 * DAY).as_str().unwrap().contains("PT2591999S"));
    assert!(timer(31 * DAY).as_str().unwrap().contains("PT2678399S"));

    // The notice belongs to the checked version, also when its office does
    // nothing else in this procedure.
    let temp = installed();
    let root = temp.path();
    prepare(root, |all| {
        all["workLists"]["support"] = json!({"label":"Support office"});
    });
    notice(root, "support", "support@example.invalid");
    let mut choices = patient(10);
    choices["placements"][0]["whenLate"]["tell"] = json!("support");
    save(root, &plan(root, &choices, true));
    let files = promote(root, &kept(examples()), true)["files"].clone();
    let checked = install(root, &files);
    run(checked.path(), "check", &["--deny-warnings"], true);
    notice(checked.path(), "support", "other@example.invalid");
    run(checked.path(), "check", &["--deny-warnings"], false);
}

// Test 38, and the second half of T3.
#[test]
fn each_step_that_closes_the_case_is_pointed_out() {
    let temp = installed();
    let root = temp.path();
    let report = plan(root, &journey(), true);
    // The owner can choose about their own question, so only that one warns.
    let found = cautions(&report);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["code"], CLOSES_CASE);
    assert_eq!(found[0]["path"], "/placements/0/waitSeconds");
    let message = found[0]["message"].as_str().unwrap();
    let ends = "the case ends with \"No answer in time\"";
    for part in ["Check the place", "10 days", ends, CASE_CLOSES] {
        assert!(message.contains(part), "{part}: {message}");
    }
    // The report says the same about the decision of the service.
    let closes = json!({"type":"close-case","text":CASE_CLOSES});
    for step in ["work-1", "events.decision"] {
        assert_eq!(activity(&report, step)["whenLate"], closes, "{step}");
    }
    save(root, &report);
    let silent = example("late", vec![place("pending-at-limit", None)], "end-6");
    let tried = try_example(root, &silent, true);
    assert_eq!(tried["case"]["outcome"], "end-6");
    assert_eq!(
        report["choices"]["endings"][5]["meaning"],
        "closed-without-decision"
    );
    let promoted = promote(root, &examples(), true);
    assert_eq!(cautions(&promoted).len(), 1, "{promoted}");
    let refused = run(root, "author", &["--promote", "--deny-warnings"], false);
    assert!(refused.to_string().contains(CLOSES_CASE), "{refused}");

    // A step that keeps waiting closes nothing by itself.
    let report = plan(root, &patient(10), true);
    assert!(cautions(&report).is_empty(), "{report}");
    let mut choices = patient(10);
    let step = choices["placements"][0].as_object_mut().unwrap();
    step.remove("reminderAfterSeconds");
    step["whenLate"] = json!({"type":"keep-waiting"});
    let report = plan(root, &choices, true);
    let found = cautions(&report);
    assert_eq!(found[0]["code"], "procedure.late.nobody-told", "{report}");
    assert!(found[0]["message"]
        .as_str()
        .unwrap()
        .starts_with("Nobody is told when this is late."));
}

#[test]
fn the_report_says_what_each_choice_and_the_limit_of_the_case_do() {
    let temp = installed();
    let root = temp.path();
    let report = plan(root, &patient(10), true);
    let entry = &activity(&report, "work-1")["whenLate"];
    assert_eq!(entry["type"], "keep-waiting");
    assert_eq!(entry["tell"], "permits");
    let text = entry["text"].as_str().unwrap();
    assert!(text.contains("cannot say which case is late"), "{text}");
    assert!(!report.to_string().contains("permits@example.invalid"));
    assert_eq!(report["caseLimit"]["seconds"], 60 * DAY);
    let text = report["caseLimit"]["text"].as_str().unwrap();
    assert!(text.contains("also while a step keeps waiting"), "{text}");
    let report = plan(root, &journey(), true);
    assert_eq!(
        activity(&report, "work-1")["whenLate"],
        json!({"type":"close-case","text":CASE_CLOSES})
    );
}

#[test]
fn a_closed_case_without_an_office_says_that_nobody_has_the_work() {
    let temp = installed();
    let root = temp.path();
    let mut choices = journey();
    let late = choices["endings"][5].as_object_mut().unwrap();
    assert_eq!(late["exit"], "pending-at-limit");
    late.remove("followUp");
    let report = plan(root, &choices, true);
    let text = |report: &Value| {
        let entry = &activity(report, "work-1")["whenLate"];
        entry["text"].as_str().unwrap().to_owned()
    };
    let nobody = "No office has the work after that.";
    assert!(text(&report).contains(nobody), "{report}");
    let found = cautions(&report);
    let closes = found.iter().find(|c| c["code"] == CLOSES_CASE).unwrap();
    assert!(words(closes).contains(nobody), "{closes}");
    // Nothing is known about an ending that the owner has not chosen yet.
    choices["endings"].as_array_mut().unwrap().remove(5);
    let open = text(&plan(root, &choices, true));
    assert!(
        open.contains("Only an office that the ending names"),
        "{open}"
    );
}

// The first half of T3: a notice on day 29, and an answer on day 31.
#[test]
fn an_answer_on_day_31_goes_its_own_way() {
    let temp = installed();
    let root = temp.path();
    save(root, &plan(root, &patient(29), true));
    for (answer, end) in [("free", "end-1"), ("taken", "end-3")] {
        let mut reads = vec![on_day(place(answer, None), 31, Some("accepted"))];
        if answer == "free" {
            reads.push(decided("approved"));
        }
        let tried = try_example(root, &example("day-31", reads, end), true);
        assert_eq!(tried["case"]["outcome"], end, "{tried}");
    }
}

/// The instructions that the officer reads.
fn told(report: &Value) -> Value {
    let request = &workflow_file(report)["workflow"]["bindings"]["work-1"]["input"]["fields"];
    request["context"]["fields"]["snapshot"]["fields"]
        .get("instructions")
        .map_or(Value::Null, |text| text["value"].clone())
}

// Test 43.
#[test]
fn the_officer_reads_how_long_there_is_to_answer() {
    let temp = installed();
    let root = temp.path();
    let written = format!("If nobody answers, call the caretaker. {LINE}");
    for choices in [patient(10), journey()] {
        let report = plan(root, &choices, true);
        assert_eq!(told(&report), written);
        // The draft keeps the owner's words, and the report names the line.
        let own = &report["choices"]["placements"][0]["ask"]["instructions"];
        assert_eq!(own, "If nobody answers, call the caretaker.");
        let question = &activity(&report, "work-1")["question"];
        assert_eq!(question["instructions"], *own);
        assert_eq!(question["limitLine"], LINE);
    }

    let mut choices = patient(1);
    let ask = choices["placements"][0]["ask"].as_object_mut().unwrap();
    ask.remove("instructions");
    let alone = "Please answer within 1 day of the date of this request.";
    assert_eq!(told(&plan(root, &choices, true)), alone);
    let step = choices["placements"][0].as_object_mut().unwrap();
    step.remove("reminderAfterSeconds");
    step["whenLate"] = json!({"type":"keep-waiting"});
    let report = plan(root, &choices, true);
    assert_eq!(told(&report), Value::Null);
    let question = &activity(&report, "work-1")["question"];
    assert!(question.get("limitLine").is_none(), "{question}");

    // A decision of a service keeps the words of its publisher.
    let report = plan(root, &journey(), true);
    let decision = &workflow_file(&report)["workflow"]["bindings"]["work-2"];
    assert!(!decision.to_string().contains("Please answer"));
}

#[test]
fn the_line_and_the_instructions_fit_together_or_are_refused() {
    let temp = installed();
    let root = temp.path();
    let room = 2_000 - LINE.chars().count() - 1;
    let mut choices = patient(10);
    choices["placements"][0]["ask"]["instructions"] = json!("é".repeat(room));
    let report = plan(root, &choices, true);
    assert_eq!(told(&report).as_str().unwrap().chars().count(), 2_000);
    choices["placements"][0]["ask"]["instructions"] = json!("é".repeat(room + 3));
    let report = plan(root, &choices, false);
    let finding = &report["diagnostics"][0];
    assert_eq!(
        finding["path"], "/placements/0/ask/instructions",
        "{report}"
    );
    for part in ["3 characters too many", LINE] {
        assert!(words(finding).contains(part), "{report}");
    }
}

/// The place check has a month, and the whole case has two.
fn a_month(root: &Path) -> Value {
    prepare(root, |all| all["timezone"] = json!("Africa/Dakar"));
    let mut choices = journey();
    choices.as_object_mut().unwrap().remove("limitSeconds");
    choices["limit"] = json!({"after":{"months":2},"anchor":{"type":"case-started"}});
    let step = choices["placements"][0].as_object_mut().unwrap();
    step.remove("waitSeconds");
    step.insert(
        "limit".into(),
        json!({"after":{"months":1},"anchor":{"type":"wait-opened"}}),
    );
    choices
}

#[test]
fn an_office_can_have_a_month_before_the_case_closes() {
    let temp = installed();
    let root = temp.path();
    let choices = a_month(root);
    let report = plan(root, &choices, true);
    assert_eq!(
        told(&report),
        "If nobody answers, call the caretaker. Please answer within 1 month of the date of this request."
    );
    assert_eq!(report["caseLimit"]["after"], json!({"months":2}));
    assert!(report["caseLimit"].get("seconds").is_none(), "{report}");
    let found = cautions(&report);
    let closes = found.iter().find(|c| c["code"] == CLOSES_CASE).unwrap();
    assert_eq!(closes["path"], "/placements/0/limit");
    let message = closes["message"].as_str().unwrap();
    assert!(message.contains("within 1 month,"), "{message}");
    save(root, &report);

    // One month from 31 January ends with the last day of February.
    let mut silent = example("late", vec![place("pending-at-limit", None)], "end-6");
    silent["startedAt"] = json!("2027-01-31T09:00:00Z");
    let tried = try_example(root, &silent, true);
    assert_eq!(tried["case"]["outcome"], "end-6", "{tried}");
    let days = tried["case"]["lastDays"].as_array().unwrap();
    let day = days.iter().find(|day| day["step"] == "work-1").unwrap();
    assert_eq!(day["lastDay"], "2027-02-28", "{tried}");

    let promoted = promote(root, &examples(), true);
    let wait = &workflow_file(&promoted)["workflow"]["bindings"]["wait-work-1"];
    assert_eq!(wait["limit"], choices["placements"][0]["limit"]);
    assert_eq!(wait["cutoff"], "completedAt");
    let checked = install(root, &promoted["files"]);
    run(checked.path(), "test", &[], true);
    let reopened = run(checked.path(), "author", &["--draft"], true);
    let mut expected = choices;
    expected["examples"] = json!(examples());
    assert_eq!(reopened["choices"], expected);
}

#[test]
fn a_question_that_keeps_waiting_needs_a_case_limit_in_seconds() {
    let temp = installed();
    let root = temp.path();
    let dated = a_month(root);
    let mut whole = patient(10);
    whole.as_object_mut().unwrap().remove("limitSeconds");
    whole["limit"] = dated["limit"].clone();
    let mut own = patient(10);
    own["placements"][0]["limit"] = dated["placements"][0]["limit"].clone();
    for (choices, path, says) in [
        (&whole, "/placements/0/whenLate", "limitSeconds"),
        (&own, "/placements/0/limit", "no time limit of its own"),
    ] {
        let report = plan(root, choices, false);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["path"], path, "{report}");
        assert!(words(finding).contains(says), "{report}");
        assert!(words(finding).contains("close the case"), "{report}");
    }
    let report = plan(root, &whole, false);
    assert_eq!(
        report["diagnostics"][0]["suggestedAction"],
        "Set a time in hours or in days of 24 hours for the whole procedure in place of its calendar limit. Or choose \"close the case\" and set a time in days, months or years for this step."
    );
}

// Test 40: the answer and the reason after each answer, and after a join.
#[test]
fn a_later_step_gets_what_the_office_said_whatever_it_answered() {
    let temp = installed();
    let root = temp.path();
    let mut choices = two_offices();
    choices["placements"][0]["ask"]["answers"] = json!([
        {"id":"free","label":"Yes, it is free"},
        {"id":"half","label":"Only half of it"},
        {"id":"taken","label":"No, it is taken"}]);
    let endings = choices["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["exit"] != "taken");
    choices["joins"] = json!([
        {"from":"work-1","exit":"half","to":"work-2"},
        {"from":"work-1","exit":"taken","to":"work-2"}]);
    save(root, &plan(root, &choices, true));
    for (answer, label) in [
        ("free", "Yes, it is free"),
        ("half", "Only half of it"),
        ("taken", "No, it is taken"),
    ] {
        for reason in [Some("The market moved."), None] {
            let mut shown = json!({"place":"Harbour square","place-answer":label});
            if let Some(reason) = reason {
                shown["place-reason"] = json!(reason);
            }
            let reads = vec![place(answer, reason), asked("work-2", shown, "wide", None)];
            let tried = try_example(root, &example("passed-on", reads, "end-1"), true);
            assert_eq!(tried["case"]["outcome"], "end-1", "{tried}");
        }
    }
}

#[test]
fn a_reason_for_not_doing_it_reaches_the_next_office() {
    let temp = installed();
    let root = temp.path();
    let mut choices = two_offices();
    let next = &mut choices["placements"][1];
    next["exit"] = json!("could-not-do");
    next["ask"]["facts"] = json!(["place", "place-reason"]);
    next["sources"].as_array_mut().unwrap().remove(1);
    let endings = choices["endings"].as_array_mut().unwrap();
    let end = endings.iter_mut().find(|end| end["id"] == "end-4").unwrap();
    end["exit"] = json!("free");
    save(root, &plan(root, &choices, true));
    let reason = "The book is lost.";
    let shown = json!({"place":"Harbour square","place-reason":reason});
    let reads = vec![
        place("could-not-do", Some(reason)),
        asked("work-2", shown, "wide", None),
    ];
    let tried = try_example(root, &example("not-done", reads, "end-1"), true);
    assert_eq!(tried["case"]["outcome"], "end-1", "{tried}");
}
