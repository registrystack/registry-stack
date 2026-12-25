// SPDX-License-Identifier: Apache-2.0
//! Time limits in calendar days, months and years, set by the owner of a drawn
//! procedure. The time zone comes from the installation.
use super::{
    correction,
    officer_decision::{
        example, examples, install, installation, journey, promote, read_yaml, try_example,
    },
    order::laboratory,
    plan, run, save, words, workflow_file,
};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::{fs, path::Path};

/// What the planner writes for a procedure in seconds, before and after a
/// limit can name calendar dates. A file that differs here makes every saved
/// draft and every saved version of that shape unreadable.
#[test]
fn a_procedure_in_seconds_keeps_every_file_of_its_draft_and_its_version() {
    let read = |root: &Path, name: &str| -> Value {
        serde_json::from_slice(&fs::read(root.join(name)).unwrap()).unwrap()
    };
    let decided = installation();
    let corrected = correction::installation();
    let ordered = laboratory();
    let order = read(ordered.path(), "choices.json");
    let samples = read(ordered.path(), "examples.json")["examples"]
        .as_array()
        .unwrap()
        .clone();
    for (name, root, choices, examples, draft, version) in [
        (
            "decision",
            decided.path(),
            journey(),
            examples(),
            "sha256:adc94dc631eff140b8a9871fb99774425237d563455634a59ec0e502d8b928ab",
            "sha256:5e726b88ada77ac8fa8fc69356bab2f7f26f5c41e31a46a091c05c713a3fd282",
        ),
        (
            "correction",
            corrected.path(),
            correction::journey(14, "intake"),
            correction::full_examples("intake"),
            "sha256:acf84bf00e314812245f6bf3d49a86e1c8abf2dfff7a7b3b4c8512ef0627a9ca",
            "sha256:2b56b44542d399382d98c9cfa24ed5acd44e5779f2c145d7af28afae45dce5bb",
        ),
        (
            "order",
            ordered.path(),
            order,
            samples,
            "sha256:1ebfab88e8c95023f51b545373b8815805feda029cba1532a0781e32c24d024d",
            "sha256:7c48f4514d8ca314d16741dd27b22af038fb7c3489e66bd130de22770455a477",
        ),
    ] {
        let digest = |report: &Value| sha256_uri(report["files"].to_string().as_bytes());
        let drafted = plan(root, &choices, true);
        assert_eq!(digest(&drafted), draft, "{name}");
        save(root, &drafted);
        assert_eq!(digest(&promote(root, &examples, true)), version, "{name}");
    }
}

/// An installation whose institution lives in `timezone`.
fn local(timezone: &str) -> tempfile::TempDir {
    let temp = installation();
    set_timezone(temp.path(), timezone);
    temp
}

fn set_timezone(root: &Path, timezone: &str) {
    let path = root.join("dependencies.yaml");
    let mut source = read_yaml(&path);
    source["timezone"] = json!(timezone);
    fs::write(path, source.to_string()).unwrap();
}

fn case(after: Value) -> Value {
    json!({"after":after,"anchor":{"type":"case-started"}})
}

fn wait(after: Value) -> Value {
    json!({"after":after,"anchor":{"type":"wait-opened"}})
}

/// The office has one month to decide, and the whole procedure two.
pub(super) fn dated() -> Value {
    limited(json!({"months":2}), json!({"months":1}))
}

fn limited(whole: Value, decision: Value) -> Value {
    let mut choices = journey();
    choices.as_object_mut().unwrap().remove("limitSeconds");
    choices["limit"] = case(whole);
    let placed = choices["placements"][0].as_object_mut().unwrap();
    placed.remove("waitSeconds");
    placed.insert("limit".into(), wait(decision));
    choices
}

/// Nobody decides in time.
pub(super) fn undecided(started: &str) -> Value {
    let mut input = example(
        "undecided-later",
        &["pending-at-limit"],
        ("end-7", "coastal"),
    );
    input["startedAt"] = json!(started);
    input
}

/// The office approves so many seconds after it was asked.
fn approved(started: &str, after: i64) -> Value {
    let mut input = example(
        "approved-later",
        &["approved", "paid"],
        ("end-1", "central"),
    );
    input["startedAt"] = json!(started);
    input["reads"][0]["response"] = json!({"status":"approved","afterSeconds":after});
    input
}

fn late(started: &str, after: i64) -> Value {
    let mut input = undecided(started);
    input["reads"][0]["response"] = json!({"status":"approved","afterSeconds":after});
    input
}

fn first(report: &Value) -> &Value {
    &report["diagnostics"][0]
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

#[test]
fn an_owner_sets_a_month_and_reads_the_last_day_before_saving() {
    let temp = local("Africa/Dakar");
    let root = temp.path();
    let report = plan(root, &dated(), true);
    let workflow = &workflow_file(&report)["workflow"];
    assert_eq!(workflow["timezone"], "Africa/Dakar");
    assert_eq!(workflow["limit"], case(json!({"months":2})));
    assert!(workflow.get("deadlineSeconds").is_none());
    assert_eq!(
        workflow["bindings"]["work-1"]["limit"],
        wait(json!({"months":1}))
    );
    let diagram = text(&report["files"]["procedure.bpmn"]);
    assert!(diagram.contains("<timeDate>limit</timeDate>"));
    save(root, &report);
    // The saved draft gives the same choices back.
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["choices"], report["choices"]);
    assert_eq!(opened["files"], report["files"]);

    // One month from 31 January is the last day of February.
    let january = undecided("2027-01-31T09:00:00Z");
    let tried = try_example(root, &january, true)["case"].clone();
    assert_eq!(tried["outcome"], "end-7");
    assert_eq!(
        tried["lastDays"],
        json!([
            {"lastDay":"2027-03-31","endsAt":"2027-04-01T00:00:00Z","timezone":"Africa/Dakar"},
            {"step":"work-1","lastDay":"2027-02-28","endsAt":"2027-03-01T00:00:00Z",
                "timezone":"Africa/Dakar"}
        ])
    );
    let note = text(&tried["lastDaysNote"]);
    for part in ["this example", "Weekends and holidays count", "law"] {
        assert!(note.contains(part), "{note}");
    }

    let mut all = examples();
    all.push(january);
    let checked = promote(root, &all, true);
    let fixture = text(&checked["files"]["fixtures/undecided-later.yaml"]);
    assert!(fixture.contains("2027-01-31T09:00:00Z"));
    let installed = install(&checked["files"]);
    set_timezone(installed.path(), "Africa/Dakar");
    run(installed.path(), "check", &["--deny-warnings"], true);
    run(installed.path(), "test", &[], true);
    let reopened = run(installed.path(), "author", &["--draft"], true);
    for member in ["limit", "placements"] {
        assert_eq!(reopened["choices"][member], report["choices"][member]);
    }
    let kept = reopened["choices"]["examples"].as_array().unwrap();
    assert!(kept.contains(all.last().unwrap()));
    assert!(kept[0].get("startedAt").is_none());
}

#[test]
fn an_owner_reads_example_last_days_beside_each_limit() {
    let temp = local("Pacific/Auckland");
    let root = temp.path();
    let days = |step: Option<&str>, starts_on: &str, last_day: &str| {
        let mut example = json!({"startsOn":starts_on,"lastDay":last_day});
        if let Some(step) = step {
            example["step"] = json!(step);
        }
        example
    };
    let decision = Some("work-1");
    let report = plan(root, &dated(), true);
    assert_eq!(
        report["limitExamples"],
        json!([
            days(None, "2027-03-15", "2027-05-15"),
            days(None, "2027-01-31", "2027-03-31"),
            days(decision, "2027-03-15", "2027-04-15"),
            days(decision, "2027-01-31", "2027-02-28"),
        ])
    );
    // A case that starts to wait on such a day ends on the same date.
    save(root, &report);
    let played = try_example(root, &undecided("2027-01-31T00:00:00Z"), true);
    let mut reached = played["case"]["lastDays"].as_array().unwrap().iter();
    assert!(
        reached.any(|day| day["step"] == "work-1" && day["lastDay"] == "2027-02-28"),
        "{played}"
    );
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["limitExamples"], report["limitExamples"]);

    let counted = limited(json!({"years":1}), json!({"calendarDays":30}));
    assert_eq!(
        plan(root, &counted, true)["limitExamples"],
        json!([
            days(None, "2027-03-15", "2028-03-15"),
            days(None, "2027-01-31", "2028-01-31"),
            days(decision, "2027-03-15", "2027-04-14"),
            days(decision, "2027-01-31", "2027-03-02"),
        ])
    );
    // A time in seconds ends at a moment and has no last day.
    let seconds = plan(root, &journey(), true);
    assert!(seconds.get("limitExamples").is_none(), "{seconds}");
}

#[test]
fn an_answer_counts_until_midnight_of_the_last_day_across_the_change_to_summer_time() {
    let temp = local("Europe/Paris");
    let root = temp.path();
    save(root, &plan(root, &dated(), true));
    // The clocks change on 28 March 2027, which is the last day here. The day
    // has 23 hours, so the month ends one hour earlier than 28 times 24 hours
    // would.
    let started = "2027-02-28T09:00:00Z";
    let end = 28 * 86_400 + 13 * 3_600;
    for after in [end - 1, end] {
        let tried = try_example(root, &approved(started, after), true)["case"].clone();
        assert_eq!(tried["outcome"], "end-1", "{after}");
        assert_eq!(tried["lastDays"][1]["lastDay"], "2027-03-28");
        assert_eq!(tried["lastDays"][1]["endsAt"], "2027-03-28T22:00:00Z");
        try_example(root, &late(started, after), false);
    }
    let tried = try_example(root, &late(started, end + 1), true)["case"].clone();
    assert_eq!(tried["outcome"], "end-7");
    try_example(root, &approved(started, end + 1), false);
}

#[test]
fn a_procedure_that_reaches_its_last_day_is_an_example_too() {
    let temp = local("Asia/Bangkok");
    let root = temp.path();
    let mut choices = limited(json!({"months":2}), json!({"months":1}));
    // A second decision can still be open when the whole procedure ends.
    let mut second = choices["placements"][0].clone();
    second["id"] = json!("work-3");
    second["from"] = json!("work-1");
    second["exit"] = json!("pending-at-limit");
    second["office"] = json!("coastal");
    let refused = {
        let mut choices = choices.clone();
        choices["placements"].as_array_mut().unwrap().push(second);
        plan(root, &choices, false)
    };
    // A second request after an unanswered one is refused as before.
    assert!(text(&first(&refused)["path"]).starts_with("/placements"));

    choices["placements"][0]["limit"] = wait(json!({"calendarDays":30}));
    choices["limit"] = case(json!({"calendarDays":40}));
    let mut again = choices["placements"][0].clone();
    again["id"] = json!("work-3");
    again["from"] = json!("work-1");
    again["exit"] = json!("approved");
    again["office"] = json!("coastal");
    choices["placements"][1]["from"] = json!("work-3");
    let placed = choices["placements"].as_array_mut().unwrap();
    placed.insert(1, again);
    choices["joins"] = json!([
        ["rejected", "end-3"],
        ["changes-requested", "end-4"],
        ["cancelled", "end-5"],
        ["superseded", "end-6"],
        ["pending-at-limit", "end-7"]
    ]
    .iter()
    .map(|[exit, to]| json!({"from":"work-3","exit":exit,"to":to}))
    .collect::<Vec<_>>());
    save(root, &plan(root, &choices, true));
    let mut input = approved("2027-05-10T18:00:00Z", 20 * 86_400);
    input.as_object_mut().unwrap().remove("ending");
    input["office"] = json!("intake");
    input["reads"][1] = input["reads"][0].clone();
    input["reads"][1]["id"] = json!("work-2");
    input["reads"][1]["result"] = json!("procedure-deadline");
    input["reads"][1]
        .as_object_mut()
        .unwrap()
        .remove("response");
    let opened = run(root, "author", &["--draft"], true);
    let route = opened["choices"]["placements"].as_array().unwrap();
    let second = route
        .iter()
        .find(|p| p["exit"] == "approved" && p["office"] == "coastal");
    input["reads"][1]["id"] = second.unwrap()["id"].clone();
    let tried = try_example(root, &input, true)["case"].clone();
    assert_eq!(tried["state"], "deadline-exceeded");
    // It is already 11 May in Bangkok when the case starts.
    assert_eq!(tried["lastDays"][0]["lastDay"], "2027-06-20");
    assert_eq!(tried["lastDays"][0]["endsAt"], "2027-06-20T17:00:00Z");
}

#[test]
fn a_calendar_limit_is_refused_where_it_cannot_hold_with_what_to_write_instead() {
    let temp = local("Africa/Dakar");
    let root = temp.path();
    let refused = |choices: &Value, path: &str, parts: &[&str]| {
        let report = plan(root, choices, false);
        let finding = first(&report);
        assert_eq!(finding["path"], path, "{report}");
        assert_eq!(finding["source"]["file"], "choices.json");
        for part in parts {
            assert!(words(finding).contains(part), "{part}: {finding}");
        }
    };
    let mut both = dated();
    both["limitSeconds"] = json!(2_592_000);
    refused(&both, "/limit", &["two", "Remove"]);
    let mut both = dated();
    both["placements"][0]["waitSeconds"] = json!(1_209_600);
    refused(&both, "/placements/0/limit", &["two", "Remove"]);
    // An activity that answers at once has no wait to end.
    let mut misplaced = dated();
    misplaced["placements"][1]["limit"] = wait(json!({"months":1}));
    refused(
        &misplaced,
        "/placements/1/limit",
        &["question or a decision"],
    );
    for (after, part) in [
        (json!({"workingDays":10}), "calendarDays"),
        (json!({"months":0}), "1"),
        (json!({"months":1,"years":1}), "one"),
    ] {
        let mut choices = dated();
        choices["placements"][0]["limit"]["after"] = after;
        let report = plan(root, &choices, false);
        assert!(words(first(&report)).contains(part), "{report}");
    }
    // The case starts before the wait, so its own day is not the wait's.
    let mut anchored = dated();
    anchored["placements"][0]["limit"]["anchor"]["type"] = json!("case-started");
    assert!(words(first(&plan(root, &anchored, false))).contains("wait-opened"));

    // Neither the installation nor the owner has said where midnight is.
    let nowhere = installation();
    for (path, choices) in [
        ("/limit", dated()),
        ("/placements/0/limit", {
            let mut choices = dated();
            choices.as_object_mut().unwrap().remove("limit");
            choices["limitSeconds"] = json!(20_000_000);
            choices
        }),
    ] {
        let report = plan(nowhere.path(), &choices, false);
        let finding = first(&report);
        assert_eq!(finding["path"], path, "{report}");
        for part in ["time zone", "dependencies.yaml", "Africa/Dakar"] {
            assert!(words(finding).contains(part), "{finding}");
        }
    }
    let wrong = local("Dakar");
    let report = run(wrong.path(), "author", &["--draft"], false);
    assert_eq!(first(&report)["path"], "/timezone");
    assert!(text(&first(&report)["source"]["file"]).ends_with("dependencies.yaml"));
}

#[test]
fn a_wait_that_can_end_with_or_after_the_whole_procedure_is_named_in_days() {
    let temp = local("Africa/Dakar");
    let root = temp.path();
    let mut seconds = dated();
    seconds["placements"][0]
        .as_object_mut()
        .unwrap()
        .remove("limit");
    seconds["placements"][0]["waitSeconds"] = json!(28 * 86_400);
    seconds["limit"] = case(json!({"months":1}));
    for (choices, member) in [
        // A month can have 28 days, and 28 days after the first one it ends too.
        (
            limited(json!({"months":1}), json!({"calendarDays":28})),
            "limit",
        ),
        (limited(json!({"months":1}), json!({"months":1})), "limit"),
        (seconds, "waitSeconds"),
    ] {
        let report = plan(root, &choices, true);
        assert_eq!(report["rehearsalBlocker"], "deadline-conflict");
        assert_eq!(report["deadlineConflict"], "work-1");
        let problem = &report["problems"][0];
        assert_eq!(problem["path"], format!("/placements/0/{member}"));
        assert!(words(problem).contains(" days"), "{problem}");
        assert!(!words(problem).contains("seconds"), "{problem}");
    }
    for (whole, decision) in [
        (json!({"months":1}), json!({"calendarDays":24})),
        (json!({"years":2}), json!({"years":1})),
    ] {
        let report = plan(root, &limited(whole, decision), true);
        assert!(report.get("rehearsalBlocker").is_none(), "{report}");
    }
    // Two reminders of the same length: a day before the shortest month ends
    // still comes in time, and the shortest month itself does not.
    let path = root.join("dependencies.yaml");
    let mut source = read_yaml(&path);
    source["workLists"]["central"]["reminder"] = json!({
        "connection":"notices","senderProfile":"transactional",
        "to":{"email":"central@example.invalid"},"locale":"en",
        "template":{"id":"check-current-reviews","version":"1"}
    });
    fs::write(path, source.to_string()).unwrap();
    let mut reminded = dated();
    reminded["placements"][0]["reminderAfterSeconds"] = json!(26 * 86_400);
    plan(root, &reminded, true);
    reminded["placements"][0]["reminderAfterSeconds"] = json!(28 * 86_400);
    let report = plan(root, &reminded, false);
    assert_eq!(first(&report)["path"], "/placements/0/reminderAfterSeconds");
}

#[test]
fn a_report_says_where_a_calendar_limit_can_be_set_once_there_is_a_time_zone() {
    let plain = installation();
    let report = run(plain.path(), "author", &["--draft"], true);
    assert!(!report.to_string().contains("calendar"));
    let temp = local("Africa/Dakar");
    let report = run(temp.path(), "author", &["--draft"], true);
    assert_eq!(
        report["calendarLimits"],
        json!({"timezone":"Africa/Dakar","anchor":"case-started","units":{
            "calendarDays":{"minimum":1,"maximum":3650},
            "months":{"minimum":1,"maximum":120},
            "years":{"minimum":1,"maximum":10}}})
    );
    for activity in report["activities"].as_array().unwrap() {
        let calendar = &activity["wait"]["calendar"];
        if activity["id"] == "permits.decision" {
            assert_eq!(*calendar, json!({"anchor":"wait-opened"}));
        } else {
            assert!(calendar.is_null(), "{activity}");
        }
    }
}

#[test]
fn a_saved_version_keeps_its_time_zone_and_the_next_one_takes_the_installed_one() {
    let temp = local("Africa/Dakar");
    let root = temp.path();
    save(root, &plan(root, &dated(), true));
    let files = promote(root, &examples(), true)["files"].clone();
    let checked = install(&files);
    let root = checked.path();
    set_timezone(root, "Asia/Bangkok");
    run(root, "check", &["--deny-warnings"], true);
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["checkedBase"]["version"], "1");
    // Every limit now ends at another midnight.
    for zone in ["Africa/Dakar", "Asia/Bangkok"] {
        assert!(words(rezoned(&opened)[0]).contains(zone), "{opened}");
    }
    assert_eq!(
        workflow_file(&opened)["workflow"]["timezone"],
        "Asia/Bangkok"
    );
    save(root, &opened);
    let kept = opened["choices"]["examples"].as_array().unwrap().clone();
    // Whoever reviews the next version reads this, and can make it stop there.
    rezoned(&promote(root, &kept, false));
    let next = run(root, "author", &["--promote"], true);
    assert_eq!(rezoned(&next), rezoned(&opened));
    assert_eq!(workflow_file(&next)["workflow"]["timezone"], "Asia/Bangkok");
    // A project that no longer names a time zone still opens what it saved.
    let path = root.join("dependencies.yaml");
    let mut source = read_yaml(&path);
    source.as_object_mut().unwrap().remove("timezone");
    fs::write(path, source.to_string()).unwrap();
    run(root, "check", &["--deny-warnings"], true);
}

/// What a report says about another time zone than the one of the version.
fn rezoned(report: &Value) -> Vec<&Value> {
    let found = report["diagnostics"].as_array().unwrap().iter();
    let found = found.filter(|w| w["code"] == "procedure.version.timezone-changed");
    let found = found.collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "{report}");
    found
}

#[test]
fn an_owner_can_repair_a_version_after_its_time_zone_is_gone() {
    let temp = local("Africa/Dakar");
    let root = temp.path();
    save(root, &plan(root, &dated(), true));
    let files = promote(root, &examples(), true)["files"].clone();
    // This installation has no time zone.
    let checked = install(&files);
    let root = checked.path();
    run(root, "check", &["--deny-warnings"], true);
    let opened = run(root, "author", &["--draft"], false);
    assert_eq!(first(&opened)["path"], "/limit");
    assert_eq!(opened["choices"]["limit"], dated()["limit"], "{opened}");
    assert!(words(rezoned(&opened)[0]).contains("Africa/Dakar"));
    let mut seconds = journey();
    seconds["examples"] = json!(examples());
    let planned = plan(root, &seconds, true);
    // The repaired procedure has no such limit any more.
    assert!(words(rezoned(&planned)[0]).contains("If the procedure still has such a limit"));
    save(root, &planned);
    rezoned(&promote(root, &examples(), false));
    let next = run(root, "author", &["--promote"], true);
    assert!(workflow_file(&next)["workflow"].get("timezone").is_none());
}

#[test]
fn a_correction_in_seconds_fits_a_procedure_in_months() {
    let temp = correction::installation();
    let root = temp.path();
    set_timezone(root, "Africa/Dakar");
    let mut choices = correction::journey(14, "intake");
    choices.as_object_mut().unwrap().remove("limitSeconds");
    choices["limit"] = case(json!({"months":2}));
    let decision = choices["placements"][1].as_object_mut().unwrap();
    decision.remove("waitSeconds");
    decision.insert("limit".into(), wait(json!({"calendarDays":14})));
    save(root, &plan(root, &choices, true));
    let mut examples = correction::full_examples("intake");
    // These two count on the exact end of the limits in seconds.
    examples.retain(|e| e["id"] != "day-ten" && e.get("ending").is_some());
    let checked = promote(root, &examples, true);
    assert!(text(&checked["files"]["procedure.bpmn"]).contains("P14D"));
    choices["placements"][1]["correctionWaitSeconds"] = json!(60 * 86_400);
    let report = plan(root, &choices, true);
    assert_eq!(report["rehearsalBlocker"], "deadline-conflict");
}

#[test]
fn an_owner_hears_that_a_case_can_stay_open_for_more_than_90_days() {
    let temp = local("Africa/Dakar");
    let root = temp.path();
    let mut seconds = journey();
    seconds["limitSeconds"] = json!(91 * 86_400);
    for (choices, path) in [
        (limited(json!({"months":3}), json!({"months":1})), "/limit"),
        (seconds, "/limitSeconds"),
    ] {
        let report = plan(root, &choices, true);
        let warnings = report["diagnostics"].as_array().unwrap();
        let long = |w: &&Value| w["code"] == "coordinator.case.long";
        let found = warnings.iter().filter(long).collect::<Vec<_>>();
        assert_eq!(found.len(), 1, "{warnings:?}");
        assert_eq!(found[0]["path"], path);
        assert_eq!(found[0]["source"]["file"], "choices.json");
        assert!(words(found[0]).contains("90 days"));
        // Trying a case says it once more, at the same place.
        save(root, &report);
        let tried = try_example(root, &examples()[0], true);
        let warnings = tried["diagnostics"].as_array().unwrap();
        let found = warnings.iter().filter(long).collect::<Vec<_>>();
        assert_eq!(found.len(), 1, "{warnings:?}");
        assert_eq!(found[0]["path"], path);
    }
    let report = plan(root, &dated(), true);
    assert!(!report["diagnostics"].to_string().contains("90 days"));
}

#[test]
fn a_drawing_cannot_give_a_calendar_limit_another_length() {
    let temp = local("Africa/Dakar");
    let root = temp.path();
    save(root, &plan(root, &dated(), true));
    let path = root.join("draft/procedure.bpmn");
    let drawn = fs::read_to_string(&path).unwrap();
    for (from, to) in [
        (
            "<timeDate>limit</timeDate>",
            "<timeDuration>P14D</timeDuration>",
        ),
        (
            "<timeDate>limit</timeDate>",
            "<timeDate>2027-01-01T00:00:00Z</timeDate>",
        ),
    ] {
        fs::write(&path, drawn.replace(from, to)).unwrap();
        let report = run(root, "author", &["--draft"], false);
        assert!(words(first(&report)).contains("timer"), "{report}");
    }
    // A modeller may write the file again without changing the procedure.
    fs::write(
        &path,
        drawn.replace(
            "<timerEventDefinition><timeDate>",
            "<timerEventDefinition>\n        <timeDate>",
        ),
    )
    .unwrap();
    run(root, "author", &["--draft"], true);
}

#[test]
fn an_example_starts_at_a_whole_second_in_utc_and_counts_from_the_local_day() {
    let temp = local("Asia/Bangkok");
    let root = temp.path();
    save(root, &plan(root, &dated(), true));
    for wrong in [
        "2027-01-31",
        "2027-01-31T09:00:00",
        "2027-01-31T09:00:00.5Z",
        "2027-01-31T20:00:00-05:00",
    ] {
        let report = try_example(root, &undecided(wrong), false);
        assert_eq!(first(&report)["path"], "/startedAt", "{report}");
    }
    // It is already 1 February in Bangkok.
    let tried = try_example(root, &undecided("2027-01-31T20:00:00Z"), true);
    assert_eq!(tried["case"]["lastDays"][1]["lastDay"], "2027-03-01");
}

/// The shipped example, as its README tells the reader to play it.
#[test]
fn the_officer_decision_starter_plays_a_month_that_ends_in_february_and_one_in_march() {
    let temp = local("Europe/Paris");
    let root = temp.path();
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/officer-decision/calendar");
    for name in ["choices.json", "examples.json"] {
        fs::copy(shipped.join(name), root.join(name)).unwrap();
    }
    save(root, &run(root, "author", &["--plan"], true));
    let report = run(root, "author", &["--promote", "--deny-warnings"], true);
    let checked = install(&report["files"]);
    let played = run(checked.path(), "test", &[], true);
    let last_day = |name: &str| {
        let cases = played["fixtures"].as_array().unwrap();
        let case = cases.iter().find(|case| case["name"] == name).unwrap();
        (case["outcome"].clone(), case["lastDays"][1].clone())
    };
    let (outcome, day) = last_day("end-of-february");
    assert_eq!(outcome, "end-7");
    assert_eq!(day["lastDay"], "2027-02-28");
    // 28 March 2027 has 23 hours in Paris. The office decides at 23:59.
    let (outcome, day) = last_day("summer-time");
    assert_eq!(outcome, "end-1");
    assert_eq!(day["lastDay"], "2027-03-28");
    assert_eq!(day["endsAt"], "2027-03-28T22:00:00Z");
}
