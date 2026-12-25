// SPDX-License-Identifier: Apache-2.0
//! Real `author` reports for the tests of other tools, such as an editor that
//! shows a procedure. Set REGISTRY_COORDINATOR_WRITE_GOLDEN=1 to write the
//! observed reports, then review the diff.
use super::{
    calendar, decision_answers, late_steps, observations, officer_decision as permits,
    order_approval, owner_question, repeated_checks as copies, service_function, *,
};
use registry_platform_config::sha256_uri;
use std::collections::BTreeSet;

/// The version of the tool changes with each release and the reports do not.
const VERSION: &str = "0.0.0";

/// Values and members that a text for people says in words.
const RESERVED: [&str; 17] = [
    "changes-requested",
    "closed-without-answer",
    "correction-overdue",
    "pending-at-limit",
    "procedure-deadline",
    "deadlineFollowUp",
    "followUp",
    "limitSeconds",
    "waitSeconds",
    "rehears",
    "confirmation.receipt",
    "lostReply",
    "refusalCode",
    "observedAfterSeconds",
    "Set sources",
    "Add sources",
    "service.yaml",
];

/// The first identifier of a step or an ending in this text, which the owner
/// never sees. One that the project does not have can only be named as it is.
fn identifier<'a>(text: &'a str, root: &Path) -> Option<&'a str> {
    let part = |c: char| !c.is_ascii_alphanumeric() && c != '-';
    let mut ids = text.split(part).filter(|word| {
        let number = word
            .strip_prefix("work-")
            .or_else(|| word.strip_prefix("end-"));
        number.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    });
    let files = ["choices.json", "draft/procedure.bpmn", "procedure.bpmn"];
    let files = files.map(|file| fs::read_to_string(root.join(file)).unwrap_or_default());
    ids.find(|id| files.iter().any(|file| file.contains(&format!("\"{id}\""))))
}

/// `run` checks every report of `author` in these tests, also each refusal.
pub(super) fn check_texts(name: &str, root: &Path, report: &Value) {
    for list in ["diagnostics", "problems", "requiredCases"] {
        for entry in report[list].as_array().into_iter().flatten() {
            // The publisher of a service writes the value itself.
            let file = entry["source"]["file"].as_str().unwrap_or_default();
            let published = file.contains("packs/");
            // A finding of the simulator names the place in its own fixture,
            // and a misspelled member needs the right spelling.
            let code = entry["code"].as_str().unwrap_or_default();
            let exact = ["coordinator.scenario.expectation", "config.unknown-key"].contains(&code);
            // The simulator also checks fixtures that people write themselves.
            let simulator = code.starts_with("coordinator.scenario.");
            for member in ["message", "suggestedAction", "label"] {
                let text = entry[member].as_str().unwrap_or_default();
                assert_eq!(identifier(text, root), None, "{name}: {entry}");
                let raw = RESERVED.iter().find(|result| text.contains(**result));
                assert!(raw.is_none() || published || exact, "{name}: {entry}");
                // An owner reads days or hours, and never a long count of seconds.
                let counted = text.match_indices(" seconds").any(|(end, _)| {
                    let digits = text[..end].bytes().rev();
                    digits.take_while(u8::is_ascii_digit).count() > 2
                });
                assert!(!counted || published || exact, "{name}: {entry}");
                assert!(
                    published || simulator || !text.contains("BReg"),
                    "{name}: {entry}"
                );
            }
        }
    }
}

/// Compare one report with the committed sample and return the sample.
fn sample(name: &str, root: &Path, mut report: Value) -> Value {
    report["version"] = json!(VERSION);
    let observed = format!("{}\n", serde_json::to_string_pretty(&report).unwrap());
    assert!(!observed.contains(root.to_str().unwrap()), "{name}");
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/author")
        .join(format!("{name}.json"));
    if std::env::var("REGISTRY_COORDINATOR_WRITE_GOLDEN").as_deref() == Ok("1") {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &observed).unwrap();
    }
    let committed = fs::read_to_string(&path).unwrap_or_default();
    // The reports are long, so name the first line that differs.
    let lines = observed.lines().zip(committed.lines());
    let same = lines.take_while(|(left, right)| left == right).count();
    assert!(
        observed == committed,
        "{name}.json differs from line {}. If the change is intended, run this test with REGISTRY_COORDINATOR_WRITE_GOLDEN=1 and review the diff.",
        same + 1
    );
    serde_json::from_str(&committed).unwrap()
}

fn predict(root: &Path, examples: &[Value]) {
    let collection = json!({"project":{"id":"permit-review","label":"Decide on the application"},
        "examples":examples});
    fs::write(root.join("examples.json"), collection.to_string()).unwrap();
}

fn list<'a>(report: &'a Value, member: &str) -> &'a Vec<Value> {
    report[member].as_array().unwrap()
}

fn covered(case: &Value) -> bool {
    !case["coveredBy"].as_array().unwrap().is_empty()
}

#[test]
fn a_finished_draft() {
    let temp = permits::installation();
    let root = temp.path();
    predict(root, &permits::examples());
    let report = sample("finished", root, plan(root, &permits::journey(), true));
    assert!(list(&report, "problems").is_empty());
    assert!(list(&report, "diagnostics").is_empty());
    assert!(list(&report, "requiredCases").iter().all(covered));
}

#[test]
fn a_saved_draft_after_the_installation_changed() {
    let temp = permits::installation();
    let root = temp.path();
    predict(root, &permits::examples());
    save(root, &plan(root, &permits::journey(), true));
    let path = root.join("dependencies.yaml");
    let before = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("# Agreed on Monday\n{before}")).unwrap();
    let opened = run(root, "author", &["--draft"], true);
    let report = sample("installation-changed", root, opened);
    assert!(list(&report, "problems").is_empty());
    assert_eq!(list(&report, "diagnostics").len(), 1);
    assert_eq!(report["diagnostics"][0]["severity"], "warning");
}

/// A limit in months, and a start that does not name its record.
#[test]
fn an_unfinished_draft_with_a_calendar_limit() {
    let temp = owner_question::installation();
    let root = temp.path();
    owner_question::vary(root, |service| {
        owner_question::reads(service, "record", "places", "place");
        let start = service["starts"]["submitted"].as_object_mut().unwrap();
        start.remove("subject");
    });
    owner_question::prepare(root, |all| all["timezone"] = json!("Africa/Dakar"));
    let mut edit = owner_question::after_readings(&["events.read"]);
    edit["placements"].as_array_mut().unwrap().truncate(1);
    edit["endings"] = json!([]);
    edit.as_object_mut().unwrap().remove("limitSeconds");
    edit["limit"] = json!({"after":{"months":2},"anchor":{"type":"case-started"}});
    let report = sample("calendar-limit", root, plan(root, &edit, true));
    assert_eq!(list(&report, "limitExamples").len(), 2);
    let reasons = list(&report, "points").iter();
    let mut reasons = reasons.map(|point| &point["ask"]["why"]);
    assert!(reasons.any(|why| why == "no-record"));
}

/// A case with a notice and two calendar limits, tried after IT renamed an
/// office of the saved version and changed the time zone.
#[test]
fn a_tried_case_beside_a_version_that_does_not_match() {
    let install = |root: &Path, timezone: &str| {
        owner_question::prepare(root, |all| {
            all["timezone"] = json!(timezone);
            all["workLists"]["central"]["reminder"] = json!({
                "connection":"notices","senderProfile":"transactional",
                "to":{"email":"central@example.invalid"},"locale":"en",
                "template":{"id":"check-current-reviews","version":"1"}
            });
        });
    };
    let temp = permits::installation();
    let root = temp.path();
    install(root, "Africa/Dakar");
    let mut edit = calendar::dated();
    edit["placements"][0]["reminderAfterSeconds"] = json!(20 * 86_400);
    save(root, &plan(root, &edit, true));
    let mut examples = permits::examples();
    let undecided = examples.iter_mut().find(|e| e["id"] == "undecided");
    undecided.unwrap()["reads"][0]["reminder"] = json!("accepted");
    let files = permits::promote(root, &examples, true)["files"].clone();

    let checked = permits::install(&files);
    let root = checked.path();
    install(root, "Asia/Bangkok");
    owner_question::prepare(root, |all| {
        all["workLists"]["central"]["label"] = json!("Office for permits");
    });
    let opened = run(root, "author", &["--draft"], true);
    let opened = sample("changed-version", root, opened);
    assert!(opened["checkedBase"].is_object());
    save(root, &opened);
    let mut case = calendar::undecided("2027-01-31T09:00:00Z");
    case["reads"][0]["reminder"] = json!("accepted");
    let tried = permits::try_example(root, &case, true);
    let report = sample("tried-case", root, tried);
    let codes = list(&report, "diagnostics").iter();
    let codes = codes.map(|finding| finding["code"].as_str().unwrap());
    assert_eq!(
        codes.collect::<Vec<_>>(),
        [
            "procedure.version.installation-changed",
            "procedure.version.timezone-changed"
        ]
    );
    let case = &report["case"];
    assert_eq!(list(case, "reminders")[0]["step"], "work-1");
    let mut days = list(case, "lastDays").iter();
    assert!(days.any(|day| day["step"] == "work-1"));
    assert!(case["lastDaysNote"].is_string());
}

#[test]
fn a_draft_with_a_warning() {
    let temp = permits::installation();
    let root = temp.path();
    let mut edit = permits::journey();
    // Without a decision in time, the procedure ends as if it were refused.
    let endings = edit["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["id"] != "end-7");
    edit["joins"] = json!([{"from":"work-1","exit":"pending-at-limit","to":"end-3"}]);
    let mut examples = permits::examples();
    examples.pop();
    predict(root, &examples);
    let report = sample("warning", root, plan(root, &edit, true));
    assert!(list(&report, "problems").is_empty());
    assert_eq!(list(&report, "diagnostics").len(), 1);
    assert_eq!(report["diagnostics"][0]["severity"], "warning");
    let open = list(&report, "requiredCases").iter();
    let open = open.filter(|case| !covered(case)).collect::<Vec<_>>();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0]["result"], "pending-at-limit");
}

// Test 39. These are the files that the tool wrote before an owner could ask an
// office, so a change here makes every saved procedure of a service stale.
#[test]
fn a_draft_with_activities_of_services_only_is_written_as_before() {
    let mut findings = assigned();
    findings["endings"].as_array_mut().unwrap().remove(2);
    for (temp, edit, digest) in [
        (
            permits::installation(),
            permits::journey(),
            "sha256:adc94dc631eff140b8a9871fb99774425237d563455634a59ec0e502d8b928ab",
        ),
        (
            copies::installation(),
            copies::journey(),
            "sha256:cef3024eaad7740da0f3c6f4d16890cb8f99cc1fa139c039c1d783f58ab9be76",
        ),
        (
            observations::district(),
            findings,
            "sha256:d596d25a8eec3acb5493e133f1bdb655734df4d480b567e9e4deeb4226492f45",
        ),
    ] {
        let root = temp.path();
        let planned = plan(root, &edit, true);
        let written = planned["files"].to_string();
        assert_eq!(sha256_uri(written.as_bytes()), digest);
        save(root, &planned);
        let opened = run(root, "author", &["--draft"], true);
        assert_eq!(opened["choices"], planned["choices"]);
        assert_eq!(opened["files"], planned["files"]);
    }
}

/// An owner's question that stays open after the notice, and then a decision.
#[test]
fn a_draft_with_a_question_of_the_owner() {
    let temp = late_steps::installed();
    let root = temp.path();
    predict(root, &late_steps::kept(owner_question::examples()));
    let edit = late_steps::patient(10);
    let report = sample("owner-question", root, plan(root, &edit, true));
    assert!(list(&report, "problems").is_empty());
    assert!(list(&report, "diagnostics").is_empty());
    assert!(list(&report, "requiredCases").iter().all(covered));
}

/// Two questions with every choice that the tool points out about them. The
/// first one waits and nobody is told, and the second one closes the case.
fn careless() -> Value {
    let mut edit = owner_question::two_offices();
    late_steps::wait_on(&mut edit, 0, 10);
    let step = edit["placements"][0].as_object_mut().unwrap();
    step.remove("reminderAfterSeconds");
    step.insert("whenLate".into(), json!({"type":"keep-waiting"}));
    let mut endings = edit["endings"].as_array_mut().unwrap().iter_mut();
    let unable = endings.find(|end| end["exit"] == "could-not-do").unwrap();
    unable["meaning"] = json!("refused");
    edit
}

/// The copy procedure with every choice that the tool points out at once.
fn doubtful() -> Value {
    const DAY: u32 = 86_400;
    let from = |id: &str| json!([{"role": "copy-request", "from": id}]);
    json!({
        "start": "copies.submitted",
        "limitSeconds": 90 * DAY,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {"id": "work-2", "offer": "copies.early-report", "from": "work-1", "exit": "next",
             "waitSeconds": DAY},
            {"id": "work-3", "offer": "copies.read-request", "from": "work-2", "exit": "clear"},
            {"id": "work-4", "offer": "copies.site-report", "from": "work-3", "exit": "next",
             "waitSeconds": DAY, "sources": from("work-3")},
            {"id": "work-5", "offer": "copies.decision", "from": "work-4", "exit": "clear",
             "office": "central", "waitSeconds": DAY, "correctionWaitSeconds": DAY,
             "sources": from("work-1")},
            {"id": "work-6", "offer": "copies.read-request", "from": "work-5",
             "exit": "correction-overdue"},
            {"id": "work-7", "offer": "copies.decision", "from": "work-6", "exit": "next",
             "office": "central", "waitSeconds": DAY, "sources": from("work-6")},
            {"id": "work-8", "offer": "copies.read-other-request", "from": "work-7",
             "exit": "approved"},
            {"id": "work-9", "offer": "copies.decision", "from": "work-8", "exit": "next",
             "office": "central", "waitSeconds": DAY, "sources": from("work-8")},
            {"id": "work-10", "offer": "copies.record-approval", "from": "work-9",
             "exit": "approved", "sources": from("work-6")}
        ],
        "joins": [
            {"from": "work-5", "exit": "pending-at-limit", "to": "end-1"},
            {"from": "work-5", "exit": "superseded", "to": "end-1"}
        ],
        "endings": [
            {"id": "end-1", "from": "work-5", "exit": "rejected", "label": "Copy refused"},
            {"id": "end-2", "from": "work-7", "exit": "rejected", "label": "Correction refused"}
        ]
    })
}

#[test]
fn a_draft_with_every_warning() {
    let temp = copies::started_with_a_version();
    let root = temp.path();
    let report = sample("every-warning", root, plan(root, &doubtful(), true));
    // Only a question of the owner brings the others.
    let temp = late_steps::installed();
    let root = temp.path();
    let own = sample("owner-warnings", root, plan(root, &careless(), true));
    // Only a service function can refuse a change on the way to an ending. This
    // one also tells the applicant when it accepts.
    let mut service = service_function::grant_service();
    service["offers"]["request-grant"]["function"]["tellsApplicant"] = json!(true);
    let temp = disposition::install_service(&service, &disposition::action_contract());
    let refusable = service_function::closed_by_a_person("end-7");
    let hidden = plan(temp.path(), &refusable, true);
    let hidden = sample("refused-change-warning", temp.path(), hidden);
    assert_eq!(hidden["applicantToldBy"], json!({"end-1":["work-4"]}));
    let temp = service_function::grant_installation();
    let unanswered = service_function::closed_without_an_answer();
    let open = plan(temp.path(), &unanswered, true);
    let open = sample("open-request-warning", temp.path(), open);
    let temp = order_approval::permits(None);
    let unsaid = plan(temp.path(), &order_approval::without_a_decision(), true);
    let unsaid = sample("order-warning", temp.path(), unsaid);
    let temp = decision_answers::showing("fire-safety");
    let hides = plan(temp.path(), &decision_answers::asked_on_one_way(), true);
    let hides = sample("answer-warning", temp.path(), hides);
    let temp = order_approval::permits(Some(order_approval::needed()));
    let twice = plan(temp.path(), &order_approval::ordered_twice(), true);
    let twice = sample("order-twice-warning", temp.path(), twice);
    let (temp, choices) = decision_answers::about_another_record(false);
    let elsewhere = plan(temp.path(), &choices, true);
    let elsewhere = sample("other-information-warning", temp.path(), elsewhere);
    let codes = [
        &report, &own, &hidden, &open, &unsaid, &hides, &twice, &elsewhere,
    ];
    let codes = codes.map(|report| list(report, "diagnostics"));
    let codes = codes.into_iter().flatten();
    let codes = codes.map(|finding| finding["code"].as_str().unwrap());
    // The planner source holds each code once, so a new one needs a sample.
    let source = include_str!("../../src/authoring/planner/draft/cautions.rs");
    let written = source.split('"').filter(|text| {
        text.starts_with("procedure.")
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b".-".contains(&b))
    });
    // Only a new version needs the owner's word for each ending.
    let written = written.filter(|code| *code != "procedure.ending.meaning-not-confirmed");
    assert_eq!(
        codes.collect::<BTreeSet<_>>(),
        written.collect::<BTreeSet<_>>()
    );
}

// A screen shows each result by name, also before the activity has a place.
#[test]
fn every_result_has_a_name_for_people() {
    let temp = copies::started_with_a_version();
    let report = plan(temp.path(), &doubtful(), true);
    let labels = |offer: &Value| {
        let mut activities = list(&report, "activities").iter();
        let activity = activities.find(|entry| entry["id"] == *offer).unwrap();
        activity["exitLabels"].clone()
    };
    for activity in list(&report, "activities") {
        for exit in list(activity, "exits") {
            let label = &activity["exitLabels"][exit.as_str().unwrap()];
            let label = label.as_str().unwrap_or_default();
            assert!(!label.is_empty(), "{activity}");
        }
    }
    for point in list(&report, "points") {
        let mut placed = list(&report["choices"], "placements").iter();
        if let Some(step) = placed.find(|step| step["id"] == point["from"]) {
            let exit = point["exit"].as_str().unwrap();
            assert!(labels(&step["offer"])[exit].is_string(), "{point}");
        }
    }
    for (offer, exit, label) in [
        ("copies.decision", "approved", "Copy approved"),
        ("copies.decision", "cancelled", "Cancelled"),
        (
            "copies.decision",
            "superseded",
            "Replaced by a newer request",
        ),
        (
            "copies.decision",
            "correction-overdue",
            "No correction in time",
        ),
        (
            "copies.site-question",
            "closed-without-answer",
            "Closed without an answer",
        ),
        ("copies.site-report", "unclear", "Unclear"),
        ("copies.read-request", "next", "Done"),
    ] {
        assert_eq!(labels(&json!(offer))[exit], label, "{offer} {exit}");
    }
    // Only a decision that can return the record waits for a correction.
    let question = labels(&json!("copies.site-question"));
    assert!(question.get("correction-overdue").is_none(), "{question}");
}

// The same activity and the same decision occur more than once. The report
// numbers them like the drawing does.
#[test]
fn equal_titles_are_told_apart() {
    let temp = copies::started_with_a_version();
    let root = temp.path();
    let report = plan(root, &doubtful(), true);
    let earlier = list(&report, "diagnostics").iter();
    let mut earlier = earlier.filter(|f| f["code"] == "procedure.decision.earlier-reading");
    let earlier = earlier.next().unwrap();
    let drawing = report["files"]["procedure.bpmn"].as_str().unwrap();
    for (id, title) in [
        ("work-1", "Read the proposed copy request"),
        ("work-3", "Read the proposed copy request · 2"),
    ] {
        assert!(
            drawing.contains(&format!("id=\"{id}\" name=\"{title}\"")),
            "{title}"
        );
        assert!(
            words(earlier).contains(&format!("\\\"{title}\\\"")),
            "{title}: {earlier}"
        );
    }

    let mut edit = doubtful();
    let mut second = edit["endings"][0].clone();
    second["id"] = json!("end-3");
    second["exit"] = json!("cancelled");
    edit["endings"].as_array_mut().unwrap().push(second);
    let report = plan(root, &edit, true);
    let problems = list(&report, "problems").iter();
    let mut twice = problems.filter(|problem| problem["reason"] == "duplicate-ending");
    let twice = twice.next().unwrap();
    assert_eq!(
        twice["message"],
        "\"Copy refused · 2\" has the same name as \"Copy refused\"."
    );
    let ids = list(twice, "related").iter().map(|place| &place["message"]);
    assert_eq!(ids.collect::<Vec<_>>(), ["end-3", "end-1"]);
}

// The drawing numbers equal titles in route order, which can differ from the
// order in the choices file.
#[test]
fn a_title_is_the_one_in_the_drawing_after_a_join() {
    let temp = copies::installation();
    let root = temp.path();
    let mut edit = copies::journey();
    edit["endings"] = json!([]);
    edit["placements"] = json!([
        {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
        {"id": "work-2", "offer": "copies.site-report", "from": "work-1", "exit": "next",
         "waitSeconds": 86_400},
        {"id": "work-3", "offer": "copies.read-request", "from": "work-2", "exit": "clear"},
        {"id": "work-4", "offer": "copies.read-request", "from": "work-2", "exit": "unclear"}
    ]);
    edit["joins"] = json!([{"from": "work-4", "exit": "next", "to": "work-3"}]);
    let report = plan(root, &edit, true);
    let drawing = report["files"]["procedure.bpmn"].as_str().unwrap();
    let problems = list(&report, "problems").iter();
    let mut open = problems.filter(|p| p["reason"] == "open-result" && p["step"] == "work-3");
    let message = open.next().unwrap()["message"].as_str().unwrap();
    let (_, title) = drawing.split_once(r#"id="work-3" name=""#).unwrap();
    let title = title.split('"').next().unwrap();
    assert!(
        message.contains(&format!("\"{title}\"")),
        "{title}: {message}"
    );
}

// An identifier that the choices may not use is an ordinary word in a text.
#[test]
fn a_refused_identifier_does_not_replace_a_word() {
    let temp = copies::installation();
    let root = temp.path();
    let mut edit = copies::journey();
    edit["placements"][0]["id"] = json!("activity");
    let report = plan(root, &edit, false);
    let message = report["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.starts_with("Each activity needs"), "{message}");
}

// Someone who edits the choices file needs the identifier in the text too.
#[test]
fn the_terminal_shows_identifiers_behind_the_titles() {
    let temp = copies::started_with_a_version();
    let root = temp.path();
    let shown = |edit: &Value| {
        fs::write(root.join("choices.json"), edit.to_string()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
        let ran = command.arg("author").arg(root).arg("--plan").output();
        String::from_utf8(ran.unwrap().stderr).unwrap()
    };
    let text = shown(&doubtful());
    assert!(
        text.contains("\"Read the proposed copy request · 2\" (work-3)"),
        "{text}"
    );
    assert!(
        text.contains("the case ends with \"Copy refused\" (end-1)"),
        "{text}"
    );
    assert!(
        text.contains("result \"Copy refused\" (rejected) of"),
        "{text}"
    );
    assert!(
        text.contains("Add the office that looks into it (followUp) to"),
        "{text}"
    );
    let differs = "leads to \"Copy refused\" (end-1), which would say \"Refused\" (refused). It fits \"Closed without a decision\" (closed-without-decision).";
    assert!(text.contains(differs), "{text}");
    assert!(
        text.contains("the office \"Central records office\" (central)"),
        "{text}"
    );
    let mut edit = doubtful();
    edit["placements"][1]["offer"] = json!("copies.unknown");
    let text = shown(&edit);
    assert!(
        text.contains("\"Activity 2\" (work-2) uses an activity that is not installed"),
        "{text}"
    );
}

// Titles stand first here as well, also for the result that leads to a step.
#[test]
fn the_terminal_shows_the_route_in_the_words_of_the_owner() {
    let temp = late_steps::installed();
    let root = temp.path();
    let shown = |edit: &Value| {
        fs::write(root.join("choices.json"), edit.to_string()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
        let ran = command.arg("author").arg(root).arg("--plan").output();
        String::from_utf8(ran.unwrap().stdout).unwrap()
    };
    let mut edit = owner_question::journey();
    let text = shown(&edit);
    for line in [
        " (events.submitted) → Check the place (work-1)\n",
        "  Check the place (work-1), answer \"Yes, it is free\" (free) → Decide on the event (work-2)\n",
        "  Permitted (end-1): Granted\n",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
    edit["placements"][1]["exit"] = json!("could-not-do");
    edit["endings"][3]["exit"] = json!("free");
    let line = "(work-1), result \"Could not do it\" (could-not-do) → Decide on";
    let text = shown(&edit);
    assert!(text.contains(line), "{text}");
}

#[test]
fn a_draft_with_several_problems() {
    let temp = permits::installation();
    let root = temp.path();
    let mut edit = permits::journey();
    edit["placements"][0]
        .as_object_mut()
        .unwrap()
        .remove("office");
    for member in ["deadlineFollowUp", "limitSeconds"] {
        edit.as_object_mut().unwrap().remove(member);
    }
    let endings = edit["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["id"] != "end-1" && end["id"] != "end-3");
    predict(root, &permits::examples()[3..5]);
    let report = sample("several-problems", root, plan(root, &edit, true));
    let reasons = list(&report, "problems")
        .iter()
        .map(|problem| problem["reason"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        reasons,
        [
            "question-office",
            "deadline-follow-up",
            "open-result",
            "open-result",
            "no-limit"
        ]
    );
    let cases = list(&report, "requiredCases");
    assert!(cases.iter().any(covered) && !cases.iter().all(covered));
}

#[test]
fn choices_that_the_tool_refuses() {
    let temp = permits::installation();
    let root = temp.path();
    let mut edit = permits::journey();
    edit["placements"][1]["offer"] = json!("permits.unknown");
    let report = sample("refused", root, plan(root, &edit, false));
    assert_eq!(report["ok"], false);
    assert_eq!(report["diagnostics"][0]["path"], "/placements/1/offer");
    // A refusal shows no draft. The author's last draft stays as it is.
    assert!(report.get("files").is_none() && report.get("problems").is_none());
}

#[test]
fn a_draft_with_a_correction() {
    let temp = copies::installation();
    let root = temp.path();
    predict(root, &copies::examples());
    let report = sample("correction", root, plan(root, &copies::journey(), true));
    assert!(list(&report, "problems").is_empty());
    let overdue = copies::point(&report, "work-4", "correction-overdue");
    assert_eq!(
        overdue["correction"]["repeats"],
        json!(["work-2", "work-3"])
    );
    let cases = list(&report, "requiredCases");
    assert!(cases.iter().any(|case| case["kind"] == "correction") && cases.iter().all(covered));
}

#[test]
fn a_draft_with_a_findings_table() {
    let temp = observations::district();
    let root = temp.path();
    let mut edit = assigned();
    edit["endings"].as_array_mut().unwrap().remove(2);
    predict(root, &observations::predictions()[..3]);
    let report = sample("findings-table", root, plan(root, &edit, true));
    let rows = list(&report, "requiredCases").iter();
    let rows = rows.filter(|case| case["kind"] == "observations");
    let rows = rows.collect::<Vec<_>>();
    assert_eq!(rows.len(), 4);
    assert!(rows.iter().any(|case| covered(case)) && !rows.iter().all(|case| covered(case)));
}

#[test]
fn a_draft_beside_unreadable_examples() {
    let temp = permits::installation();
    let root = temp.path();
    fs::write(root.join("examples.json"), "{\n  \"project\": {\n").unwrap();
    let edit = permits::journey();
    let report = sample("unreadable-examples", root, plan(root, &edit, true));
    let [problem] = &list(&report, "problems")[..] else {
        panic!("{report}")
    };
    assert_eq!(problem["reason"], "examples");
    assert!(problem["line"].is_u64());
    assert!(!list(&report, "requiredCases").iter().any(covered));
}

// The name of an office may contain an underscore.
#[test]
fn an_office_with_an_underscore_is_named_by_its_label() {
    let temp = copies::installation();
    let root = temp.path();
    let mut dependencies = permits::read_yaml(&root.join("dependencies.yaml"));
    dependencies["workLists"]["records_desk"] = json!({"label": "Records desk"});
    fs::write(root.join("dependencies.yaml"), dependencies.to_string()).unwrap();
    let mut edit = copies::journey();
    edit["deadlineFollowUp"]["office"] = json!("nobody");
    let report = plan(root, &edit, false);
    let error = &report["diagnostics"][0];
    let repair = error["suggestedAction"].as_str().unwrap();
    assert!(repair.contains("\"Records desk\""), "{error}");
    assert!(!repair.contains("records_desk"), "{error}");
    assert!(
        error["related"].to_string().contains("\"records_desk\""),
        "{error}"
    );
}

// Two services can use the same label for a decision.
#[test]
fn a_missing_decision_is_named_with_its_service() {
    let temp = copies::installation();
    let root = temp.path();
    let mut edit = copies::journey();
    edit["joins"] = json!([]);
    edit["endings"] = json!([]);
    edit["placements"] = json!([
        {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
        {"id": "work-2", "offer": "copies.record-approval", "from": "work-1", "exit": "next"}
    ]);
    let report = plan(root, &edit, false);
    let error = &report["diagnostics"][0];
    let message = error["message"].as_str().unwrap();
    assert!(
        message.contains("the activity \"Decide on the proposed copy request\" on"),
        "{error}"
    );
    assert!(
        error["related"].to_string().contains("\"copies.decision\""),
        "{error}"
    );
    fs::write(root.join("choices.json"), edit.to_string()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
    let ran = command.arg("author").arg(root).arg("--plan").output();
    let text = String::from_utf8(ran.unwrap().stderr).unwrap();
    let named = "\"Decide on the proposed copy request\" (copies.decision)";
    assert!(text.contains(named), "{text}");
}
