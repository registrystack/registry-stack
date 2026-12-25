// SPDX-License-Identifier: Apache-2.0
//! A decision shows what another office answered to a question of the owner.
//! The service lists the office and the part of its answer. The answer only
//! informs: the decision stays usable where nobody asked that office.
use super::{
    disposition::standalone,
    officer_decision::read_yaml,
    owner_question::{
        activity, after_readings, asked, decided, example, install, installation, journey, place,
        promote, reads as reads_a_record, try_example, two_offices, vary,
    },
    plan, run, save, words, workflow_file,
};
use serde_json::{json, Value};
use std::{fs, path::Path};

const NOT_SHOWN: &str = "procedure.decision.answer-not-shown";
const ELSEWHERE: &str = "procedure.decision.answer-about-other-information";
const QUESTION: &str = "Is the place free on this day?";
const NOT_ASKED: &str = "This office was not asked.";
const NOT_ALWAYS: &str = "Not every case asks this office, so its answer is not shown here.";

/// The decision shows the answer and the public reason of this office.
fn shows(root: &Path, office: &str) {
    vary(root, |service| {
        service["offers"]["decision"]["review"]["resultsOf"] = json!({
            "otherAnswer":{"office":office,"part":"answer"},
            "otherReason":{"office":office,"part":"reason"}});
    });
}

pub(super) fn showing(office: &str) -> tempfile::TempDir {
    let temp = installation();
    shows(temp.path(), office);
    temp
}

fn join(from: &str, exit: &str, to: &str) -> Value {
    json!({"from":from,"exit":exit,"to":to})
}

/// Whatever the first office says, the permits office decides.
fn informed() -> Value {
    let mut choices = journey();
    let endings = choices["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["from"] == "work-2" || end["exit"] == "pending-at-limit");
    let ended = ["taken", "could-not-do", "closed-without-answer"];
    choices["joins"] = json!(ended.map(|exit| join("work-1", exit, "work-2")));
    choices
}

/// The decision with what the office reads about the other one.
fn reads(step: &str, result: &str, answer: Option<&str>, reason: Option<&str>) -> Value {
    let mut read = decided(result);
    read["id"] = json!(step);
    for (name, text) in [("otherAnswer", answer), ("otherReason", reason)] {
        if let Some(text) = text {
            read["query"][name] = json!(text);
        }
    }
    read
}

/// One example for each result of the question and of the decision.
fn informed_examples() -> Vec<Value> {
    let case = |id: &str, given: &str, reason, words: &str, result: &str, end: &str| {
        let answer = format!("\"{QUESTION}\" {words}");
        let decision = reads("work-2", result, Some(&answer), reason);
        example(id, vec![place(given, reason), decision], end)
    };
    let free = "Yes, it is free";
    let reason = Some("A market is there.");
    vec![
        case("free", "free", None, free, "approved", "end-1"),
        case(
            "taken",
            "taken",
            reason,
            "No, it is taken",
            "rejected",
            "end-2",
        ),
        case(
            "not-checked",
            "could-not-do",
            Some("The book is lost."),
            "Could not do this check",
            "rejected",
            "end-2",
        ),
        case(
            "closed",
            "closed-without-answer",
            None,
            "Closed without an answer",
            "rejected",
            "end-2",
        ),
        example("late", vec![place("pending-at-limit", None)], "end-6"),
        case("cancelled", "free", None, free, "cancelled", "end-7"),
        case("replaced", "free", None, free, "superseded", "end-8"),
        case("undecided", "free", None, free, "pending-at-limit", "end-9"),
    ]
}

fn not_shown(report: &Value) -> Vec<String> {
    found(report, NOT_SHOWN)
}

fn found(report: &Value, code: &str) -> Vec<String> {
    let all = report["diagnostics"].as_array().unwrap().iter();
    all.filter(|finding| finding["code"] == code)
        .map(words)
        .collect()
}

fn snapshot(report: &Value, step: &str) -> Value {
    let request = &workflow_file(report)["workflow"]["bindings"][step]["input"]["fields"];
    request["context"]["fields"]["snapshot"]["fields"].clone()
}

#[test]
fn a_service_lists_the_answers_that_a_decision_shows() {
    let temp = showing("public-places");
    let report = plan(temp.path(), &informed(), true);
    let shown = &activity(&report, "events.decision")["review"]["show"];
    let row = |name: &str, label: &str, role: &str, field: &str| {
        json!({"name":name,"label":format!("{label} of the office public-places"),
            "pack":"@public-places","role":role,"field":field})
    };
    let shown = shown.as_array().unwrap();
    assert_eq!(shown.len(), 5);
    assert_eq!(shown[3], row("otherAnswer", "Answer", "answer", "result"));
    assert_eq!(
        shown[4],
        row("otherReason", "Public reason", "reason", "publicReason")
    );
    // The office that decides needs no answer, so nothing is missing without one.
    for exit in ["free", "taken", "could-not-do", "closed-without-answer"] {
        assert_eq!(
            super::missing(&report, "work-1", exit, "events.decision"),
            json!([])
        );
    }
}

#[test]
fn the_office_that_decides_reads_the_question_with_every_result() {
    let temp = showing("public-places");
    let root = temp.path();
    let report = plan(root, &informed(), true);
    assert_eq!(report["problems"], json!([]), "{report}");
    assert_eq!(not_shown(&report), [""; 0]);
    let from = |path: &str| json!({"type":"step","step":"wait-work-1","path":path});
    let sent = snapshot(&report, "work-2");
    assert_eq!(sent["otherAnswer"], from("/result/result"));
    assert_eq!(sent["otherReason"], from("/publicReason"));
    save(root, &report);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["files"], report["files"]);
    for input in informed_examples() {
        let tried = try_example(root, &input, true);
        assert_eq!(tried["case"]["outcome"], input["ending"], "{input}");
    }
    // The answer alone, or no answer, is not what the office reads.
    for wrong in [Some("Yes, it is free"), Some("free"), None] {
        let decision = reads("work-2", "approved", wrong, None);
        let input = example("wrong", vec![place("free", None), decision], "end-1");
        try_example(root, &input, false);
    }

    let promoted = promote(root, &informed_examples(), true);
    let workflow = workflow_file(&promoted);
    // The decision only shows the answer. No route waits for one.
    let step = &workflow["workflow"]["activities"]["work-2"];
    assert!(step.get("requires").is_none(), "{step}");
    let checked = install(root, &promoted["files"]);
    run(checked.path(), "check", &["--deny-warnings"], true);
    let tests = run(checked.path(), "test", &[], true);
    assert_eq!(tests["fixtures"].as_array().unwrap().len(), 8, "{tests}");
    let revised = run(checked.path(), "author", &["--draft"], true);
    assert_eq!(revised["choices"]["examples"], json!(informed_examples()));

    // The finished version writes the words itself, also without the service.
    let alone = standalone(&promoted["files"]);
    run(alone.path(), "test", &[], true);
    let functions = fs::read_to_string(alone.path().join("functions.rhai")).unwrap();
    assert!(functions.contains("otherReason"), "{functions}");
    let path = alone.path().join("fixtures/taken.yaml");
    let mut fixture = read_yaml(&path);
    fixture["waits"]["wait-work-1"]["value"]["result"]["result"] = json!("unknown");
    fs::write(&path, fixture.to_string()).unwrap();
    run(alone.path(), "test", &[], false);
}

/// No reason of an office that has to stay there gets a name in the service.
#[test]
fn a_decision_never_shows_a_private_reason() {
    let temp = installation();
    vary(temp.path(), |service| {
        service["offers"]["decision"]["review"]["resultsOf"] =
            json!({"otherReason":{"office":"public-places","part":"private-reason"}});
    });
    let report = run(temp.path(), "author", &["--draft"], false);
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/offers/decision/review/resultsOf/otherReason/part"
    );
}

#[test]
fn a_decision_without_the_question_says_that_the_office_was_not_asked() {
    let temp = showing("fire-safety");
    let root = temp.path();
    let report = plan(root, &journey(), true);
    assert_eq!(report["problems"], json!([]), "{report}");
    assert_eq!(not_shown(&report), [""; 0]);
    let sent = snapshot(&report, "work-2");
    assert_eq!(sent.as_object().unwrap().len(), 5, "{sent}");
    for name in ["otherAnswer", "otherReason"] {
        assert_eq!(sent[name], json!({"type":"literal","value":NOT_ASKED}));
    }
    // The text is fixed, so no case has to repeat it.
    save(root, &report);
    let reads = |decision: Value| vec![place("free", None), decision];
    let input = example("permitted", reads(decided("approved")), "end-1");
    try_example(root, &input, true);
    let mut wrong = decided("approved");
    wrong["query"]["otherAnswer"] = json!("\"Are the exits wide enough?\" Yes, they are");
    try_example(root, &example("invented", reads(wrong), "end-1"), false);
}

/// The fire safety office is asked only when the place is free. Both ways then
/// lead to one decision.
pub(super) fn asked_on_one_way() -> Value {
    let mut choices = two_offices();
    // Two questions and a decision, one after the other.
    choices["limitSeconds"] = json!(90 * 86_400);
    let mut decision = journey()["placements"][1].clone();
    decision["id"] = json!("work-3");
    decision["from"] = json!("work-2");
    decision["exit"] = json!("wide");
    choices["placements"].as_array_mut().unwrap().push(decision);
    let endings = choices["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["exit"] != "wide" && end["exit"] != "taken");
    for (exit, number, meaning) in [
        ("approved", 10, "granted"),
        ("rejected", 11, "refused"),
        ("cancelled", 12, "closed-without-decision"),
        ("superseded", 13, "closed-without-decision"),
        ("pending-at-limit", 14, "closed-without-decision"),
    ] {
        endings.push(
            json!({"id":format!("end-{number}"),"from":"work-3","exit":exit,
            "label":format!("Decision {number}"),"meaning":meaning,
            "followUp":{"office":"permits","work":"Tell the applicant."}}),
        );
    }
    choices["joins"] = json!([join("work-1", "taken", "work-3")]);
    choices
}

#[test]
fn a_decision_that_only_some_ways_bring_an_answer_to_is_pointed_out() {
    let temp = showing("fire-safety");
    let root = temp.path();
    let report = plan(root, &asked_on_one_way(), true);
    assert_eq!(report["problems"], json!([]), "a warning only: {report}");
    let said = not_shown(&report);
    assert_eq!(said.len(), 1, "{report}");
    for part in [
        "work-3",
        "Fire safety office",
        "Only some",
        "once on each way",
    ] {
        assert!(said[0].contains(part), "{part}: {}", said[0]);
    }
    let sent = snapshot(&report, "work-3");
    let fixed = |text: &str| json!({"type":"literal","value":text});
    assert_eq!(sent["otherAnswer"], fixed(NOT_ALWAYS));
    save(root, &report);
    let mut decision = decided("rejected");
    decision["id"] = json!("work-3");
    let reads = vec![place("taken", None), decision];
    try_example(root, &example("taken", reads, "end-11"), true);

    // A decision on each way shows the answer where there is one.
    let mut choices = asked_on_one_way();
    let mut second = choices["placements"][2].clone();
    second["id"] = json!("work-4");
    second["from"] = json!("work-1");
    second["exit"] = json!("taken");
    choices["placements"].as_array_mut().unwrap().push(second);
    let ends = [
        "approved",
        "rejected",
        "cancelled",
        "superseded",
        "pending-at-limit",
    ];
    let joins = ends.iter().zip(10..);
    let joins = joins.map(|(exit, end)| join("work-4", exit, &format!("end-{end}")));
    choices["joins"] = joins.collect();
    let report = plan(root, &choices, true);
    assert_eq!(not_shown(&report), [""; 0]);
    assert_eq!(snapshot(&report, "work-3")["otherAnswer"]["type"], "step");
    assert_eq!(snapshot(&report, "work-4")["otherAnswer"], fixed(NOT_ASKED));
}

/// Every case asks the office about the exits. Some ask it a second question.
#[test]
fn a_second_answer_of_one_office_that_only_some_cases_bring_is_pointed_out() {
    let temp = showing("fire-safety");
    let root = temp.path();
    let mut choices = asked_on_one_way();
    let steps = choices["placements"].as_array_mut().unwrap();
    let mut second = steps[1].clone();
    second["id"] = json!("work-4");
    second["label"] = json!("Check the heating");
    second["ask"]["question"] = json!("Is the heating safe?");
    second["ask"]["answers"] = json!([{"id":"safe","label":"Yes, it is safe"}]);
    second["from"] = json!("work-2");
    second["exit"] = json!("wide");
    steps[2]["from"] = json!("work-4");
    steps[2]["exit"] = json!("safe");
    steps.insert(2, second);
    choices["joins"] = json!([join("work-2", "could-not-do", "work-3")]);
    choices["endings"]
        .as_array_mut()
        .unwrap()
        .retain(|end| end["from"] != "work-2" || end["exit"] != "could-not-do");
    let report = plan(root, &choices, true);
    let said = not_shown(&report);
    assert_eq!(said.len(), 1, "{report}");
    for part in [
        "work-3",
        "Fire safety office",
        "Check the heating",
        "left out",
    ] {
        assert!(said[0].contains(part), "{part}: {}", said[0]);
    }
    let shows = said[0].find("work-2").unwrap();
    assert!(shows < said[0].find("work-4").unwrap(), "{}", said[0]);
    let from = &snapshot(&report, "work-3")["otherAnswer"]["step"];
    assert_eq!(*from, "wait-work-2");
}

/// The question is about the place that a register returned, and the decision
/// about the application.
pub(super) fn about_another_record(named: bool) -> (tempfile::TempDir, Value) {
    let temp = showing("public-places");
    vary(temp.path(), |service| {
        reads_a_record(service, "record", "places", "place");
        if !named {
            let start = service["starts"]["submitted"].as_object_mut().unwrap();
            start.remove("subject").unwrap();
        }
    });
    let mut choices = after_readings(&["events.read"]);
    let mut decision = journey()["placements"][1].clone();
    decision["id"] = json!("work-3");
    decision["from"] = json!("work-2");
    choices["placements"].as_array_mut().unwrap().push(decision);
    choices["endings"].as_array_mut().unwrap().remove(0);
    (temp, choices)
}

#[test]
fn an_answer_about_other_information_than_the_decision_is_pointed_out() {
    let (temp, choices) = about_another_record(false);
    let report = plan(temp.path(), &choices, true);
    let said = found(&report, ELSEWHERE);
    assert_eq!(said.len(), 1, "{report}");
    for part in ["work-3", "the start", "work-2", "work-1"] {
        assert!(said[0].contains(part), "{part}: {}", said[0]);
    }
    // The question is about the application where the start names it.
    let (temp, choices) = about_another_record(true);
    let report = plan(temp.path(), &choices, true);
    assert_eq!(found(&report, ELSEWHERE), [""; 0]);
}

#[test]
fn the_owner_chooses_between_two_questions_to_one_office() {
    let temp = showing("public-places");
    let root = temp.path();
    // The second question goes to the office that answered the first one.
    let mut choices = asked_on_one_way();
    choices.as_object_mut().unwrap().remove("joins").unwrap();
    choices["placements"][1]["office"] = json!("public-places");
    choices["placements"][1]["ask"]["facts"] = json!(["place"]);
    choices["placements"][1]["sources"] =
        json!([{"pack":"events","role":"event-application","from":"start"}]);
    let taken = two_offices()["endings"][2].clone();
    assert_eq!(taken["exit"], "taken");
    choices["endings"].as_array_mut().unwrap().push(taken);
    let report = plan(root, &choices, true);
    let problems = report["problems"].as_array().unwrap();
    assert_eq!(problems.len(), 1, "{report}");
    assert_eq!(problems[0]["step"], "work-3");
    let said = words(&problems[0]);
    assert!(said.contains("Answer of the office"), "{said}");
    let open = report["suppliers"].as_array().unwrap().iter();
    let mut open = open.filter(|row| row["id"] == "work-3" && row["pack"] == "@public-places");
    assert_eq!(open.next().unwrap()["from"], json!(["work-1", "work-2"]));

    let source = |from: &str| {
        json!([{"pack":"@public-places","role":"answer","from":from},
            {"pack":"@public-places","role":"reason","from":from}])
    };
    choices["placements"][2]["sources"] = source("work-1");
    let report = plan(root, &choices, true);
    assert_eq!(report["problems"], json!([]), "{report}");
    save(root, &report);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["choices"], report["choices"]);
    let answer = format!("\"{QUESTION}\" Yes, it is free");
    let given = vec![
        place("free", None),
        asked("work-2", json!({"place":"Harbour square"}), "wide", None),
        reads("work-3", "approved", Some(&answer), None),
    ];
    try_example(root, &example("chosen", given, "end-10"), true);
    // The reason belongs to the answer that the office reads.
    let mut parts = source("work-1");
    parts[1]["from"] = json!("work-2");
    choices["placements"][2]["sources"] = parts;
    let refused = plan(root, &choices, false);
    assert_eq!(refused["diagnostics"][0]["path"], "/placements/2/sources");
    // Only a question to that office can supply its answer.
    choices["placements"][2]["sources"] = source("start");
    let refused = plan(root, &choices, false);
    assert_eq!(refused["diagnostics"][0]["path"], "/placements/2/sources/0");
}

#[test]
fn a_shown_answer_has_a_name_of_its_own_and_an_office_that_answers() {
    let answer = |office: &str| json!({"office":office,"part":"answer"});
    for (listed, says) in [
        (json!({"place":answer("public-places")}), "does not use"),
        (
            json!({"one":answer("public-places"),"two":answer("public-places")}),
            "each part",
        ),
        (json!({"other":answer("permits")}), "answers no questions"),
        (json!({"other":answer("unknown")}), "answers no questions"),
    ] {
        let temp = installation();
        vary(temp.path(), |service| {
            service["offers"]["decision"]["review"]["resultsOf"] = listed.clone();
        });
        let report = run(temp.path(), "author", &["--draft"], false);
        assert!(words(&report["diagnostics"][0]).contains(says), "{report}");
    }
}

/// The place check, the fire safety check, the decision and then the permit.
fn starter_route() -> Value {
    let mut choices = asked_on_one_way();
    choices.as_object_mut().unwrap().remove("joins").unwrap();
    let issue = json!({"id":"work-4","offer":"events.issue","from":"work-3","exit":"approved"});
    choices["placements"].as_array_mut().unwrap().push(issue);
    let endings = choices["endings"].as_array_mut().unwrap();
    let mut decided = endings.iter_mut();
    let issued = decided.find(|end| end["exit"] == "approved").unwrap();
    issued["from"] = json!("work-4");
    issued["exit"] = json!("next");
    let mut refused = issued.clone();
    refused["id"] = json!("end-15");
    refused["exit"] = json!("refused");
    refused["label"] = json!("Permit not issued");
    refused["meaning"] = json!("other");
    endings.push(refused);
    endings.push(two_offices()["endings"][2].clone());
    choices
}

#[test]
fn the_starter_issues_a_permit_after_a_decision_that_knows_the_fire_safety_answer() {
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &starter_route(), true);
    assert_eq!(report["problems"], json!([]), "{report}");
    assert_eq!(not_shown(&report), [""; 0]);
    save(root, &report);
    let shown = json!({"place":"Harbour square","place-answer":"Yes, it is free"});
    let mut decision = decided("approved");
    decision["id"] = json!("work-3");
    decision["query"]["fireSafety"] = json!("\"Are the exits wide enough?\" Yes, they are");
    let issue = json!({"id":"work-4","result":"next",
        "query":{"application":"application-7","version":"3"},
        "output":{"receiptId":"00000000-0004-4000-8000-000000000001"}});
    let given = vec![
        place("free", None),
        asked("work-2", shown, "wide", None),
        decision,
        issue,
    ];
    let tried = try_example(root, &example("issued", given, "end-10"), true);
    assert_eq!(tried["case"]["outcome"], "end-10", "{tried}");

    // The word of IT in the service keeps the permit behind the approval.
    let mut choices = starter_route();
    choices["placements"].as_array_mut().unwrap().remove(2);
    choices["placements"][2]["from"] = json!("work-2");
    choices["placements"][2]["exit"] = json!("wide");
    let endings = choices["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["from"] != "work-3");
    let report = plan(root, &choices, true);
    let problems = report["problems"].as_array().unwrap();
    assert_eq!(problems.len(), 1, "{report}");
    assert_eq!(problems[0]["step"], "work-4");
    assert_eq!(problems[0]["reason"], "decision-missing");
}
