// SPDX-License-Identifier: Apache-2.0
//! The draft report lists each case that an example has to try before the
//! procedure can be saved. Saving uses the same list.
use super::{
    late_steps, observations as readings, officer_answer as opinions, officer_decision as permits,
    owner_question as asks, *,
};

fn cases(report: &Value) -> &Vec<Value> {
    report["requiredCases"].as_array().unwrap()
}

fn untried(report: &Value) -> Vec<&Value> {
    let open = |case: &&Value| case["coveredBy"].as_array().unwrap().is_empty();
    cases(report).iter().filter(open).collect()
}

/// Leave out one example at a time. The report and the save must agree on
/// whether anything is still to try, and on what.
fn check(root: &Path, all: &[Value], promote: impl Fn(&Path, &[Value], bool) -> Value) {
    let whole = promote(root, all, true);
    assert!(whole.get("files").is_some());
    let report = run(root, "author", &["--draft"], true);
    assert_eq!(untried(&report), Vec::<&Value>::new());
    for gone in 0..all.len() {
        let mut rest = all.to_vec();
        let gone = rest.remove(gone);
        let probe = json!({"project":{"id":"probe","label":"Probe"},"examples":rest});
        fs::write(root.join("examples.json"), probe.to_string()).unwrap();
        let report = run(root, "author", &["--draft"], true);
        let open = untried(&report);
        let refused = promote(root, &rest, open.is_empty());
        let Some(first) = open.first() else {
            continue;
        };
        let message = words(&refused["diagnostics"][0]);
        assert_eq!(refused["diagnostics"][0]["path"], "/examples");
        let part = match first["kind"].as_str().unwrap() {
            "result" => first["result"].as_str().unwrap(),
            _ => first["step"].as_str().unwrap(),
        };
        assert!(message.contains(part), "{}: {message}", gone["id"]);
    }
}

#[test]
fn every_result_of_a_decision_and_every_ending_is_a_case() {
    let temp = permits::installation();
    let root = temp.path();
    let report = plan(root, &permits::journey(), true);
    let results = ["approved", "rejected", "changes-requested", "cancelled"];
    let results = results
        .into_iter()
        .chain(["superseded", "pending-at-limit"]);
    let listed = cases(&report);
    for result in results.clone() {
        let case = json!({"kind":"result","step":"work-1","result":result,"coveredBy":[]});
        assert!(listed.contains(&case), "{report}");
    }
    for ending in 1..=7 {
        let case = json!({"kind":"ending","step":format!("end-{ending}"),"coveredBy":[]});
        assert!(listed.contains(&case), "{report}");
    }
    assert_eq!(listed.len(), results.count() + 7);
    save(root, &report);
    check(root, &permits::examples(), permits::promote);

    let report = run(root, "author", &["--draft"], true);
    let by = |step: &str, result: &str| {
        let mut found = cases(&report).iter();
        let found = found.find(|c| c["step"] == step && (c["result"] == result));
        found.unwrap()["coveredBy"].clone()
    };
    // The last round left out the example without a decision.
    assert_eq!(by("work-1", "approved"), json!(["approved", "unpaid"]));
    assert_eq!(by("work-1", "pending-at-limit"), json!([]));
}

/// The place check with a third answer that goes the way of the first one.
fn half_free() -> (Value, Value) {
    let mut choices = asks::journey();
    let answers = choices["placements"][0]["ask"]["answers"].as_array_mut();
    answers
        .unwrap()
        .push(json!({"id":"half","label":"Only half of it"}));
    choices["joins"] = json!([{"from":"work-1","exit":"half","to":"work-2"}]);
    let reads = vec![asks::place("half", None), asks::decided("approved")];
    (choices, asks::example("only-half", reads, "end-1"))
}

fn answer(result: &str, by: &[&str]) -> Value {
    json!({"kind":"result","step":"work-1","result":result,"coveredBy":by})
}

#[test]
fn every_answer_to_a_question_of_the_owner_is_a_case() {
    let temp = asks::installation();
    let root = temp.path();
    let (choices, half) = half_free();
    let report = plan(root, &choices, true);
    let listed = cases(&report).iter();
    let listed = listed.filter(|case| case["step"] == "work-1");
    let results = [
        "free",
        "taken",
        "half",
        "could-not-do",
        "closed-without-answer",
        "pending-at-limit",
    ];
    assert_eq!(
        listed.collect::<Vec<_>>(),
        results
            .map(|result| answer(result, &[]))
            .iter()
            .collect::<Vec<_>>()
    );
    save(root, &report);

    // Each ending is reached without the third answer.
    let refused = asks::promote(root, &asks::examples(), false);
    let said = words(&refused["diagnostics"][0]);
    for part in ["work-1", "Check the place", "Only half of it"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(!said.contains("taken"), "{said}");
    let report = run(root, "author", &["--draft"], true);
    assert_eq!(untried(&report), [&answer("half", &[])]);
    let mut all = asks::examples();
    all.push(half);
    check(root, &all, asks::promote);
}

/// Nobody can choose the end of a step that waits as long as the case.
#[test]
fn a_question_that_stays_open_has_no_case_for_the_end_of_its_time() {
    let temp = asks::installation();
    let root = temp.path();
    let (mut choices, half) = half_free();
    let step = choices["placements"][0].as_object_mut().unwrap();
    step.remove("waitSeconds");
    step.insert("whenLate".into(), json!({"type":"keep-waiting"}));
    let endings = choices["endings"].as_array_mut().unwrap();
    endings.retain(|end| end["id"] != "end-6");
    let report = plan(root, &choices, true);
    let mut asked = cases(&report)
        .iter()
        .filter(|case| case["step"] == "work-1");
    assert!(asked.all(|case| case["result"] != "pending-at-limit"));
    save(root, &report);
    let mut all = late_steps::kept(asks::examples());
    all.push(half);
    check(root, &all, asks::promote);
}

/// The files of a version as if it was saved without this example.
fn without(mut files: Value, example: &str) -> Value {
    let all = files.as_object_mut().unwrap();
    all.remove(&format!("fixtures/{example}.yaml")).unwrap();
    let workflow = all["workflow.yaml"].as_str().unwrap();
    let entry = format!("- {example}");
    let kept = workflow.split_inclusive('\n');
    let kept = kept.filter(|line| line.trim() != entry).collect::<String>();
    assert_eq!(kept.lines().count() + 1, workflow.lines().count());
    all["workflow.yaml"] = json!(kept);
    files
}

/// Before an answer was a case, a version could be saved without trying it.
/// It holds what a version of now holds, less that example.
#[test]
fn a_version_that_never_tried_an_answer_still_opens_and_the_next_one_tries_it() {
    let temp = asks::installation();
    let root = temp.path();
    let (choices, half) = half_free();
    save(root, &plan(root, &choices, true));
    let mut all = asks::examples();
    all.push(half);
    let whole = asks::promote(root, &all, true)["files"].clone();
    let files = without(whole, "only-half");

    let before = asks::install(root, &files);
    let root = before.path();
    run(root, "check", &["--deny-warnings"], true);
    run(root, "test", &[], true);
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["problems"], json!([]));
    assert_eq!(untried(&opened), [&answer("half", &[])]);
    save(root, &opened);
    let refused = asks::promote(root, &asks::examples(), false);
    assert!(
        words(&refused["diagnostics"][0]).contains("Only half of it"),
        "{refused}"
    );
    let next = asks::promote(root, &all, true);
    assert_eq!(next["procedure"]["version"], "2");

    // Every other case is still part of a saved version.
    let files = without(files, "refused");
    let cut = asks::install(root, &files);
    run(cut.path(), "check", &[], false);
}

/// IT wrote this question in the service, and the same rule holds.
#[test]
fn every_answer_to_a_question_of_a_service_is_a_case() {
    let temp = opinions::installation();
    let root = temp.path();
    let report = plan(root, &opinions::journey(), true);
    let listed = cases(&report)
        .iter()
        .filter(|case| case["step"] == "work-3");
    let results = [
        "approved",
        "not-suitable",
        "closed-without-answer",
        "pending-at-limit",
    ];
    assert_eq!(
        listed.map(|case| &case["result"]).collect::<Vec<_>>(),
        results
    );
    save(root, &report);

    // Other examples reach the ending of this answer too.
    let mut all = opinions::examples();
    let unsuitable = |example: &Value| example["id"] == "not-suitable";
    let at = all.iter().position(unsuitable).unwrap();
    all[at]["id"] = json!("unsuitable");
    let mut fewer = all.clone();
    fewer.remove(at);
    let refused = opinions::promote(root, &fewer, false);
    let said = words(&refused["diagnostics"][0]);
    for part in ["work-3", "Ask an accessibility office", "Not suitable"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    let whole = opinions::promote(root, &all, true)["files"].clone();

    // A version from before still opens, and its draft shows the open case.
    let before = opinions::install(&without(whole, "unsuitable"));
    let root = before.path();
    run(root, "check", &["--deny-warnings"], true);
    run(root, "test", &[], true);
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["problems"], json!([]));
    let open = json!({"kind":"result","step":"work-3","result":"not-suitable","coveredBy":[]});
    assert_eq!(untried(&opened), [&open]);
}

#[test]
fn every_combination_of_a_findings_table_is_a_case() {
    let temp = readings::district();
    let root = temp.path();
    let mut edit = assigned();
    edit["endings"].as_array_mut().unwrap().remove(2);
    let report = plan(root, &edit, true);
    let tables = cases(&report)
        .iter()
        .filter(|case| case["kind"] == "observations")
        .collect::<Vec<_>>();
    assert_eq!(tables.len(), 4);
    assert_eq!(
        tables[1],
        &json!({"kind":"observations","step":"work-2","finding":"unserved",
            "observations":{"access":"passed","shelter":"failed"},"coveredBy":[]})
    );
    save(root, &report);
    check(root, &readings::predictions(), readings::promote);
}

#[test]
fn a_reopened_procedure_counts_the_examples_it_was_saved_with() {
    let temp = permits::installation();
    let root = temp.path();
    save(root, &plan(root, &permits::journey(), true));
    let files = permits::promote(root, &permits::examples(), true)["files"].clone();
    let checked = permits::install(&files);
    let report = run(checked.path(), "author", &["--draft"], true);
    assert_eq!(untried(&report), Vec::<&Value>::new());
    assert!(!cases(&report).is_empty());
}

#[test]
fn unreadable_examples_are_a_problem_and_cover_nothing() {
    let temp = permits::installation();
    let root = temp.path();
    let whole = json!({"project":{"id":"permit-review","label":"Decide"},
        "examples":permits::examples()});
    let mut unknown = whole.clone();
    unknown["examples"][1]["resutl"] = json!("private words");
    let mut twice = whole.clone();
    twice["examples"][1]["id"] = json!("approved");
    for (text, path) in [
        ("{".to_owned(), ""),
        (unknown.to_string(), "/examples/1"),
        (twice.to_string(), "/examples/1/id"),
    ] {
        fs::write(root.join("examples.json"), text).unwrap();
        let report = plan(root, &permits::journey(), true);
        assert!(report["files"]["workflow.yaml"].is_string());
        assert_eq!(untried(&report).len(), cases(&report).len());
        let problems = report["problems"].as_array().unwrap();
        assert_eq!(problems.len(), 1, "{report}");
        assert_eq!(problems[0]["reason"], "examples");
        assert_eq!(problems[0]["file"], "examples.json");
        assert!(problems[0]["line"].is_u64(), "{report}");
        let found = problems[0]["path"].as_str().unwrap();
        assert!(found.starts_with(path), "{found}");
        assert!(!problems[0].to_string().contains("private words"));
        assert!(report.get("rehearsalBlocker").is_none());
    }
    // Nothing tried yet is not a mistake.
    let mut none = whole;
    none["examples"] = json!([]);
    fs::write(root.join("examples.json"), none.to_string()).unwrap();
    let report = plan(root, &permits::journey(), true);
    assert_eq!(report["problems"], json!([]));
}
