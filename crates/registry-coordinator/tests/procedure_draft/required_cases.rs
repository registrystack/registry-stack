// SPDX-License-Identifier: Apache-2.0
//! The draft report lists each case that an example has to try before the
//! procedure can be saved. Saving uses the same list.
use super::{observations as readings, officer_decision as permits, *};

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
