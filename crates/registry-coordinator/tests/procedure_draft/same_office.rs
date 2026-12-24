// SPDX-License-Identifier: Apache-2.0
//! Casework keeps one request for each version of an application and each
//! policy. An office that is asked twice about one version sees one request,
//! also in a procedure without a correction.
use super::{
    officer_decision::{
        example, examples, install, installation, journey, promote, read_yaml, try_example, vary,
    },
    plan, run, save, words,
};
use serde_json::{json, Value};
use std::{fs, path::Path};

const DECISION: &str = "permits.decision";
const OUTDATED: &str = "procedure.version.installation-changed";
const EXITS: [&str; 5] = [
    "rejected",
    "changes-requested",
    "cancelled",
    "superseded",
    "pending-at-limit",
];

/// Every other result of a decision ends where the first decision ends.
fn end_like_the_first(choices: &mut Value, id: &str) {
    let joins = EXITS
        .iter()
        .zip(3..)
        .map(|(exit, end)| json!({"from": id, "exit": exit, "to": format!("end-{end}")}));
    let joins = joins.collect::<Vec<_>>();
    match choices["joins"].as_array_mut() {
        Some(all) => all.extend(joins),
        None => choices["joins"] = json!(joins),
    }
}

/// The central office decides, and `office` decides after its approval.
fn after_approval(office: &str) -> Value {
    let mut choices = journey();
    let placements = choices["placements"].as_array_mut().unwrap();
    let mut second = placements[0].clone();
    second["id"] = json!("work-3");
    second["from"] = json!("work-1");
    second["exit"] = json!("approved");
    second["office"] = json!(office);
    placements[1]["from"] = json!("work-3");
    placements.insert(1, second);
    end_like_the_first(&mut choices, "work-3");
    choices
}

fn warnings(report: &Value) -> Vec<Value> {
    let all = report["diagnostics"].as_array().unwrap().iter();
    all.filter(|finding| finding["code"] == "procedure.decision.same-office-again")
        .cloned()
        .collect()
}

/// Every way through [`after_approval`].
fn every_case() -> Vec<Value> {
    let samples = examples();
    let read = |id: &str, result: &str| {
        let mut read = samples[0]["reads"][usize::from(id == "work-2")].clone();
        read["id"] = json!(id);
        read["result"] = json!(result);
        read
    };
    let case = |id: String, reads: Value, ending: &Value| {
        let end = ending["ending"].as_str().unwrap();
        let mut case = example(&id, &[], (end, ending["office"].as_str().unwrap()));
        case["reads"] = reads;
        case
    };
    let first = || read("work-1", "approved");
    let mut cases = Vec::new();
    for (sample, fee) in samples.iter().zip(["paid", "unpaid"]) {
        let reads = json!([first(), read("work-3", "approved"), read("work-2", fee)]);
        cases.push(case(fee.into(), reads, sample));
    }
    for ((sample, exit), number) in samples[2..].iter().zip(EXITS).zip(1..) {
        let once = json!([read("work-1", exit)]);
        cases.push(case(format!("first-{number}"), once, sample));
        let twice = json!([first(), read("work-3", exit)]);
        cases.push(case(format!("second-{number}"), twice, sample));
    }
    cases
}

/// The one problem of a draft in which work-3 asks what work-1 asked.
#[track_caller]
fn repeated(report: &Value) -> Value {
    let problems = report["problems"].as_array().unwrap();
    assert_eq!(problems.len(), 1, "{report}");
    let problem = &problems[0];
    assert_eq!(problem["reason"], "same-office-again");
    assert_eq!(problem["step"], "work-3");
    assert_eq!(problem["path"], "/placements/1/office");
    assert_eq!(report["rehearsalBlocker"], "same-office-again");
    assert!(warnings(report).is_empty(), "said once: {report}");
    let places = problem["related"].as_array().unwrap().iter();
    let named = places.map(|place| place["message"].as_str().unwrap());
    let steps = named.filter(|id| id.starts_with("work-"));
    assert_eq!(steps.collect::<Vec<_>>(), ["work-3", "work-1"]);
    let said = words(problem);
    for part in [
        "work-3",
        "work-1",
        "the same version",
        "also when it was withdrawn",
        "nobody would be asked",
        "another office",
        "newer version",
        "your own question",
        "waitSeconds",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    problem.clone()
}

/// Choose another office for the later decision, and save a checked version.
fn repair(root: &Path, mut choices: Value) {
    choices["placements"][1]["office"] = json!("coastal");
    let report = plan(root, &choices, true);
    assert_eq!(report["problems"], json!([]));
    save(root, &report);
    let version = install(&promote(root, &every_case(), true)["files"]);
    run(version.path(), "check", &["--deny-warnings"], true);
    run(version.path(), "test", &[], true);
}

#[test]
fn a_drawn_second_request_to_the_same_office_is_shown_and_can_be_repaired() {
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &after_approval("central"), true);
    let problem = repeated(&report);
    save(root, &report);

    // No case can be tried, and no version saved, before the repair.
    let tried = try_example(root, &every_case()[0], false);
    let promoted = promote(root, &every_case(), false);
    for refused in [tried, promoted] {
        let finding = &refused["diagnostics"][0];
        assert_eq!(finding["message"], problem["message"]);
        assert_eq!(finding["path"], problem["path"]);
    }

    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(repeated(&opened), problem);
    assert_eq!(opened["files"], report["files"]);
    repair(root, opened["choices"].clone());
}

/// What an earlier version wrote as `authoring.dependencies` for the starter
/// with the central office in both places. It covers the services, the offices
/// and the placements, so it changes with the starter.
const SELECTION: &str = "sha256:738aec19397cb2c5591ad9114d6d6671025b6389d0828901a8a64f7fba34d671";

/// The files of a version in which work-3 asks under the policy of work-1, as
/// version 0.61 saved them. `files` hold it with two policies, and `selection`
/// is what the version says about its services and offices.
fn saved_before(mut files: Value, selection: &str) -> Value {
    let checked = install(&files);
    let workflow = read_yaml(&checked.path().join("workflow.yaml"));
    let replies = read_yaml(&checked.path().join("fixtures/paid.yaml"))["replies"].clone();
    let binding = |step: &str, member: &str| {
        let bindings = &workflow["workflow"]["bindings"];
        bindings[step]["input"]["fields"]["policy"]["value"][member].clone()
    };
    let sent = |step: &str| replies[step][0]["value"]["submissionDigest"].clone();
    let same = [
        (binding("work-3", "id"), binding("work-1", "id")),
        (binding("work-3", "digest"), binding("work-1", "digest")),
        (sent("work-3"), sent("work-1")),
        (
            workflow["authoring"]["dependencies"].clone(),
            json!(selection),
        ),
    ];
    for body in files.as_object_mut().unwrap().values_mut() {
        let mut text = body.as_str().unwrap().to_owned();
        for (later, earlier) in &same {
            text = text.replace(later.as_str().unwrap(), earlier.as_str().unwrap());
        }
        *body = json!(text);
    }
    files
}

/// Version 0.61 saved such a procedure as checked. Its files hold what the
/// version with two offices holds, with the first office in both places.
fn saved_with_one_office() -> tempfile::TempDir {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &after_approval("coastal"), true));
    let files = promote(root, &every_case(), true)["files"].clone();
    let mut files = saved_before(files, SELECTION);
    let text = files["workflow.yaml"].as_str().unwrap();
    files["workflow.yaml"] = json!(text.replacen("office: coastal", "office: central", 1));
    install(&files)
}

#[test]
fn a_saved_version_that_asks_the_same_office_twice_opens_and_can_be_repaired() {
    let old = saved_with_one_office();
    let root = old.path();
    let refused = run(root, "check", &[], false);
    let code = &refused["diagnostics"][0]["code"];
    assert_eq!(code, "coordinator.definition.repeated-question");
    let package = root.join("package");
    run(
        root,
        "package",
        &["--output", package.to_str().unwrap()],
        false,
    );
    assert!(!package.exists());
    let opened = run(root, "author", &["--draft"], true);
    repeated(&opened);
    repair(root, opened["choices"].clone());
}

/// The service offers a second decision, under this policy.
fn renewal(root: &Path, policy_id: &str) {
    vary(root, |service| {
        let mut offer = service["offers"]["decision"].clone();
        let policy = &mut offer["review"]["offices"]["central"]["policy"];
        if policy["id"] != policy_id {
            policy["id"] = json!(policy_id);
            policy["digest"] = json!(format!("sha256:{}", "a".repeat(64)));
        }
        offer["review"]["offices"]
            .as_object_mut()
            .unwrap()
            .remove("coastal")
            .unwrap();
        service["offers"]["renewal"] = offer;
    });
}

const OWN: &str = "central-permit-renewal";
const SHARED: &str = "central-permit-decision";

/// The files of a version with two activities, each under its own policy.
fn two_policies() -> Value {
    let temp = installation();
    let root = temp.path();
    renewal(root, OWN);
    let mut choices = after_approval("central");
    choices["placements"][1]["offer"] = json!("permits.renewal");
    save(root, &plan(root, &choices, true));
    promote(root, &every_case(), true)["files"].clone()
}

/// The one warning that the version does not match the installation.
#[track_caller]
fn outdated(report: &Value) -> String {
    let all = report["diagnostics"].as_array().unwrap().iter();
    let found = all
        .filter(|one| one["code"] == OUTDATED)
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "{report}");
    words(found[0])
}

const NOT_PLAYED: &str = "examples of the version were not played";

/// Two activities had one policy when the version was saved. IT gave the later
/// one a policy of its own, so nothing is left to repair in the choices.
#[test]
fn a_saved_version_opens_after_its_later_question_got_a_policy_of_its_own() {
    let before = format!("sha256:{}", "b".repeat(64));
    let old = install(&saved_before(two_policies(), &before));
    let root = old.path();
    renewal(root, OWN);

    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["problems"], json!([]), "{opened}");
    assert!(warnings(&opened).is_empty(), "{opened}");
    assert!(outdated(&opened).contains(NOT_PLAYED), "{opened}");
    save(root, &opened);
    let project = json!({"id": "permit-review", "label": "Decide on the application"});
    let examples = json!({"project": project, "examples": every_case()});
    fs::write(root.join("examples.json"), examples.to_string()).unwrap();
    let promoted = run(root, "author", &["--promote"], true);
    assert_eq!(promoted["procedure"]["version"], "2");
    let next = install(&promoted["files"]);
    renewal(next.path(), OWN);
    run(next.path(), "check", &["--deny-warnings"], true);
    run(next.path(), "test", &[], true);
}

/// A choice that no longer fits is named at its own place, not as a question
/// that repeats another.
#[test]
fn a_saved_version_that_asks_a_removed_office_twice_names_the_choice() {
    let old = saved_with_one_office();
    let root = old.path();
    vary(root, |service| {
        let offices = service["offers"]["decision"]["review"]["offices"].as_object_mut();
        offices.unwrap().remove("central").unwrap();
    });
    let refused = run(root, "author", &["--draft"], false);
    let finding = &refused["diagnostics"][0];
    assert_eq!(finding["path"], "/placements/0/office", "{refused}");
    let choices = &refused["choices"]["placements"];
    assert_eq!(choices[0]["office"], "central", "{refused}");
    outdated(&refused);
}

#[test]
fn a_saved_version_that_still_asks_twice_opens_after_another_change() {
    let old = saved_with_one_office();
    let root = old.path();
    renewal(root, OWN);
    let opened = run(root, "author", &["--draft"], true);
    repeated(&opened);
    assert!(outdated(&opened).contains(NOT_PLAYED), "{opened}");
}

/// Whether the examples of a version can run depends on its own files. IT gave
/// both activities one policy later, so only the choices repeat a question.
#[test]
fn a_saved_version_plays_its_examples_after_two_policies_became_one() {
    let old = install(&two_policies());
    let root = old.path();
    renewal(root, SHARED);
    let opened = run(root, "author", &["--draft"], true);
    repeated(&opened);
    assert!(!outdated(&opened).contains(NOT_PLAYED), "{opened}");

    let path = root.join("fixtures/paid.yaml");
    let example = fs::read_to_string(&path).unwrap();
    let edited = example.replace("end-1", "end-2");
    assert_ne!(edited, example);
    fs::write(path, edited).unwrap();
    let refused = run(root, "author", &["--draft"], false);
    assert!(refused.get("files").is_none(), "{refused}");
}

/// The fee is read first, and each result has its own way to the office.
fn by_fee(approved_leads_on: bool) -> Value {
    let mut choices = journey();
    let fee = json!({"id": "work-2", "offer": "permits.fee", "from": "start", "exit": "next"});
    let decide = |id: &str, exit: &str| {
        json!({"id": id, "offer": DECISION, "from": "work-2", "exit": exit,
            "office": "central", "waitSeconds": 864_000})
    };
    choices["placements"] = json!([fee, decide("work-1", "paid"), decide("work-3", "unpaid")]);
    let endings = choices["endings"].as_array_mut().unwrap();
    endings.remove(1);
    endings[0]["from"] = json!("work-3");
    endings[0]["exit"] = json!("approved");
    let to = if approved_leads_on { "work-3" } else { "end-1" };
    choices["joins"] = json!([{"from": "work-1", "exit": "approved", "to": to}]);
    end_like_the_first(&mut choices, "work-3");
    choices
}

#[test]
fn two_ways_that_no_case_can_both_take_ask_the_same_office() {
    let temp = installation();
    let report = plan(temp.path(), &by_fee(false), true);
    assert!(warnings(&report).is_empty(), "{report}");
}

/// Only some cases pass both questions. The owner reads which ones stop, and
/// the other cases go on.
#[test]
fn a_second_question_on_some_routes_brings_a_warning() {
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &by_fee(true), true);
    let found = warnings(&report);
    assert_eq!(found.len(), 1, "{report}");
    assert_eq!(found[0]["path"], "/placements/2/office");
    assert_eq!(found[0]["severity"], "warning");
    let said = words(&found[0]);
    for part in ["work-3", "work-1", "the case stops", "another office"] {
        assert!(said.contains(part), "{part}: {said}");
    }

    save(root, &report);
    let mut once = example("once", &["approved"], ("end-1", "central"));
    let decided = once["reads"][0].clone();
    let fee = examples()[0]["reads"][1].clone();
    let read = |id: &str, result: &str, sample: &Value| {
        let mut read = sample.clone();
        read["id"] = json!(id);
        read["result"] = json!(result);
        read
    };
    once["reads"] = json!([
        read("work-2", "unpaid", &fee),
        read("work-3", "approved", &decided)
    ]);
    try_example(root, &once, true);
    let mut twice = once;
    twice["reads"] = json!([
        read("work-2", "paid", &fee),
        read("work-1", "approved", &decided),
        read("work-3", "approved", &decided)
    ]);
    let refused = try_example(root, &twice, false);
    let said = refused["diagnostics"].to_string();
    assert!(said.contains("nobody would be asked"), "{said}");
}
