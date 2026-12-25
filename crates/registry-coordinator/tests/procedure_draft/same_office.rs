// SPDX-License-Identifier: Apache-2.0
//! Casework keeps one request for each version of an application and each
//! policy. An office that is asked twice about one version sees one request,
//! also in a procedure without a correction.
use super::{
    disposition::{standalone, RECORD},
    officer_decision::{
        example, examples, install, installation, journey, promote, read_yaml, try_example, vary,
    },
    plan, repeated_checks, run, save, words,
};
use serde_json::{json, Value};
use std::{fs, path::Path};

const DECISION: &str = "permits.decision";
const OUTDATED: &str = "procedure.version.installation-changed";
const UNPLAYED: &str = "procedure.version.examples-not-played";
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

/// One case by its steps and their results, with the office of its ending.
fn case(id: &str, reads: &[(&str, &str)], ending: &str) -> Value {
    let samples = examples();
    let mut same = samples.iter().filter(|sample| sample["ending"] == ending);
    let office = same.next().unwrap()["office"].as_str().unwrap();
    let mut case = example(id, &[], (ending, office));
    let reads = reads.iter().map(|(step, result)| {
        let fee = matches!(*result, "paid" | "unpaid");
        let mut read = samples[0]["reads"][usize::from(fee)].clone();
        read["id"] = json!(step);
        read["result"] = json!(result);
        read
    });
    case["reads"] = reads.collect();
    case
}

/// Every way through [`after_approval`].
fn every_case() -> Vec<Value> {
    let first = ("work-1", "approved");
    let both = [first, ("work-3", "approved")];
    let mut cases = vec![
        case("paid", &[both[0], both[1], ("work-2", "paid")], "end-1"),
        case("unpaid", &[both[0], both[1], ("work-2", "unpaid")], "end-2"),
    ];
    for (exit, number) in EXITS.into_iter().zip(3..) {
        let end = format!("end-{number}");
        cases.push(case(&format!("first-{number}"), &[("work-1", exit)], &end));
        cases.push(case(
            &format!("second-{number}"),
            &[first, ("work-3", exit)],
            &end,
        ));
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

/// The one warning with this code.
#[track_caller]
fn warned(report: &Value, code: &str) -> String {
    let all = report["diagnostics"].as_array().unwrap().iter();
    let found = all.filter(|one| one["code"] == code).collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "{report}");
    words(found[0])
}

/// `author` names exactly these examples of the version as not played.
#[track_caller]
fn left_out(report: &Value, names: &str) {
    let said = warned(report, UNPLAYED);
    let list = format!("twice under one policy: {names}. The tool");
    assert!(said.contains(&list), "{names}: {report}");
}

/// The names of all these examples, in the order of their files.
fn names(cases: &[Value]) -> String {
    let ids = cases.iter().map(|case| case["id"].as_str().unwrap());
    let mut ids = ids.collect::<Vec<_>>();
    ids.sort_unstable();
    ids.join(", ")
}

/// Choose another office for the later decision, and save a checked version.
/// Until then, each report names the examples of the old one that cannot run.
fn repair(root: &Path, mut choices: Value, cases: &[Value], unplayed: Option<&str>) {
    let mut placements = choices["placements"].as_array_mut().unwrap().iter_mut();
    let later = placements.find(|p| p["id"] == "work-3").unwrap();
    later["office"] = json!("coastal");
    let report = plan(root, &choices, true);
    assert_eq!(report["problems"], json!([]));
    save(root, &report);
    let files = match unplayed {
        Some(names) => {
            left_out(&report, names);
            left_out(&promote(root, cases, false), names);
            promote_with_warnings(root, cases)
        }
        None => promote(root, cases, true)["files"].clone(),
    };
    let version = install(&files);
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
    repair(root, opened["choices"].clone(), &every_case(), None);
}

/// What version 0.61 wrote as `authoring.dependencies` for the starter with
/// the central office in both places. It covers the services, the offices and
/// the activity of each step, so it changes with the starter.
const SELECTION: &str = "sha256:738aec19397cb2c5591ad9114d6d6671025b6389d0828901a8a64f7fba34d671";
/// The same for [`second_fee`], which has one more step.
const SECOND_FEE: &str = "sha256:786391202e9a1dd4caf2f40a54963675c47cdd0782dc3c1d5384d633e20bd863";

/// The files of a version in which work-3 asks under the policy of work-1, as
/// version 0.61 saved them. `files` hold it with two policies, `both` is an
/// example that takes both steps, and `selection` is what the version says
/// about its services and offices.
fn saved_before(mut files: Value, both: &str, selection: &str) -> Value {
    let checked = install(&files);
    let workflow = read_yaml(&checked.path().join("workflow.yaml"));
    let fixture = checked.path().join(format!("fixtures/{both}.yaml"));
    let replies = read_yaml(&fixture)["replies"].clone();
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

/// Version 0.61 saved a procedure that asks the central office again as
/// checked. Its files hold what the version with two offices holds, with the
/// first office in both places.
fn saved_by_0_61(two_offices: &Value, cases: &[Value], both: &str, selection: &str) -> Value {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, two_offices, true));
    let files = promote(root, cases, true)["files"].clone();
    let mut files = saved_before(files, both, selection);
    let text = files["workflow.yaml"].as_str().unwrap();
    files["workflow.yaml"] = json!(text.replacen("office: coastal", "office: central", 1));
    files
}

#[test]
fn a_saved_version_that_asks_the_same_office_twice_opens_and_can_be_repaired() {
    let cases = every_case();
    let files = saved_by_0_61(&after_approval("coastal"), &cases, "paid", SELECTION);
    let old = install(&files);
    let root = old.path();
    let refused = run(root, "check", &[], false);
    let code = &refused["diagnostics"][0]["code"];
    assert_eq!(code, "coordinator.definition.repeated-question");
    refuse_package(root);
    let opened = run(root, "author", &["--draft"], true);
    repeated(&opened);
    let all = names(&cases);
    left_out(&opened, &all);
    repair(root, opened["choices"].clone(), &cases, Some(&all));
}

#[track_caller]
fn refuse_package(root: &Path) {
    let package = root.join("package");
    run(
        root,
        "package",
        &["--output", package.to_str().unwrap()],
        false,
    );
    assert!(!package.exists());
}

/// No activity is shared from a version whose examples cannot all run.
#[track_caller]
fn refuse_export(root: &Path) {
    let request =
        json!({"publisher": "valley", "id": "fee", "version": "1.0.0", "placements": ["work-2"]});
    fs::write(root.join("export.json"), request.to_string()).unwrap();
    let refused = run(root, "author", &["--export-activity"], false);
    assert_eq!(
        refused["diagnostics"][0]["code"],
        "coordinator.procedure.draft"
    );
    assert!(
        words(&refused["diagnostics"][0]).contains("cannot run"),
        "{refused}"
    );
    left_out(&refused, "twice");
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

/// The files of a version in which work-3 asks the central office under a
/// policy of its own.
fn two_policies(mut choices: Value, cases: &[Value]) -> Value {
    let temp = installation();
    let root = temp.path();
    renewal(root, OWN);
    let mut placements = choices["placements"].as_array_mut().unwrap().iter_mut();
    let later = placements.find(|p| p["id"] == "work-3").unwrap();
    later["offer"] = json!("permits.renewal");
    save(root, &plan(root, &choices, true));
    promote(root, cases, true)["files"].clone()
}

/// Two activities had one policy when the version was saved. IT gave the later
/// one a policy of its own, so nothing is left to repair in the choices.
#[test]
fn a_saved_version_opens_after_its_later_question_got_a_policy_of_its_own() {
    let before = format!("sha256:{}", "b".repeat(64));
    let cases = every_case();
    let files = two_policies(after_approval("central"), &cases);
    let old = install(&saved_before(files, "paid", &before));
    let root = old.path();
    renewal(root, OWN);

    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["problems"], json!([]), "{opened}");
    assert!(warnings(&opened).is_empty(), "{opened}");
    warned(&opened, OUTDATED);
    left_out(&opened, &names(&cases));
    save(root, &opened);
    let next = install(&promote_with_warnings(root, &cases));
    let workflow = read_yaml(&next.path().join("workflow.yaml"));
    assert_eq!(workflow["project"]["version"], "2");
    renewal(next.path(), OWN);
    run(next.path(), "check", &["--deny-warnings"], true);
    run(next.path(), "test", &[], true);
}

/// The same change, in a version with one example that takes both questions.
/// Only this example is left out, and it still has to expect a known ending.
#[test]
fn a_saved_version_leaves_out_one_example_after_its_later_question_got_a_policy_of_its_own() {
    let before = format!("sha256:{}", "b".repeat(64));
    let cases = by_fee_cases();
    let mut files = saved_before(two_policies(by_fee(true), &cases), "twice", &before);
    let old = install(&files);
    let root = old.path();
    renewal(root, OWN);

    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["problems"], json!([]), "{opened}");
    assert!(warnings(&opened).is_empty(), "{opened}");
    warned(&opened, OUTDATED);
    left_out(&opened, "twice");
    save(root, &opened);
    let next = install(&promote_with_warnings(root, &cases));
    renewal(next.path(), OWN);
    run(next.path(), "check", &["--deny-warnings"], true);
    run(next.path(), "test", &[], true);

    for (example, ending) in [("once", "end-3"), ("twice", "end-9")] {
        let name = format!("fixtures/{example}.yaml");
        let kept = files[&name].clone();
        let edited = kept.as_str().unwrap().replace("end-1", ending);
        assert_ne!(kept, edited);
        files[&name] = json!(edited);
        let damaged = install(&files);
        renewal(damaged.path(), OWN);
        let refused = run(damaged.path(), "author", &["--draft"], false);
        assert!(refused.get("files").is_none(), "{refused}");
        assert!(
            refused["diagnostics"].to_string().contains(example),
            "{refused}"
        );
        files[&name] = kept;
    }
}

/// A choice that no longer fits is named at its own place, not as a question
/// that repeats another.
#[test]
fn a_saved_version_that_asks_a_removed_office_twice_names_the_choice() {
    let cases = every_case();
    let files = saved_by_0_61(&after_approval("coastal"), &cases, "paid", SELECTION);
    let old = install(&files);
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
    warned(&refused, OUTDATED);
}

#[test]
fn a_saved_version_that_still_asks_twice_opens_after_another_change() {
    let cases = every_case();
    let files = saved_by_0_61(&after_approval("coastal"), &cases, "paid", SELECTION);
    let old = install(&files);
    let root = old.path();
    renewal(root, OWN);
    let opened = run(root, "author", &["--draft"], true);
    repeated(&opened);
    warned(&opened, OUTDATED);
    left_out(&opened, &names(&cases));
}

/// Whether the examples of a version can run depends on its own files. IT gave
/// both activities one policy later, so only the choices repeat a question.
#[test]
fn a_saved_version_plays_its_examples_after_two_policies_became_one() {
    let old = install(&two_policies(after_approval("central"), &every_case()));
    let root = old.path();
    renewal(root, SHARED);
    let opened = run(root, "author", &["--draft"], true);
    repeated(&opened);
    warned(&opened, OUTDATED);
    assert!(!opened.to_string().contains(UNPLAYED), "{opened}");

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

/// [`by_fee`], with the later decision at this office.
fn by_fee_at(office: &str) -> Value {
    let mut choices = by_fee(true);
    choices["placements"][2]["office"] = json!(office);
    choices
}

fn by_fee_cases() -> Vec<Value> {
    let paid = ("work-2", "paid");
    let unpaid = ("work-2", "unpaid");
    let last = ("work-3", "approved");
    let mut cases = vec![
        case("once", &[unpaid, last], "end-1"),
        case("twice", &[paid, ("work-1", "approved"), last], "end-1"),
    ];
    for (exit, number) in EXITS.into_iter().zip(3..) {
        let end = format!("end-{number}");
        cases.push(case(
            &format!("first-{number}"),
            &[paid, ("work-1", exit)],
            &end,
        ));
        cases.push(case(
            &format!("only-{number}"),
            &[unpaid, ("work-3", exit)],
            &end,
        ));
    }
    cases
}

/// Both ways lead to a second look at the fee, and then to the later decision
/// at this office. Examples can show every result without a case that takes
/// both decisions.
fn second_fee(office: &str) -> Value {
    let mut choices = by_fee_at(office);
    choices["placements"][2]["from"] = json!("work-5");
    choices["placements"][2]["exit"] = json!("paid");
    let fee = json!({"id": "work-5", "offer": "permits.fee", "from": "work-1", "exit": "approved"});
    choices["placements"].as_array_mut().unwrap().insert(2, fee);
    let mut unpaid = journey()["endings"][1].clone();
    unpaid["from"] = json!("work-5");
    choices["endings"].as_array_mut().unwrap().insert(1, unpaid);
    choices["joins"][0] = json!({"from": "work-2", "exit": "unpaid", "to": "work-5"});
    choices
}

fn second_fee_cases(twice: bool) -> Vec<Value> {
    let first = [("work-2", "paid"), ("work-1", "approved")];
    let other = [("work-2", "unpaid"), ("work-5", "paid")];
    let last = ("work-3", "approved");
    let mut cases = vec![
        case("once", &[other[0], other[1], last], "end-1"),
        case(
            "stops-before",
            &[first[0], first[1], ("work-5", "unpaid")],
            "end-2",
        ),
    ];
    for (exit, end) in EXITS.into_iter().zip(3..) {
        let end = format!("end-{end}");
        cases.push(case(
            &format!("first-{exit}"),
            &[first[0], ("work-1", exit)],
            &end,
        ));
        cases.push(case(
            &format!("only-{exit}"),
            &[other[0], other[1], ("work-3", exit)],
            &end,
        ));
    }
    if twice {
        let reads = [first[0], first[1], ("work-5", "paid"), last];
        cases.push(case("twice", &reads, "end-1"));
    }
    cases
}

/// `check` refuses the example that takes both requests. It says so once, in
/// the words of the owner, and the example stands for the warning.
#[track_caller]
fn refused_once(root: &Path, words: &[&str]) {
    let refused = run(root, "check", &[], false);
    let found = refused["diagnostics"].as_array().unwrap();
    assert_eq!(found.len(), 1, "{refused}");
    assert_eq!(found[0]["code"], "coordinator.scenario.call-input");
    let said = found[0]["message"].as_str().unwrap();
    for part in words {
        assert!(said.contains(part), "{part}: {said}");
    }
    let tested = run(root, "test", &[], false);
    assert_eq!(tested["failed"], 1, "{tested}");
    assert_eq!(tested["diagnostics"], refused["diagnostics"]);
    refuse_package(root);
}

/// Version 0.61 saved an example that takes both requests. The version opens
/// with the warning, and its other examples are still checked.
#[test]
fn a_version_with_an_example_that_asks_twice_opens_and_can_be_repaired() {
    for (choices, cases, selection) in [
        (by_fee_at("coastal"), by_fee_cases(), SELECTION),
        (second_fee("coastal"), second_fee_cases(true), SECOND_FEE),
    ] {
        let mut files = saved_by_0_61(&choices, &cases, "twice", selection);
        let old = install(&files);
        let root = old.path();
        refused_once(
            root,
            &[
                "scenario case twice: ",
                "work-3 (Request a decision on the application · 2)",
                "work-1 (Request a decision on the application),",
                "central (Central permits)",
                "nobody would be asked",
            ],
        );
        let opened = run(root, "author", &["--draft"], true);
        assert_eq!(opened["problems"], json!([]));
        let found = warnings(&opened);
        assert_eq!(found.len(), 1, "{opened}");
        let said = words(&found[0]);
        for part in ["work-3", "work-1", "the case stops", "another office"] {
            assert!(said.contains(part), "{part}: {said}");
        }
        let kept = opened["choices"]["examples"].as_array().unwrap();
        assert_eq!(kept.len(), cases.len());
        left_out(&opened, "twice");
        refuse_export(root);
        repair(root, opened["choices"].clone(), &cases, Some("twice"));

        // Nobody can check where the example ends, so its name stays in sight.
        let twice = files["fixtures/twice.yaml"].clone();
        let edited = twice.as_str().unwrap().replace("end-1", "end-3");
        assert_ne!(twice, edited);
        files["fixtures/twice.yaml"] = json!(edited);
        let edited = install(&files);
        left_out(&run(edited.path(), "author", &["--draft"], true), "twice");
        files["fixtures/twice.yaml"] = twice;

        // Another example that predicts a wrong ending is still found.
        let once = files["fixtures/once.yaml"].as_str().unwrap();
        files["fixtures/once.yaml"] = json!(once.replace("end-1", "end-3"));
        let damaged = install(&files);
        let refused = run(damaged.path(), "author", &["--draft"], false);
        let found = refused["diagnostics"].as_array().unwrap();
        for finding in found {
            assert_eq!(finding["code"], "coordinator.scenario.expectation");
            let said = finding["message"].as_str().unwrap();
            assert!(said.starts_with("scenario case once: "), "{said}");
        }
    }
}

/// Save a checked version whose owner accepts the warnings.
fn promote_with_warnings(root: &Path, cases: &[Value]) -> Value {
    let project = json!({"id": "permit-review", "label": "Decide on the application"});
    let collection = json!({"project": project, "examples": cases});
    fs::write(root.join("examples.json"), collection.to_string()).unwrap();
    run(root, "author", &["--promote"], true)["files"].clone()
}

/// `check` gives the warning that `author` gives, at the office of this step.
#[track_caller]
fn warned_by_check(root: &Path, step: &str) {
    let opened = run(root, "author", &["--draft"], true);
    let checked = run(root, "check", &[], true);
    let (author, check) = (warnings(&opened), warnings(&checked));
    assert_eq!((author.len(), check.len()), (1, 1), "{checked}");
    let path = format!("/authoring/placements/{step}/office");
    assert_eq!(check[0]["path"], path);
    assert_eq!(check[0]["scope"]["file"], "workflow.yaml");
    // A terminal names each step and office behind its title.
    let ids = author[0]["related"].as_array().unwrap().iter();
    let ids = ids.map(|place| format!(" ({})", place["message"].as_str().unwrap()));
    let said = check[0]["message"].as_str().unwrap().to_owned();
    let titles = ids.fold(said, |said, id| {
        assert!(said.contains(&id), "{id}: {said}");
        said.replace(&id, "")
    });
    assert_eq!(author[0]["message"], titles);

    let denied = run(root, "check", &["--deny-warnings"], false);
    assert_eq!(warnings(&denied).len(), 1, "{denied}");
    run(root, "test", &[], true);
}

#[test]
fn a_check_warns_when_no_example_asks_twice() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &second_fee("central"), true));
    let files = promote_with_warnings(root, &second_fee_cases(false));
    warned_by_check(install(&files).path(), "work-3");
}

/// The central office approves, the record is read again, and this office
/// decides on the later reading.
fn on_a_later_reading(office: &str) -> Value {
    let day = 86_400;
    let mut endings = vec![repeated_checks::ending(
        "end-1", "work-4", "approved", "Approved",
    )];
    let mut joins = Vec::new();
    for (exit, end) in EXITS.into_iter().zip(2..) {
        let end = format!("end-{end}");
        endings.push(repeated_checks::ending(&end, "work-2", exit, exit));
        joins.push(json!({"from": "work-4", "exit": exit, "to": end}));
    }
    json!({
        "start": "copies.submitted", "limitSeconds": 30 * day,
        "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
        "placements": [
            {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
            {"id": "work-2", "offer": "copies.decision", "from": "work-1", "exit": "next",
             "office": "central", "waitSeconds": 5 * day},
            {"id": "work-3", "offer": "copies.read-request", "from": "work-2", "exit": "approved"},
            {"id": "work-4", "offer": "copies.decision", "from": "work-3", "exit": "next",
             "office": office, "waitSeconds": 5 * day,
             "sources": [{"role": "copy-request", "from": "work-3"}]}
        ],
        "endings": endings, "joins": joins
    })
}

/// Every way through [`on_a_later_reading`]. The later reading holds version 2,
/// and `same` holds this one.
fn later_cases(version: &str) -> Vec<Value> {
    let read = |id: &str, version: &str| {
        let mut read = repeated_checks::read(1);
        read["id"] = json!(id);
        read["output"]["version"] = json!(version);
        read
    };
    let decide = |id: &str, result: &str| {
        json!({"id": id, "result": result,
            "query": {"proposedCopy": "Copy v1", "recipient": "Applicant A"}})
    };
    let both = |id: &str, version: &str, result: &str, end: &str| {
        let first = [read("work-1", "1"), decide("work-2", "approved")];
        let later = [read("work-3", version), decide("work-4", result)];
        repeated_checks::example(id, &[first, later].concat(), end)
    };
    let mut cases = vec![
        both("newer", "2", "approved", "end-1"),
        both("same", version, "approved", "end-1"),
    ];
    for (exit, end) in EXITS.into_iter().zip(2..) {
        let end = format!("end-{end}");
        let first = [read("work-1", "1"), decide("work-2", exit)];
        cases.push(repeated_checks::example(
            &format!("first-{exit}"),
            &first,
            &end,
        ));
        cases.push(both(&format!("second-{exit}"), "2", exit, &end));
    }
    cases
}

/// The later reading can hold the version that the office has decided on.
/// Version 0.61 saved an example in which it does.
#[test]
fn a_version_that_asks_again_on_a_later_reading_opens_and_can_be_repaired() {
    let temp = repeated_checks::installation();
    let root = temp.path();
    save(root, &plan(root, &on_a_later_reading("central"), true));
    let mut files = promote_with_warnings(root, &later_cases("2"));
    for name in ["dependencies.yaml", "packs/copies/pack.yaml"] {
        files[name] = json!(fs::read_to_string(root.join(name)).unwrap());
    }
    for name in ["service.yaml", "actions.contract.json"] {
        let name = format!("packs/copies/{name}");
        let text = fs::read_to_string(root.join(&name)).unwrap();
        files[name] = json!(text);
    }
    // Each saved example brings a newer version.
    let newer = standalone(&files);
    warned_by_check(newer.path(), "work-4");

    let same = read_yaml(&newer.path().join("fixtures/same.yaml"));
    let sent = |step: &str| {
        let digest = &same["replies"][step][0]["value"]["submissionDigest"];
        digest.as_str().unwrap().to_owned()
    };
    let text = files["fixtures/same.yaml"].as_str().unwrap();
    let text = text
        .replace(&sent("work-4"), &sent("work-2"))
        .replace("revisionId: '2'", "revisionId: '1'")
        .replace("version: '2'", "version: '1'");
    files["fixtures/same.yaml"] = json!(text);
    let old = standalone(&files);
    let root = old.path();
    refused_once(
        root,
        &[
            "scenario case same: ",
            "work-4 (Decide on the proposed copy request · 2)",
            "work-2 (Decide on the proposed copy request),",
            // It only decides, so the saved version does not have its label.
            "the office central about",
        ],
    );
    let opened = run(root, "author", &["--draft"], true);
    let found = warnings(&opened);
    assert_eq!(found.len(), 1, "{opened}");
    assert!(words(&found[0]).contains("newer version"), "{opened}");
    left_out(&opened, "same");
    let later = &opened["choices"]["examples"][1]["reads"][2];
    assert_eq!(later["query"]["recordId"], RECORD);
    assert_eq!(later["output"]["version"], "1");

    let mut choices = opened["choices"].clone();
    choices["placements"][3]["office"] = json!("intake");
    save(root, &plan(root, &choices, true));
    let repaired = promote_with_warnings(root, &later_cases("1"));
    for (name, body) in repaired.as_object().unwrap() {
        files[name] = body.clone();
    }
    let version = standalone(&files);
    run(version.path(), "check", &["--deny-warnings"], true);
    run(version.path(), "test", &[], true);
}
