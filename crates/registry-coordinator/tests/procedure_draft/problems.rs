// SPDX-License-Identifier: Apache-2.0
//! The draft report lists everything that still stops an example, so that an
//! editor can show it. A refused step names the first entry of the same list.
use super::{officer_decision as permits, *};

fn problems(report: &Value) -> &Vec<Value> {
    report["problems"].as_array().unwrap()
}

/// The reason and the step of each problem, in order.
fn named(report: &Value) -> Vec<(&str, Option<&str>)> {
    problems(report)
        .iter()
        .map(|p| (p["reason"].as_str().unwrap(), p["step"].as_str()))
        .collect()
}

fn drop(value: &mut Value, key: &str) {
    value.as_object_mut().unwrap().remove(key).unwrap();
}

/// Each entry can be read alone, points into the choices of the same report
/// and is what the next step refuses first.
fn check(root: &Path, edit: &Value) -> Value {
    let report = plan(root, edit, true);
    for problem in problems(&report) {
        for member in ["message", "suggestedAction"] {
            assert!(!problem[member].as_str().unwrap().is_empty(), "{problem}");
        }
        let path = problem["path"].as_str().unwrap();
        let place = report["choices"].pointer(path);
        assert!(place.is_some(), "{problem}");
        if let (Some(step), true) = (problem["step"].as_str(), path.contains("s/")) {
            let entry = path.split('/').take(3).collect::<Vec<_>>().join("/");
            assert_eq!(report["choices"].pointer(&entry).unwrap()["id"], step);
        }
    }
    save(root, &report);
    assert_eq!(
        run(root, "author", &["--draft"], true)["problems"],
        report["problems"]
    );
    fs::write(root.join("fixture.yaml"), "{}").unwrap();
    let refused = run(root, "author", &["--rehearse"], false);
    if let Some(first) = problems(&report).first() {
        let refused = &refused["diagnostics"][0];
        assert_eq!(refused["suggestedAction"], first["suggestedAction"]);
        if first["reason"] == "missing-input" {
            // The refusal names every activity that lacks information at once.
            let same = problems(&report).iter();
            for problem in same.filter(|p| p["reason"] == "missing-input") {
                let message = problem["message"].as_str().unwrap();
                let (need, _) = message.split_once(". ").unwrap();
                assert!(refused["message"].as_str().unwrap().contains(need));
            }
        } else {
            assert_eq!(refused["message"], first["message"]);
        }
    } else {
        // Nothing is left but the fixture itself, which is empty here.
        assert_ne!(refused["diagnostics"][0]["code"], "procedure.draft");
    }
    report
}

#[test]
fn a_finished_draft_has_no_problem() {
    let temp = permits::installation();
    let report = check(temp.path(), &permits::journey());
    assert_eq!(report["problems"], json!([]));
    let temp = installation();
    let report = check(temp.path(), &assigned());
    assert_eq!(report["problems"], json!([]));
}

#[test]
fn every_problem_is_listed_and_disappears_with_its_repair() {
    let temp = permits::installation();
    let root = temp.path();
    let mut edit = permits::journey();
    drop(&mut edit["placements"][0], "office");
    drop(&mut edit["endings"][6], "followUp");
    drop(&mut edit, "deadlineFollowUp");
    drop(&mut edit, "limitSeconds");
    edit["endings"][1]["label"] = edit["endings"][0]["label"].clone();
    let rejected = edit["endings"].as_array_mut().unwrap().remove(2);
    let paid = edit["endings"].as_array_mut().unwrap().remove(0);
    let report = check(root, &edit);
    let all = [
        ("question-office", Some("work-1")),
        ("question-follow-up", Some("work-1")),
        ("deadline-follow-up", None),
        ("open-result", Some("work-1")),
        ("open-result", Some("work-2")),
        ("no-limit", None),
    ];
    assert_eq!(named(&report), all);
    assert_eq!(report["rehearsalBlocker"], "question-office");
    let open = |report: &Value, step: &str| {
        let mut found = problems(report).iter();
        let found = found.find(|p| p["reason"] == "open-result" && p["step"] == step);
        found.map(|p| p["results"].clone())
    };
    assert_eq!(open(&report, "work-1"), Some(json!(["rejected"])));
    assert_eq!(open(&report, "work-2"), Some(json!(["paid"])));

    // Repair them one by one, in any order.
    let whole = permits::journey();
    edit["limitSeconds"] = whole["limitSeconds"].clone();
    assert_eq!(named(&check(root, &edit)), all[..5]);
    edit["endings"].as_array_mut().unwrap().push(rejected);
    let report = check(root, &edit);
    assert_eq!(open(&report, "work-1"), None);
    edit["placements"][0]["office"] = json!("central");
    edit["deadlineFollowUp"] = whole["deadlineFollowUp"].clone();
    let report = check(root, &edit);
    assert_eq!(
        named(&report),
        [
            ("question-follow-up", Some("work-1")),
            ("open-result", Some("work-2"))
        ]
    );
    let last = edit["endings"].as_array_mut().unwrap();
    let silent = last.iter_mut().find(|end| end["id"] == "end-7").unwrap();
    silent["followUp"] = whole["endings"][6]["followUp"].clone();
    last.push(paid);
    // Two endings now have one name. The later one is the place to change.
    let report = plan(root, &edit, true);
    assert_eq!(report["rehearsalBlocker"], "duplicate-ending");
    assert_eq!(problems(&report).len(), 1);
    let twice = &problems(&report)[0];
    assert_eq!(twice["reason"], "duplicate-ending");
    let path = twice["path"].as_str().unwrap();
    assert!(path.ends_with("/label"), "{twice}");
    assert!(report["choices"].pointer(path).is_some());
    for ending in ["end-1", "end-2"] {
        assert!(words(twice).contains(ending));
    }
    save(root, &report);
    let refused = permits::promote(root, &permits::examples(), false);
    assert_eq!(refused["diagnostics"][0]["message"], twice["message"]);
}

#[test]
fn an_empty_draft_says_what_to_choose_first() {
    let temp = installation();
    let root = temp.path();
    let blank = run(root, "author", &["--draft"], true);
    assert_eq!(named(&blank), [("no-start", None)]);
    let edit = json!({"start":"district.submitted","placements":[]});
    let report = check(root, &edit);
    assert_eq!(
        named(&report),
        [("no-activity", Some("start")), ("no-limit", None)]
    );
    // These drafts are unfinished, not blocked.
    for report in [&blank, &report] {
        assert!(report.get("rehearsalBlocker").is_none());
    }
}

#[test]
fn each_activity_without_its_information_is_a_problem_of_its_own() {
    let temp = installation();
    let root = temp.path();
    let mut edit = assigned();
    edit["start"] = json!("district.registered");
    let report = check(root, &edit);
    let missing = problems(&report)
        .iter()
        .filter(|p| p["reason"] == "missing-input")
        .map(|p| json!({"id":p["step"],"roles":p["roles"]}))
        .collect::<Vec<_>>();
    assert!(!missing.is_empty());
    assert_eq!(json!(missing), report["missingInputs"]);
}

#[test]
fn only_the_first_wait_past_the_deadline_is_a_problem() {
    let temp = installation();
    let root = temp.path();
    let mut edit = assigned();
    edit["placements"].as_array_mut().unwrap().push(json!({
        "id":"work-3","offer":"district.assessment","from":"work-2","exit":"pending-at-limit",
        "waitSeconds":86400}));
    edit["endings"]
        .as_array_mut()
        .unwrap()
        .retain(|end| end["id"] != "end-6");
    let late = |limit: u32| {
        let mut edit = edit.clone();
        edit["limitSeconds"] = json!(limit);
        let report = plan(root, &edit, true);
        let late = problems(&report)
            .iter()
            .filter(|p| p["reason"] == "deadline-conflict")
            .map(|p| p["path"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        late
    };
    assert_eq!(late(432_000), [""; 0]);
    assert_eq!(late(100_000), ["/placements/2/waitSeconds"]);
    // A longer limit or a shorter first wait settles both.
    assert_eq!(late(80_000), ["/placements/1/waitSeconds"]);
}

#[test]
fn an_event_without_usable_fields_is_a_problem_that_does_not_stop_the_draft() {
    let temp = installation();
    let root = temp.path();
    replace_service(root, |s| {
        s.replace("subject", "causation")
            .replace("recordReference", "parent")
    });
    let report = plan(root, &assigned(), true);
    assert_eq!(named(&report), [("event-fields", None)]);
    save(root, &report);
    fs::write(root.join("example.json"), "{}").unwrap();
    let refused = run(root, "author", &["--example"], false);
    let problem = &problems(&report)[0];
    assert_eq!(refused["diagnostics"][0]["message"], problem["message"]);
}
