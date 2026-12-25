// SPDX-License-Identifier: Apache-2.0
//! The person who runs the installation can change it while an owner has an
//! open draft. The owner keeps the choices and hears about it, and nothing is
//! tried or saved as a version before the owner has saved the draft again.
use super::{
    late_steps::{installed, kept, patient},
    officer_decision::read_yaml,
    owner_question::{
        examples, install, installation, journey, prepare, promote, try_example, two_offices, vary,
    },
    plan, refuse_unverified_installation, run, save, words, workflow_file,
};
use serde_json::{json, Value};
use std::{fs, path::Path};

const CHANGED: &str = "procedure.draft.installation-changed";
const OUTDATED: &str = "procedure.version.installation-changed";

fn comment(root: &Path) {
    let path = root.join("dependencies.yaml");
    let before = fs::read_to_string(&path).unwrap();
    fs::write(path, format!("# Agreed on Monday\n{before}")).unwrap();
}

fn draft(root: &Path) -> [String; 2] {
    ["workflow.yaml", "procedure.bpmn"]
        .map(|name| fs::read_to_string(root.join("draft").join(name)).unwrap())
}

/// How often a report says that the installation changed.
fn warned(report: &Value) -> usize {
    findings(report, CHANGED).len()
}

fn findings<'a>(report: &'a Value, code: &str) -> Vec<&'a Value> {
    let found = report["diagnostics"].as_array().unwrap().iter();
    found.filter(|finding| finding["code"] == code).collect()
}

/// A project that holds a saved version and no draft.
fn version() -> tempfile::TempDir {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let files = promote(root, &examples(), true)["files"].clone();
    install(root, &files)
}

/// Everything that belongs to the saved version.
fn version_files(root: &Path) -> Vec<Vec<u8>> {
    let mut names = ["workflow.yaml", "procedure.bpmn", "functions.rhai"]
        .map(|name| root.join(name))
        .to_vec();
    let fixtures = fs::read_dir(root.join("fixtures")).unwrap();
    names.extend(fixtures.map(|entry| entry.unwrap().path()));
    names.sort();
    names.iter().map(|name| fs::read(name).unwrap()).collect()
}

/// The person who runs the installation shows the office one more fact.
fn add_reference(root: &Path) {
    prepare(root, |all| {
        let facts = &mut all["workLists"]["public-places"]["facts"];
        facts.as_array_mut().unwrap().push(json!({
            "id":"reference","label":"Number of the application",
            "from":{"pack":"events","type":"event-application","field":"application"}
        }));
    });
}

fn remove_place(root: &Path) {
    prepare(root, |all| {
        let facts = &mut all["workLists"]["public-places"]["facts"];
        facts.as_array_mut().unwrap().remove(1);
    });
}

/// The cases of the version, with what the office is shown in each question.
fn cases(shown: impl Fn(&mut serde_json::Map<String, Value>)) -> Vec<Value> {
    let mut cases = examples();
    for case in &mut cases {
        shown(case["reads"][0]["query"].as_object_mut().unwrap());
    }
    cases
}

fn pin(report: &Value) -> String {
    let pin = &workflow_file(report)["draft"]["dependencies"];
    pin.as_str().unwrap().to_owned()
}

#[test]
fn a_draft_survives_a_changed_installation_until_its_owner_saves_it() {
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &journey(), true);
    save(root, &report);
    let saved = draft(root);
    comment(root);
    let opened = run(root, "author", &["--draft"], true);
    let planned = plan(root, &journey(), true);
    for seen in [&opened, &planned] {
        assert_eq!(warned(seen), 1, "{seen}");
        assert_eq!(seen["choices"], report["choices"]);
        // A comment changes nothing but the pin.
        assert_ne!(pin(seen), pin(&report));
        let workflow = seen["files"]["workflow.yaml"].as_str().unwrap();
        assert_eq!(workflow.replace(&pin(seen), &pin(&report)), saved[0]);
        assert_eq!(seen["files"]["procedure.bpmn"], saved[1]);
    }
    let warning = &opened["diagnostics"][0];
    assert_eq!(warning["severity"], "warning");
    assert_eq!(warning["source"]["file"], "draft/workflow.yaml");
    for part in [
        "worked out again from your choices",
        "made by hand",
        "not kept",
        "Saving a version runs every case again",
    ] {
        assert!(words(warning).contains(part), "{warning}");
    }
    // Opening writes nothing, so the warning is still there.
    assert_eq!(draft(root), saved);
    assert_eq!(warned(&run(root, "author", &["--draft"], true)), 1);
    save(root, &planned);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(warned(&reopened), 0, "{reopened}");
    assert_eq!(reopened["files"], planned["files"]);
}

#[test]
fn nothing_is_tried_saved_or_shared_before_the_draft_is_saved_again() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    promote(root, &examples(), true);
    let example = examples()[0].to_string();
    fs::write(root.join("example.json"), example).unwrap();
    run(root, "author", &["--example"], true);
    let saved = draft(root);
    comment(root);
    for step in [
        "--rehearse",
        "--example",
        "--promote",
        "--export-activity",
        "--place-activity",
    ] {
        let refused = run(root, "author", &[step], false);
        let finding = &refused["diagnostics"][0];
        assert_eq!(finding["path"], "/draft/dependencies", "{step}: {refused}");
        assert!(
            words(finding).contains("Open the draft, check it and save it again"),
            "{step}: {refused}"
        );
        assert!(refused.get("files").is_none(), "{step}: {refused}");
    }
    assert_eq!(draft(root), saved);
    save(root, &plan(root, &journey(), true));
    run(root, "author", &["--example"], true);
    promote(root, &examples(), true);
}

#[test]
fn a_version_plays_every_case_again_after_the_installation_changed() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    promote(root, &examples(), true);
    // The office may no longer see the place, and the owner takes it out.
    remove_place(root);
    let mut repaired = journey();
    repaired["placements"][0]["ask"]["facts"] = json!(["event-name", "day"]);
    let report = plan(root, &repaired, true);
    assert_eq!(warned(&report), 1, "{report}");
    save(root, &report);
    // The earlier cases still show it to the office.
    let refused = promote(root, &examples(), false);
    let path = refused["diagnostics"][0]["path"].as_str().unwrap();
    assert!(path.starts_with("/examples/0/reads/0"), "{refused}");
}

#[test]
fn a_hand_edit_is_refused_while_the_installation_is_the_same() {
    let temp = installation();
    let root = temp.path();
    let report = plan(root, &journey(), true);
    save(root, &report);
    let [workflow, diagram] = draft(root);
    let path = root.join("draft/workflow.yaml");
    // The planner works this line out from the facts of the question.
    let generated = workflow.replacen("path: /date", "path: /place", 1);
    assert_ne!(generated, workflow);
    fs::write(&path, &generated).unwrap();
    run(root, "author", &["--draft"], false);
    plan(root, &journey(), false);
    let unchanged = fs::read_to_string(root.join("dependencies.yaml")).unwrap();
    comment(root);
    for seen in [
        run(root, "author", &["--draft"], true),
        plan(root, &journey(), true),
    ] {
        assert_eq!(warned(&seen), 1, "{seen}");
        assert_eq!(seen["files"]["procedure.bpmn"], diagram);
        let written = seen["files"]["workflow.yaml"].as_str().unwrap();
        assert_eq!(written.replace(&pin(&seen), &pin(&report)), workflow);
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), generated);
    // What the tool never writes is refused with either installation.
    fs::write(&path, format!("# Ask Ana about this\n{workflow}")).unwrap();
    run(root, "author", &["--draft"], false);
    plan(root, &journey(), false);
    fs::write(&path, &workflow).unwrap();
    let drawing = root.join("draft/procedure.bpmn");
    fs::write(&drawing, diagram.replace("end-3", "end-30")).unwrap();
    run(root, "author", &["--draft"], false);
    plan(root, &journey(), false);
    fs::write(&drawing, &diagram).unwrap();
    fs::write(root.join("dependencies.yaml"), unchanged).unwrap();
    assert_eq!(warned(&run(root, "author", &["--draft"], true)), 0);
}

/// The office goes, and with it its answer in the decision of the service.
fn remove_fire_safety(root: &Path) {
    vary(root, |service| {
        let review = service["offers"]["decision"]["review"].as_object_mut();
        review.unwrap().remove("resultsOf").unwrap();
    });
    prepare(root, |all| {
        let offices = all["workLists"].as_object_mut().unwrap();
        offices.remove("fire-safety").unwrap();
    });
}

#[test]
fn a_choice_that_no_longer_fits_is_refused_at_its_own_place() {
    type Change = fn(&Path);
    let mut handed_over = journey();
    handed_over["deadlineFollowUp"]["office"] = json!("fire-safety");
    let cases: [(tempfile::TempDir, Value, Change, &str); 5] = [
        (
            installation(),
            journey(),
            remove_place,
            "/placements/0/ask/facts/1",
        ),
        (
            installation(),
            two_offices(),
            remove_fire_safety,
            "/placements/1/office",
        ),
        (
            installation(),
            journey(),
            |root| {
                vary(root, |service| {
                    let offers = service["offers"].as_object_mut().unwrap();
                    let decision = offers.remove("decision").unwrap();
                    // The permit names the decision that it needs.
                    offers.remove("issue").unwrap();
                    offers.insert("other-decision".into(), decision);
                });
            },
            "/placements/1/offer",
        ),
        (
            installed(),
            patient(10),
            |root| {
                prepare(root, |all| {
                    let office = all["workLists"]["permits"].as_object_mut().unwrap();
                    office.remove("reminder").unwrap();
                });
            },
            "/placements/0/whenLate/tell",
        ),
        (
            installation(),
            handed_over,
            remove_fire_safety,
            "/deadlineFollowUp/office",
        ),
    ];
    for (temp, choices, change, path) in cases {
        let root = temp.path();
        save(root, &plan(root, &choices, true));
        let saved = draft(root);
        change(root);
        // The owner still gets every choice, also the one that has to go.
        let opened = run(root, "author", &["--draft"], false);
        assert_eq!(opened["diagnostics"][0]["path"], path, "{opened}");
        assert!(words(&opened["diagnostics"][0]).contains("choices.json"));
        assert_eq!(warned(&opened), 1, "{opened}");
        let place = opened["choices"].pointer(path);
        assert_eq!(place, choices.pointer(path), "{opened}");
        assert!(place.is_some(), "{path}");
        for member in ["start", "deadlineFollowUp", "endings"] {
            assert_eq!(opened["choices"][member], choices[member], "{path}");
        }
        let planned = plan(root, &choices, false);
        assert_eq!(planned["diagnostics"][0]["path"], path, "{planned}");
        assert_eq!(warned(&planned), 1, "{planned}");
        assert_eq!(draft(root), saved);
    }
}

#[test]
fn an_owner_can_plan_and_save_a_repaired_choice() {
    let temp = installed();
    let root = temp.path();
    save(root, &plan(root, &patient(10), true));
    prepare(root, |all| {
        let office = all["workLists"]["permits"].as_object_mut().unwrap();
        office.remove("reminder").unwrap();
    });
    let mut repaired = patient(10);
    let step = repaired["placements"][0].as_object_mut().unwrap();
    step.remove("reminderAfterSeconds");
    step["whenLate"] = json!({"type":"keep-waiting"});
    let report = plan(root, &repaired, true);
    assert_eq!(warned(&report), 1, "{report}");
    save(root, &report);
    let mut cases = kept(examples());
    for case in &mut cases {
        for read in case["reads"].as_array_mut().unwrap() {
            read.as_object_mut().unwrap().remove("reminder");
        }
    }
    promote(root, &cases, true);
}

// Nobody can tell whether the owner wanted the earlier name, so it stays.
#[test]
fn a_step_keeps_the_name_in_its_drawing_when_the_service_changes_it() {
    let temp = installation();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    vary(root, |service| {
        service["offers"]["decision"]["label"] = json!("Decide about the event");
    });
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(warned(&opened), 1, "{opened}");
    let step = &opened["choices"]["placements"][1];
    assert_eq!(step["label"], "Decide on the event", "{opened}");
    assert_eq!(opened["files"]["procedure.bpmn"], draft(root)[1]);
    assert!(opened.get("layoutRedrawn").is_none(), "{opened}");
}

// The ordinary case: a procedure runs, and its owner asks for one more fact.
#[test]
fn a_version_opens_after_its_office_changed_and_becomes_the_next_version() {
    let temp = version();
    let root = temp.path();
    let before = run(root, "author", &["--draft"], true);
    assert!(findings(&before, OUTDATED).is_empty(), "{before}");
    let saved = version_files(root);
    add_reference(root);

    let opened = run(root, "author", &["--draft"], true);
    let found = findings(&opened, OUTDATED);
    assert_eq!(found.len(), 1, "{opened}");
    assert_eq!(found[0]["severity"], "warning");
    assert_eq!(found[0]["source"]["file"], "workflow.yaml");
    assert_eq!(found[0]["path"], "/authoring/dependencies");
    for part in [
        "Version 1 does not match",
        "one of them changed since",
        "changed the version by hand",
        "Everything else in the procedure is as the tool writes it today",
        "Ask IT",
        "last copy",
        "new version",
    ] {
        assert!(words(found[0]).contains(part), "{part}: {opened}");
    }
    assert_eq!(warned(&opened), 0, "{opened}");
    assert_eq!(opened["choices"], before["choices"]);
    assert_eq!(opened["checkedBase"], before["checkedBase"]);
    // The version stays, and nothing says that it fits or uses it.
    refuse_unverified_installation(root);
    fs::write(root.join("example.json"), examples()[0].to_string()).unwrap();
    for step in [
        "--rehearse",
        "--example",
        "--promote",
        "--export-activity",
        "--place-activity",
    ] {
        let refused = run(root, "author", &[step], false);
        let finding = &refused["diagnostics"][0];
        assert_eq!(finding["path"], "/authoring/dependencies", "{refused}");
        assert!(words(finding).contains("--draft"), "{step}: {refused}");
        assert!(refused.get("files").is_none(), "{step}: {refused}");
    }

    let next = cases(|shown| {
        shown.insert("reference".into(), json!("application-7"));
    });
    let mut choices = opened["choices"].clone();
    let facts = choices["placements"][0]["ask"]["facts"].as_array_mut();
    facts.unwrap().push(json!("reference"));
    choices["examples"] = json!(next);
    let planned = plan(root, &choices, true);
    assert_eq!(findings(&planned, OUTDATED).len(), 1, "{planned}");
    save(root, &planned);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["files"], planned["files"]);
    assert_eq!(findings(&reopened, OUTDATED).len(), 1, "{reopened}");
    try_example(root, &next[0], true);
    let promoted = promote(root, &next, true);
    assert_eq!(promoted["procedure"]["version"], "2");
    assert_eq!(promoted["replaces"]["version"], "1");
    // Whoever reviews the new version reads what it replaces.
    assert_eq!(findings(&promoted, OUTDATED), findings(&reopened, OUTDATED));
    run(root, "author", &["--promote", "--deny-warnings"], false);
    // Up to here the version is what it was. The owner replaces it by review.
    assert_eq!(version_files(root), saved);
    refuse_unverified_installation(root);
    let review = promoted["review"].as_str().unwrap();
    let project = root.to_str().unwrap();
    let step = ["--promote", "--output", project, "--reviewed", review];
    run(root, "author", &step, true);
    run(root, "check", &["--deny-warnings"], true);
    run(root, "test", &[], true);
    let current = run(root, "author", &["--draft"], true);
    assert_eq!(current["checkedBase"]["version"], "2");
    assert!(findings(&current, OUTDATED).is_empty(), "{current}");
}

#[test]
fn a_version_that_lost_a_fact_names_the_choice_and_the_cases_it_cannot_read() {
    let temp = version();
    let root = temp.path();
    let saved = version_files(root);
    remove_place(root);
    let opened = run(root, "author", &["--draft"], false);
    let path = "/placements/0/ask/facts/1";
    assert_eq!(opened["diagnostics"][0]["path"], path, "{opened}");
    assert_eq!(findings(&opened, OUTDATED).len(), 1, "{opened}");
    let mut choices = opened["choices"].clone();
    assert_eq!(choices.pointer(path), Some(&json!("place")), "{opened}");

    let facts = choices["placements"][0]["ask"]["facts"].as_array_mut();
    facts.unwrap().remove(1);
    let planned = plan(root, &choices, true);
    let found = findings(&planned, OUTDATED);
    assert_eq!(found.len(), 1, "{planned}");
    for case in examples() {
        let id = case["id"].as_str().unwrap();
        assert!(words(found[0]).contains(id), "{id}: {planned}");
    }
    save(root, &planned);
    let next = cases(|shown| {
        shown.remove("place").unwrap();
    });
    promote(root, &examples(), false);
    // Every case of the procedure is still asked for.
    promote(root, &next[1..], false);
    let promoted = promote(root, &next, true);
    assert_eq!(promoted["procedure"]["version"], "2");
    let found = findings(&promoted, OUTDATED);
    assert_eq!(found.len(), 1, "{promoted}");
    for case in examples() {
        let id = case["id"].as_str().unwrap();
        assert!(words(found[0]).contains(id), "{id}: {promoted}");
    }
    assert_eq!(version_files(root), saved);
}

// The service asks its own question in other words. The place helps a person
// to judge whether this is the change that IT made.
#[test]
fn a_version_names_the_first_place_that_the_installation_writes_differently() {
    let temp = version();
    let root = temp.path();
    vary(root, |service| {
        service["offers"]["decision"]["review"]["text"] = json!("May this event take place?");
    });
    let opened = run(root, "author", &["--draft"], true);
    let found = findings(&opened, OUTDATED);
    assert_eq!(found.len(), 1, "{opened}");
    assert!(words(found[0]).contains("workflow.yaml"), "{opened}");
    let places = found[0]["related"].as_array().unwrap();
    assert_eq!(places.len(), 1, "{opened}");
    assert_eq!(places[0]["file"], "workflow.yaml");
    let path = "/workflow/bindings/work-2/input/fields/title/value";
    assert_eq!(places[0]["path"], path, "{opened}");
}

// The request to the office repeats the words of the owner. No change of a
// service or an office can make the two differ.
#[test]
fn an_edited_question_is_not_called_a_changed_installation() {
    for (member, value) in [
        ("question", json!("Is the place clean on this day?")),
        ("instructions", json!("Ask the neighbours.")),
        (
            "answers",
            json!([{"id":"free","label":"Yes"},{"id":"taken","label":"No, it is taken"}]),
        ),
    ] {
        let temp = version();
        let root = temp.path();
        let path = root.join("workflow.yaml");
        let mut workflow = read_yaml(&path);
        let ask = &mut workflow["authoring"]["placements"]["work-1"]["ask"];
        assert!(ask.get(member).is_some(), "{member}");
        ask[member] = value;
        fs::write(&path, serde_norway::to_string(&workflow).unwrap()).unwrap();
        for changed in [false, true] {
            if changed {
                add_reference(root);
            }
            for refused in [
                run(root, "author", &["--draft"], false),
                plan(root, &journey(), false),
            ] {
                let finding = &refused["diagnostics"][0];
                let place = format!("/authoring/placements/work-1/ask/{member}");
                assert_eq!(finding["path"], place, "{refused}");
                assert!(words(finding).contains("by hand"), "{refused}");
            }
        }
        refuse_unverified_installation(root);
    }
}

// The sentence about the time follows the instructions, so the tool cannot know
// where the text of the owner ended. The edit is named and not refused.
#[test]
fn instructions_that_were_cut_off_are_named_and_not_refused() {
    let temp = version();
    let root = temp.path();
    let path = root.join("workflow.yaml");
    let mut workflow = read_yaml(&path);
    let text = &mut workflow["authoring"]["placements"]["work-1"]["ask"]["instructions"];
    let whole = text.as_str().unwrap().to_owned();
    *text = json!(whole.split_once(' ').unwrap().0);
    fs::write(&path, serde_norway::to_string(&workflow).unwrap()).unwrap();
    let opened = run(root, "author", &["--draft"], true);
    let found = findings(&opened, OUTDATED);
    let place = found[0]["related"][0]["path"].as_str().unwrap();
    assert!(place.contains("/work-1/"), "{opened}");
    assert!(place.contains("instructions"), "{opened}");
    refuse_unverified_installation(root);
}

/// Edit one file of the version, see it refused and put it back.
fn refuse_edit(root: &Path, name: &str, change: fn(&str) -> String) {
    let path = root.join(name);
    let before = fs::read_to_string(&path).unwrap();
    let after = change(&before);
    assert_ne!(before, after, "{name}");
    fs::write(&path, after).unwrap();
    for refused in [
        run(root, "author", &["--draft"], false),
        plan(root, &journey(), false),
    ] {
        assert!(refused.get("files").is_none(), "{name}: {refused}");
    }
    fs::write(path, before).unwrap();
}

fn refuse_edits(root: &Path) {
    refuse_edit(root, "workflow.yaml", |text| format!("{text}# Ask Ana\n"));
    refuse_edit(root, "fixtures/taken.yaml", |text| {
        text.replace("end-3", "end-4")
    });
    refuse_edit(root, "functions.rhai", |_| "fn other() {}\n".into());
    let other = root.join("fixtures/other.yaml");
    fs::write(&other, "{}").unwrap();
    run(root, "author", &["--draft"], false);
    fs::remove_file(other).unwrap();
}

// Once the installation differs, the tool can no longer write the version again
// to compare it. These edits are found all the same.
#[test]
fn a_version_that_was_edited_by_hand_is_refused_where_the_tool_can_tell() {
    let temp = version();
    let root = temp.path();
    refuse_edits(root);
    save(root, &run(root, "author", &["--draft"], true));
    add_reference(root);
    refuse_edits(root);
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(warned(&opened), 1, "{opened}");
    assert_eq!(findings(&opened, OUTDATED).len(), 1, "{opened}");
    // A saved draft knows the exact version that it was made from.
    let path = root.join("workflow.yaml");
    let mut workflow = read_yaml(&path);
    workflow["project"]["label"] = json!("Another name");
    fs::write(&path, serde_norway::to_string(&workflow).unwrap()).unwrap();
    let refused = run(root, "author", &["--draft"], false);
    assert_eq!(refused["diagnostics"][0]["path"], "/draft/base");
}
