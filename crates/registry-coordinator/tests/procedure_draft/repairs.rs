// SPDX-License-Identifier: Apache-2.0
//! A refusal names the file, the place, the activity and the choice to make.
//! It lists what is accepted and never repeats a refused value.
use super::*;

const CANARY: &str = "private-canary-value";

#[track_caller]
fn repair(report: &Value, (file, path): (&str, &str), parts: &[&str]) {
    let finding = &report["diagnostics"][0];
    let named = finding["source"]["file"].as_str().unwrap_or_default();
    let shown = json!([
        named,
        finding["path"],
        finding["message"],
        finding["suggestedAction"]
    ]);
    assert!(named.ends_with(file), "{file}: {shown}");
    // One example keeps the paths of its generated fixture under /expect.
    let found = finding["path"].as_str().unwrap();
    assert_eq!(
        found.strip_prefix("/expect").unwrap_or(found),
        path,
        "{shown}"
    );
    let text = words(finding);
    for part in parts {
        assert!(text.contains(part), "{part}: {shown}");
    }
    assert!(!report.to_string().contains(CANARY), "{shown}");
}

#[track_caller]
fn on_line(report: &Value) {
    let source = &report["diagnostics"][0]["source"];
    assert!(source["line"].is_u64(), "{source}");
}

#[track_caller]
fn choose(root: &Path, edit: &Value, path: &str, parts: &[&str]) {
    let text = serde_json::to_string_pretty(edit).unwrap();
    fs::write(root.join("choices.json"), text).unwrap();
    let report = run(root, "author", &["--plan"], false);
    repair(&report, ("choices.json", path), parts);
    on_line(&report);
}

#[test]
fn a_mistake_in_the_choices_is_found_where_it_was_written() {
    let temp = installation();
    let root = temp.path();
    let edited = |pointer: &str, key: &str, value: Value| {
        let mut edit = assigned();
        edit.pointer_mut(pointer).unwrap()[key] = value;
        edit
    };
    choose(
        root,
        &edited("/placements/1", "waitSecond", json!(5)),
        "/placements/1/waitSecond",
        &["waitSeconds"],
    );
    choose(
        root,
        &edited("/placements/1", "exit", json!(CANARY)),
        "/placements/1/exit",
        &[
            "work-2",
            "work-1",
            "Find the selected journey",
            "selected, incomplete",
        ],
    );
    choose(
        root,
        &edited("/placements/1", "from", json!(CANARY)),
        "/placements/1/from",
        &["work-2", "earlier"],
    );
    choose(
        root,
        &edited("/placements/1", "offer", json!(CANARY)),
        "/placements/1/offer",
        &["work-2", "district.assessment", "district.selection"],
    );
    let offices = [
        "accessibility",
        "placements",
        "regional-access",
        "transport",
    ];
    choose(
        root,
        &edited("/endings/2/followUp", "office", json!(CANARY)),
        "/endings/2/followUp/office",
        &[&["end-3"][..], &offices].concat(),
    );
    choose(
        root,
        &edited("/deadlineFollowUp", "office", json!(CANARY)),
        "/deadlineFollowUp/office",
        &offices,
    );
    choose(
        root,
        &edited("/endings/3", "exit", json!(CANARY)),
        "/endings/3/exit",
        &["end-4", "work-2", "served, conditional, unserved, withheld"],
    );
    choose(
        root,
        &edited("/endings/3", "exit", json!("served")),
        "/endings/3/exit",
        &["end-4", "end-2"],
    );
    choose(
        root,
        &edited("/placements/0", "office", json!("transport")),
        "/placements/0/office",
        &["work-1", "Find the selected journey"],
    );
    let mut edit = assigned();
    edit["placements"][1]
        .as_object_mut()
        .unwrap()
        .remove("waitSeconds");
    choose(root, &edit, "/endings/5/exit", &["work-2", "waitSeconds"]);
}

#[test]
fn an_unknown_decision_office_lists_the_offices_that_decide() {
    let temp = officer_decision::installation();
    let mut edit = officer_decision::journey();
    edit["placements"][0]["office"] = json!("intake");
    choose(
        temp.path(),
        &edit,
        "/placements/0/office",
        &["work-1", "central", "coastal"],
    );
}

// Two reads of the record supply the same information to the disposition.
fn read_twice(source: Option<&str>) -> Value {
    let mut edit = disposition::journey();
    edit["placements"] = json!([
        {"id":"work-1","offer":"copies.read-request","from":"start","exit":"next"},
        {"id":"work-2","offer":"copies.decision","from":"work-1","exit":"next",
            "office":"central","waitSeconds":1_209_600},
        {"id":"work-3","offer":"copies.read-request","from":"work-2","exit":"changes-requested"},
        {"id":"work-4","offer":"copies.decision","from":"work-3","exit":"next",
            "sources":[{"role":"copy-request","from":"work-3"}],
            "office":"central","waitSeconds":604_800},
        {"id":"work-5","offer":"copies.record-approval","from":"work-4","exit":"approved"}]);
    if let Some(from) = source {
        edit["placements"][4]["sources"] = json!([{"role":"copy-request","from":from}]);
    }
    edit["endings"] = json!([]);
    edit
}

#[test]
fn a_disposition_says_which_of_two_reads_to_choose() {
    let temp = disposition::installation();
    let root = temp.path();
    choose(
        root,
        &read_twice(None),
        "/placements/4",
        &[
            "work-5",
            "work-1",
            "work-3",
            r#" or \"Read the proposed copy request · 2\""#,
            "sources",
            "copy-request",
        ],
    );
    // The office decided on the later read, so the earlier one cannot be recorded.
    choose(
        root,
        &read_twice(Some("work-1")),
        "/placements/4",
        &[
            "work-5",
            "work-4",
            "work-3",
            "work-1",
            r#"read at \"Read the proposed copy request · 2\", but"#,
        ],
    );
    plan(root, &read_twice(Some("work-3")), true);
    // An approval counts only once the decision itself has one source.
    let mut edit = read_twice(Some("work-3"));
    edit["placements"][3]
        .as_object_mut()
        .unwrap()
        .remove("sources");
    choose(
        root,
        &edit,
        "/placements/3",
        &[
            "work-4",
            "work-1",
            "work-3",
            r#" or \"Read the proposed copy request · 2\""#,
            "sources",
            "copy-request",
        ],
    );
    // Without any decision the message names the decision that is missing.
    let mut edit = disposition::journey();
    edit["placements"][2]["from"] = json!("work-1");
    edit["placements"][2]["exit"] = json!("next");
    edit["placements"].as_array_mut().unwrap().remove(1);
    edit["endings"] = json!([]);
    choose(
        root,
        &edit,
        "/placements/1",
        &[
            "work-3",
            "Copy approved",
            "Decide on the proposed copy request",
        ],
    );
}

#[test]
fn a_wait_that_does_not_fit_names_its_activity() {
    let temp = officer_decision::installation();
    let root = temp.path();
    let mut edit = officer_decision::journey();
    edit["limitSeconds"] = json!(1_209_600);
    save(root, &plan(root, &edit, true));
    let report = officer_decision::try_example(root, &officer_decision::examples()[0], false);
    repair(
        &report,
        ("choices.json", "/placements/0/waitSeconds"),
        &["work-1", "14 days", "limitSeconds"],
    );
    let mut edit = officer_decision::journey();
    edit["endings"].as_array_mut().unwrap().remove(2);
    save(root, &plan(root, &edit, true));
    let report = officer_decision::try_example(root, &officer_decision::examples()[0], false);
    repair(
        &report,
        ("choices.json", "/placements/0"),
        &["work-1", "rejected"],
    );
}

fn collection(root: &Path, examples: &[Value]) -> Value {
    let input = json!({"project":{"id":"copies","label":"Document requests"},"examples":examples});
    let text = serde_json::to_string_pretty(&input).unwrap();
    fs::write(root.join("examples.json"), text).unwrap();
    run(root, "author", &["--promote"], false)
}

#[test]
fn a_mistake_in_an_example_names_the_example_the_activity_and_the_field() {
    let temp = disposition::installation();
    let root = temp.path();
    save(root, &plan(root, &disposition::journey(), true));
    let refused = |change: &dyn Fn(&mut Value), path: &str, parts: &[&str]| {
        let mut examples = disposition::examples();
        change(&mut examples[0]);
        let report = collection(root, &examples);
        repair(
            &report,
            ("examples.json", &format!("/examples/0{path}")),
            parts,
        );
        on_line(&report);
        // One example alone gives the same place without the collection.
        let text = serde_json::to_string_pretty(&examples[0]).unwrap();
        fs::write(root.join("example.json"), text).unwrap();
        let report = run(root, "author", &["--example"], false);
        repair(&report, ("example.json", path), parts);
        on_line(&report);
    };
    refused(
        &|example| {
            let query = example["reads"][2]["query"].as_object_mut().unwrap();
            let value = query.remove("requestId").unwrap();
            query.insert("request".into(), value);
        },
        "/reads/2/query",
        &["approved", "work-3", "requestId", "unexpected", "missing"],
    );
    refused(
        &|example| example["reads"][0]["quer"] = json!({}),
        "/reads/0/quer",
        &["query"],
    );
    refused(
        &|example| {
            let output = example["reads"][0]["output"].as_object_mut().unwrap();
            output.remove("recipient");
        },
        "/reads/0/output",
        &["approved", "work-1", "recipient"],
    );
    refused(
        &|example| example["reads"][1]["result"] = json!(CANARY),
        "/reads/1/result",
        &[
            "work-2",
            r#"\"Copy approved\", \"Copy refused\", \"Corrections requested\""#,
        ],
    );
    refused(
        &|example| example["reads"][1]["pending"] = json!(2),
        "/reads/1/pending",
        &["work-2", "pending", "Remove"],
    );
    refused(
        &|example| example["reads"][1]["id"] = json!("work-9"),
        "/reads/1/id",
        &["work-1 work-2 work-3"],
    );
    refused(
        &|example| example["start"] = json!({"request":CANARY}),
        "/start",
        &["requestId", "unexpected", "missing"],
    );
    refused(
        &|example| example["events"]["copies.submitted"] = json!({"/data/record":CANARY}),
        "/events/copies.submitted",
        &["/data/recordId", "missing"],
    );
    refused(
        &|example| example["reads"][1]["query"]["recipient"] = json!("  "),
        "/reads/1/query/recipient",
        &["work-2", "one nonblank line"],
    );
}

#[test]
fn a_digest_that_does_not_match_shows_the_one_to_review() {
    let temp = installation();
    let root = temp.path();
    for file in ["packs/district/service.yaml", "packs/district/pack.yaml"] {
        let changed = fs::read_to_string(root.join(file)).unwrap() + "# reviewed again\n";
        fs::write(root.join(file), &changed).unwrap();
        let digest = registry_platform_config::sha256_uri(changed.as_bytes());
        let report = run(root, "author", &["--draft"], false);
        repair(
            &report,
            (file, ""),
            &[&digest, "coordinatorctl project lock"],
        );
        // Following the repair settles it.
        let lock = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(["project", "lock"])
            .arg(root)
            .output()
            .unwrap();
        assert!(lock.status.success(), "{lock:?}");
        run(root, "author", &["--draft"], true);
    }
}

#[test]
fn a_field_that_no_event_supplies_is_named_in_the_service_file() {
    let temp = installation();
    let root = temp.path();
    replace_service(root, |text| {
        text.replacen("required: [application]", "required: [application, school]", 1)
            .replacen(
                "    properties:\n",
                "    properties:\n      school: {title: School, type: string, minLength: 1, maxLength: 64}\n",
                1,
            )
    });
    let report = run(root, "author", &["--draft"], false);
    let start = report["diagnostics"][0]["path"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(start.starts_with("/starts/"), "{start}");
    repair(
        &report,
        ("packs/district/service.yaml", &start),
        &["school", "missing"],
    );
}

#[test]
fn a_hand_edit_names_the_file_and_the_place_that_changed() {
    let temp = disposition::installation();
    let root = temp.path();
    save(root, &plan(root, &disposition::journey(), true));
    fs::write(
        root.join("examples.json"),
        json!({"project":{"id":"copies","label":"Document requests"},
            "examples":disposition::examples()})
        .to_string(),
    )
    .unwrap();
    let files = run(root, "author", &["--promote"], true)["files"].clone();
    let edited = |name: &str, change: &dyn Fn(&str) -> String, path: &str, parts: &[&str]| {
        let mut files = files.clone();
        let original = files[name].as_str().unwrap().to_owned();
        let text = change(&original);
        assert_ne!(original, text);
        files[name] = json!(text);
        let checked = disposition::installation();
        disposition::write_files(checked.path(), &files);
        let report = run(checked.path(), "author", &["--draft"], false);
        repair(&report, (name, path), parts);
    };
    // A changed limit or route that still proves its examples is a sound
    // procedure. An operation belongs to its service and cannot differ.
    edited(
        "workflow.yaml",
        &|text| text.replacen("connection: copies", &format!("connection: {CANARY}"), 1),
        "/operations/work-1/connection",
        &["--plan", "--promote"],
    );
    edited(
        "workflow.yaml",
        &|text| format!("{text}# {CANARY}\n"),
        "",
        &["comment"],
    );
    edited(
        "functions.rhai",
        &|text| format!("{text}// {CANARY}\n"),
        "",
        &["--promote"],
    );
    edited(
        "fixtures/rejected.yaml",
        &|text| text.replacen("Certified extract v3", CANARY, 1),
        "",
        &["--promote"],
    );
    // Another version of a service is not a hand edit.
    let mut service = disposition::base_service();
    service["offers"]["read-request"]["label"] = json!("Read the request again");
    let checked = disposition::install_service(&service, &disposition::action_contract());
    disposition::write_files(checked.path(), &files);
    let report = run(checked.path(), "author", &["--promote"], false);
    repair(
        &report,
        ("workflow.yaml", "/authoring/dependencies"),
        &["dependencies.yaml", "beside", "another alias", "--draft"],
    );
    // Following the repair: the reviewed release stays, the newer one stands
    // beside it, and each step chooses it.
    let next = checked.path().join("packs/next");
    fs::rename(checked.path().join("packs/copies"), &next).unwrap();
    let reviewed = disposition::installation();
    fs::create_dir(checked.path().join("packs/copies")).unwrap();
    for entry in fs::read_dir(reviewed.path().join("packs/copies")).unwrap() {
        let entry = entry.unwrap();
        let target = checked.path().join("packs/copies").join(entry.file_name());
        fs::copy(entry.path(), target).unwrap();
    }
    let selected = checked.path().join("dependencies.yaml");
    let mut releases = officer_decision::read_yaml(&reviewed.path().join("dependencies.yaml"));
    releases["releases"]["next"] =
        officer_decision::read_yaml(&selected)["releases"]["copies"].clone();
    fs::write(&selected, releases.to_string()).unwrap();
    let renamed = |value: Value| -> Value {
        serde_json::from_str(&value.to_string().replace("\"copies.", "\"next.")).unwrap()
    };
    let root = checked.path();
    let choices = run(root, "author", &["--draft"], true)["choices"].clone();
    let mut choices = renamed(choices);
    // An example keeps the event sample of the start it was checked with.
    for example in choices["examples"].as_array_mut().unwrap() {
        example["events"]["copies.submitted"] = example["events"]["next.submitted"].clone();
    }
    save(root, &plan(root, &choices, true));
    let examples = json!({"project":{"id":"copies","label":"Document requests"},
        "examples":choices["examples"]});
    fs::write(root.join("examples.json"), examples.to_string()).unwrap();
    let newer = run(root, "author", &["--promote"], true)["files"].clone();
    let alone = disposition::standalone(&newer);
    run(alone.path(), "check", &["--deny-warnings"], true);
    run(alone.path(), "test", &[], true);

    // Saved over an earlier copy, whose contract has another name.
    // With both contracts the directory could no longer be opened.
    let contracts = |root: &Path| -> Vec<std::path::PathBuf> {
        let entries = fs::read_dir(root.join("generated")).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    };
    let earlier = tempfile::tempdir().unwrap();
    disposition::write_files(earlier.path(), &files);
    let before = contracts(earlier.path());
    let directory = earlier.path().to_str().unwrap();
    let step = ["--promote", "--force", "--output", directory];
    let refused = run(root, "author", &step, false);
    let findings = refused["diagnostics"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{refused}");
    assert_eq!(findings[0]["code"], "coordinator.output.unused");
    assert_eq!(findings[0]["source"]["file"], before[0].to_str().unwrap());
    assert_eq!(contracts(earlier.path()), before);
    let action = findings[0]["suggestedAction"].as_str().unwrap();
    assert!(action.contains("new directory"), "{action}");
    // Following the repair: the result stands in a new directory. With the
    // installation beside it, the author can open it again.
    let next = tempfile::tempdir().unwrap();
    let step = ["--promote", "--output", next.path().to_str().unwrap()];
    run(root, "author", &step, true);
    fs::copy(&selected, next.path().join("dependencies.yaml")).unwrap();
    fs::rename(root.join("packs"), next.path().join("packs")).unwrap();
    let reopened = run(next.path(), "author", &["--draft"], true);
    assert_eq!(reopened["choices"]["examples"], choices["examples"]);
}

// A suggested source is one that the next check accepts.
#[test]
fn a_suggested_read_is_the_one_that_was_approved() {
    let temp = disposition::installation();
    let root = temp.path();
    let mut edit = disposition::journey();
    let placements = edit["placements"].as_array_mut().unwrap();
    placements.insert(
        1,
        json!({"id":"work-4","offer":"copies.read-request","from":"work-1","exit":"next"}),
    );
    placements[2]["from"] = json!("work-4");
    placements[2]["sources"] = json!([{"role":"copy-request","from":"work-1"}]);
    let report = plan(root, &edit, false);
    repair(
        &report,
        ("choices.json", "/placements/3"),
        &["work-1", "work-4"],
    );
    let action = |report: &Value| {
        let action = &report["diagnostics"][0]["suggestedAction"];
        action.as_str().unwrap().to_owned()
    };
    let sources = r#"Set the source of the information for "Record approved disposition": copy-request from "Read the proposed copy request", the read"#;
    assert!(action(&report).contains(sources), "{}", action(&report));
    // Without a decision there is no certain read to name.
    let placements = edit["placements"].as_array_mut().unwrap();
    placements[2].as_object_mut().unwrap().remove("sources");
    placements[3]["sources"] = json!([{"role":"copy-request","from":"work-1"}]);
    let report = plan(root, &edit, false);
    repair(
        &report,
        ("choices.json", "/placements/2"),
        &["work-1", "work-4"],
    );
    assert!(!action(&report).contains("\"from\""), "{}", action(&report));
}

// An approval of one record is no approval of another.
#[test]
fn a_read_of_another_record_is_not_suggested() {
    let temp = disposition::install_service(
        &disposition::service_with_second_subject_and_decision(),
        &disposition::action_contract(),
    );
    let mut edit = disposition::journey();
    let placements = edit["placements"].as_array_mut().unwrap();
    placements.insert(
        1,
        json!({"id":"work-4","offer":"copies.read-other-request","from":"work-1","exit":"next"}),
    );
    placements[2]["from"] = json!("work-4");
    placements[2]["sources"] = json!([{"role":"copy-request","from":"work-1"}]);
    placements[3]["sources"] = json!([{"role":"copy-request","from":"work-4"}]);
    let report = plan(temp.path(), &edit, false);
    repair(&report, ("choices.json", "/placements/3"), &["work-4"]);
    let action = report["diagnostics"][0]["suggestedAction"]
        .as_str()
        .unwrap();
    assert!(!action.contains("Choose work-1"), "{action}");
}
