// SPDX-License-Identifier: Apache-2.0
//! Each guided step can write the files it shows. Without --output it stays a
//! preview.
use super::{examples::revisions, officer_decision as permits, *};

/// Every file below a directory with its text.
fn files(root: &Path) -> Value {
    let mut found = json!({});
    let mut open = vec![root.to_path_buf()];
    while let Some(directory) = open.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                open.push(path);
            } else {
                let name = path.strip_prefix(root).unwrap().to_str().unwrap();
                found[name] = json!(fs::read_to_string(&path).unwrap());
            }
        }
    }
    found
}

/// Preview a step, then write it. Both show the same report and files.
fn write(root: &Path, step: &str, output: &Path) -> Value {
    let before = files(root);
    let preview = run(root, "author", &[step], true);
    assert_eq!(files(root), before, "{step}");
    let directory = output.to_str().unwrap();
    let mut saved = run(root, "author", &[step, "--output", directory], true);
    let names = preview["files"].as_object().unwrap().keys();
    assert_eq!(saved["written"], json!(names.collect::<Vec<_>>()), "{step}");
    assert_eq!(saved["output"], directory);
    for member in ["written", "output"] {
        assert!(preview.get(member).is_none(), "{step}");
        saved.as_object_mut().unwrap().remove(member);
    }
    assert_eq!(saved, preview, "{step}");
    preview
}

#[test]
fn every_guided_step_writes_the_files_that_it_previews() {
    let temp = installation();
    let root = temp.path();
    fs::write(root.join("choices.json"), assigned().to_string()).unwrap();
    let draft = root.join("draft");
    let planned = write(root, "--plan", &draft);
    assert_eq!(files(&draft), planned["files"]);
    // The draft that was written is the draft that is read.
    let copy = tempfile::tempdir().unwrap();
    let opened = write(root, "--draft", &copy.path().join("copy"));
    assert_eq!(opened["files"], planned["files"]);
    assert_eq!(files(&copy.path().join("copy")), planned["files"]);

    // Files in folders below the directory, such as the fixtures.
    let temp = disposition::installation();
    let root = temp.path();
    fs::write(
        root.join("choices.json"),
        disposition::journey().to_string(),
    )
    .unwrap();
    write(root, "--plan", &root.join("draft"));
    let examples = json!({"project":{"id":"copies","label":"Document requests"},
        "examples":disposition::examples()});
    fs::write(root.join("examples.json"), examples.to_string()).unwrap();
    let checked = copy.path().join("checked");
    let promoted = write(root, "--promote", &checked);
    assert_eq!(files(&checked), promoted["files"]);
    assert!(checked.join("fixtures/rejected.yaml").is_file());
    run(&checked, "check", &["--deny-warnings"], true);
    run(&checked, "test", &[], true);

    // An example that the procedure no longer has would still be tested.
    let earlier = checked.join("fixtures/earlier.yaml");
    fs::write(&earlier, "my own notes").unwrap();
    let directory = checked.to_str().unwrap();
    let step = ["--promote", "--force", "--output", directory];
    let refused = run(root, "author", &step, false);
    let finding = &refused["diagnostics"][0];
    assert_eq!(finding["code"], "coordinator.output.unused");
    assert_eq!(finding["source"]["file"], earlier.to_str().unwrap());
    assert!(!refused.to_string().contains("my own notes"));
    assert_eq!(fs::read(&earlier).unwrap(), b"my own notes");
    fs::rename(&earlier, root.join("earlier.yaml")).unwrap();
    assert_eq!(run(root, "author", &step, true)["written"], json!([]));
}

#[test]
fn an_activity_is_exported_and_placed_without_copying_by_hand() {
    let source = revisions::install(&revisions::first());
    let export = json!({"publisher":"valley","id":"journey","version":"1.0.0",
        "placements":["work-1","work-2"]});
    fs::write(source.path().join("export.json"), export.to_string()).unwrap();
    let receiver = installation();
    let root = receiver.path();
    let pair = root.join("packs/pair");
    let exported = write(source.path(), "--export-activity", &pair);
    assert_eq!(files(&pair), exported["files"]);

    let mut selected = officer_decision::read_yaml(&root.join("dependencies.yaml"));
    selected["releases"]["pair"] = exported["pin"].clone();
    fs::write(root.join("dependencies.yaml"), selected.to_string()).unwrap();
    let start = json!({"start":"district.submitted","placements":[]});
    fs::write(root.join("choices.json"), start.to_string()).unwrap();
    let draft = root.join("draft");
    write(root, "--plan", &draft);
    let place = json!({"activity":"pair","service":"district","from":"start","exit":"next"});
    fs::write(root.join("place.json"), place.to_string()).unwrap();
    // The placed activity replaces the draft that it was placed in.
    let directory = draft.to_str().unwrap();
    let step = ["--place-activity", "--output", directory];
    run(root, "author", &step, false);
    let placed = run(root, "author", &[&step[..], &["--force"]].concat(), true);
    assert_eq!(files(&draft), placed["files"]);
}

#[test]
fn a_file_with_other_content_is_replaced_only_on_request() {
    let temp = installation();
    let root = temp.path();
    fs::write(root.join("choices.json"), assigned().to_string()).unwrap();
    let output = root.join("copy");
    let directory = output.to_str().unwrap();
    let planned = write(root, "--plan", &output);
    // Nothing to write is not a conflict.
    let again = run(root, "author", &["--plan", "--output", directory], true);
    assert_eq!(again["written"], json!([]));

    for name in ["workflow.yaml", "procedure.bpmn"] {
        fs::write(output.join(name), "my own notes\n").unwrap();
    }
    fs::write(output.join("notes.txt"), "kept\n").unwrap();
    let before = files(&output);
    let report = run(root, "author", &["--plan", "--output", directory], false);
    let findings = report["diagnostics"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "{report}");
    for finding in findings {
        assert_eq!(finding["code"], "coordinator.output.exists");
        assert!(finding["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("--force"));
        assert!(!finding.to_string().contains("my own notes"));
    }
    assert_eq!(files(&output), before);

    run(
        root,
        "author",
        &["--plan", "--output", directory, "--force"],
        true,
    );
    let mut expected = planned["files"].clone();
    expected["notes.txt"] = json!("kept\n");
    assert_eq!(files(&output), expected);
}

#[test]
fn only_a_step_that_shows_files_can_write_them() {
    let temp = installation();
    let root = temp.path();
    let output = root.join("copy");
    let directory = output.to_str().unwrap();
    for arguments in [
        &["--output", directory][..],
        &["--start", "district.submitted", "--output", directory],
        &["--example", "--output", directory],
        &["--rehearse", "--output", directory],
        &["--draft", "--force"],
    ] {
        let report = run(root, "author", arguments, false);
        assert_eq!(report["status"], "usage-error", "{report}");
        assert!(!output.exists());
    }
}

#[test]
fn a_person_reads_which_files_were_written() {
    let temp = installation();
    let root = temp.path();
    fs::write(root.join("choices.json"), assigned().to_string()).unwrap();
    let output = root.join("copy");
    let plan = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(["author", "--plan"])
            .args(arguments)
            .arg(root)
            .output()
            .unwrap();
        assert!(output.status.success() && output.stderr.is_empty());
        String::from_utf8(output.stdout).unwrap()
    };
    assert!(plan(&[]).contains("No files changed"));
    let directory = output.to_str().unwrap();
    let text = plan(&["--output", directory]);
    assert!(!text.contains("No files changed"), "{text}");
    for part in [directory, "workflow.yaml", "procedure.bpmn"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(plan(&["--output", directory]).contains("No files changed"));
}

#[cfg(unix)]
#[test]
fn a_linked_directory_is_never_written_through() {
    use std::os::unix::fs::symlink;
    let temp = installation();
    let root = temp.path();
    fs::write(root.join("choices.json"), assigned().to_string()).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let linked = root.join("linked");
    symlink(outside.path(), &linked).unwrap();
    let step = ["--plan", "--force", "--output", linked.to_str().unwrap()];
    let report = run(root, "author", &step, false);
    assert_eq!(report["diagnostics"][0]["code"], "coordinator.output.write");
    assert_eq!(files(outside.path()), json!({}));
}

/// A draft in the root would be read as a checked procedure. A version goes
/// there only after a review, and then it uses up the draft.
#[test]
fn only_a_reviewed_version_is_written_over_the_project_itself() {
    let temp = installation();
    let root = temp.path();
    fs::write(root.join("choices.json"), assigned().to_string()).unwrap();
    let before = files(root);
    let project = root.to_str().unwrap();
    let report = run(root, "author", &["--plan", "--output", project], false);
    let error = &report["diagnostics"][0];
    assert_eq!(error["code"], "coordinator.output.project", "{error}");
    let repair = error["suggestedAction"].as_str().unwrap();
    assert!(repair.contains("directory named draft"), "{error}");
    assert_eq!(files(root), before);
    let draft = root.join("draft");
    let steps = ["--plan", "--output", draft.to_str().unwrap()];
    run(root, "author", &steps, true);

    let temp = permits::installation();
    let root = temp.path();
    save(root, &plan(root, &permits::journey(), true));
    let examples = json!({"project":{"id":"permit-review","label":"Decide"},
        "examples":permits::examples()});
    fs::write(root.join("examples.json"), examples.to_string()).unwrap();
    let before = files(root);
    // The same directory under another name is still the project.
    let same = root.join("draft").join("..");
    for project in [root, same.as_path()] {
        for force in [&[][..], &["--force"]] {
            let step = ["--promote", "--output", project.to_str().unwrap()];
            let report = run(root, "author", &[&step[..], force].concat(), false);
            let error = &report["diagnostics"][0];
            assert_eq!(error["code"], "coordinator.output.reviewed", "{error}");
            let repair = error["suggestedAction"].as_str().unwrap();
            assert!(repair.contains("--reviewed"), "{error}");
            assert_eq!(files(root), before);
        }
    }
    let checked = tempfile::tempdir().unwrap();
    let directory = checked.path().join("checked");
    write(root, "--promote", &directory);
    run(root, "author", &["--draft"], true);

    // Nor over a working draft: this one, or the one beside the procedure that
    // a copy of the project came from.
    let original = checked.path().join("original");
    save(&original, &plan(root, &permits::journey(), true));
    let own = root.join("draft");
    // A third entry in a draft directory would keep the draft from opening.
    let inside = own.join("checked");
    for (directory, place) in [
        (&own, &own),
        (&inside, &own),
        (&original, &original.join("draft")),
    ] {
        let before = (files(root), files(&original));
        for force in [&[][..], &["--force"]] {
            let step = ["--promote", "--output", directory.to_str().unwrap()];
            let report = run(root, "author", &[&step[..], force].concat(), false);
            let findings = report["diagnostics"].as_array().unwrap();
            assert_eq!(findings.len(), 1, "{report}");
            let error = &findings[0];
            assert_eq!(error["code"], "coordinator.output.draft", "{error}");
            assert_eq!(error["source"]["file"], place.to_str().unwrap());
            let repair = error["suggestedAction"].as_str().unwrap();
            assert!(
                repair.contains("outside a directory named draft"),
                "{error}"
            );
            assert_eq!((files(root), files(&original)), before);
        }
    }
    // A directory with this name that holds no draft is an ordinary one.
    let ordinary = checked.path().join("draft").join("permit");
    fs::create_dir(checked.path().join("draft")).unwrap();
    write(root, "--promote", &ordinary);
}

fn permits_with_draft() -> tempfile::TempDir {
    let temp = permits::installation();
    let root = temp.path();
    save(root, &plan(root, &permits::journey(), true));
    let examples = json!({"project":{"id":"permit-review","label":"Decide"},
        "examples":permits::examples()});
    fs::write(root.join("examples.json"), examples.to_string()).unwrap();
    temp
}

/// Save the version that this review value stands for into the project.
fn save_version(root: &Path, review: &Value, ok: bool) -> Value {
    let step = [
        "--promote",
        "--output",
        root.to_str().unwrap(),
        "--reviewed",
        review.as_str().unwrap(),
    ];
    run(root, "author", &step, ok)
}

#[test]
fn a_reviewed_version_replaces_the_procedure_and_uses_up_the_draft() {
    let temp = permits_with_draft();
    let root = temp.path();
    let own = files(root);
    let mut versions = Vec::new();
    for version in ["1", "2", "3"] {
        if version != "1" {
            // The next draft starts from the version that was just saved.
            let draft = root.join("draft");
            let step = ["--draft", "--output", draft.to_str().unwrap()];
            let opened = run(root, "author", &step, true);
            assert_eq!(
                opened["checkedBase"]["version"],
                versions[versions.len() - 1]
            );
        }
        let shown = run(root, "author", &["--promote"], true);
        assert_eq!(
            shown["procedure"],
            json!({"id":"permit-review","label":"Decide","version":version})
        );
        let before = version.parse::<u32>().unwrap() - 1;
        if before == 0 {
            assert!(shown.get("replaces").is_none());
        } else {
            assert_eq!(shown["replaces"]["version"], before.to_string());
            let replaced = shown["replaces"]["files"].as_array().unwrap();
            assert_eq!(replaced.len(), shown["files"].as_object().unwrap().len());
        }
        let saved = save_version(root, &shown["review"], true);
        let names = shown["files"].as_object().unwrap().keys();
        assert_eq!(saved["written"], json!(names.collect::<Vec<_>>()));
        assert_eq!(saved["procedure"], shown["procedure"]);
        assert_eq!(saved["save"], json!({"version":version,"state":"saved"}));
        assert!(shown.get("save").is_none());
        assert!(saved.get("resumed").is_none());

        let mut expected = shown["files"].clone();
        for (name, text) in own.as_object().unwrap() {
            if !name.starts_with("draft/") {
                expected[name] = text.clone();
            }
        }
        assert_eq!(files(root), expected);
        assert!(!root.join("draft").exists());
        run(root, "check", &["--deny-warnings"], true);
        run(root, "test", &[], true);
        versions.push(version);
    }
}

#[test]
fn a_version_is_saved_only_as_it_was_reviewed() {
    let temp = permits_with_draft();
    let root = temp.path();
    let first = run(root, "author", &["--promote"], true);
    // The draft is another one now, although both could be saved.
    let mut other = permits::journey();
    other["limitSeconds"] = json!(2_592_001);
    save(root, &plan(root, &other, true));
    let before = files(root);
    let report = save_version(root, &first["review"], false);
    let error = &report["diagnostics"][0];
    assert_eq!(error["code"], "coordinator.output.reviewed", "{error}");
    assert_eq!(files(root), before);
    let second = run(root, "author", &["--promote"], true);
    assert_ne!(first["review"], second["review"]);
    save_version(root, &second["review"], true);

    // A checked file that was changed by hand is named and kept.
    run(
        root,
        "author",
        &["--draft", "--output", root.join("draft").to_str().unwrap()],
        true,
    );
    let third = run(root, "author", &["--promote"], true);
    let fixture = root.join("fixtures/approved.yaml");
    let mut text = fs::read_to_string(&fixture).unwrap();
    text.push_str("# my own note\n");
    fs::write(&fixture, text).unwrap();
    let before = files(root);
    let report = save_version(root, &third["review"], false);
    assert_eq!(
        report["diagnostics"][0]["source"]["file"],
        "fixtures/approved.yaml"
    );
    assert_eq!(files(root), before);
}

#[test]
fn a_review_value_is_only_for_the_project_itself() {
    let temp = permits_with_draft();
    let root = temp.path();
    let review = run(root, "author", &["--promote"], true)["review"].clone();
    let review = review.as_str().unwrap();
    let other = root.join("other");
    let (project, other) = (root.to_str().unwrap(), other.to_str().unwrap());
    let before = files(root);
    for step in [
        &["--promote", "--output", other, "--reviewed", review][..],
        &["--promote", "--reviewed", review],
        &["--draft", "--output", project, "--reviewed", review],
        &[
            "--promote",
            "--force",
            "--output",
            project,
            "--reviewed",
            review,
        ],
    ] {
        let report = run(root, "author", step, false);
        assert_eq!(report["status"], "usage-error", "{report}");
        assert_eq!(files(root), before);
    }
}

/// The disk after a crash between the old and the new files.
#[test]
fn an_unfinished_save_says_how_it_ends_and_the_same_command_finishes_it() {
    let temp = permits_with_draft();
    let root = temp.path();
    let shown = run(root, "author", &["--promote"], true);
    let marker = root.join(".coordinator-recovery");
    fs::create_dir_all(marker.join("new/fixtures")).unwrap();
    fs::create_dir(marker.join("old")).unwrap();
    let digest = |text: &str| json!(registry_platform_config::sha256_uri(text.as_bytes()));
    let mut record = json!({"format":"registry-coordinator/promotion/v1","version":"1",
        "old":{},"new":{}});
    for (name, text) in shown["files"].as_object().unwrap() {
        fs::write(marker.join("new").join(name), text.as_str().unwrap()).unwrap();
        record["new"][name] = digest(text.as_str().unwrap());
    }
    for name in ["draft/workflow.yaml", "draft/procedure.bpmn"] {
        record["old"][name] = digest(&fs::read_to_string(root.join(name)).unwrap());
    }
    fs::write(marker.join("record.json"), record.to_string()).unwrap();
    fs::rename(root.join("draft"), marker.join("old/draft")).unwrap();

    let package = root.join("package");
    for (command, arguments) in [
        ("author", &["--draft"][..]),
        ("author", &["--promote"]),
        ("check", &[]),
        ("test", &[]),
        ("package", &["--output", package.to_str().unwrap()]),
    ] {
        let report = run(root, command, arguments, false);
        let error = &report["diagnostics"][0];
        assert_eq!(error["code"], "coordinator.output.unfinished", "{command}");
        let expected = json!({"version":"1","state":"unfinished","finishedBy":"promote",
            "result":"saved"});
        assert_eq!(report["save"], expected, "{command}");
    }
    let step = ["--promote", "--output", root.to_str().unwrap()];
    let saved = run(root, "author", &step, true);
    assert_eq!(saved["resumed"], true);
    assert_eq!(saved["procedure"], json!({"version":"1"}));
    assert_eq!(saved["save"], json!({"version":"1","state":"saved"}));
    for (name, text) in shown["files"].as_object().unwrap() {
        assert_eq!(&files(root)[name], text);
    }
    assert!(!root.join("draft").exists() && !marker.exists());
    // Once it is finished, the same command starts nothing.
    let again = run(root, "author", &step, false);
    assert_eq!(
        again["diagnostics"][0]["code"],
        "coordinator.output.reviewed"
    );
}

/// However the directory is named, a draft waits for a save in this project.
#[test]
fn a_draft_is_never_written_beside_a_running_save() {
    let temp = permits_with_draft();
    let root = temp.path();
    let absolute = root.join("draft");
    let before = files(root);
    let draft = |directory: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(["--format", "json", "author", ".", "--draft", "--output"])
            .arg(directory)
            .current_dir(root)
            .output()
            .unwrap();
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let spellings = ["draft", "./draft", absolute.to_str().unwrap()];
    let save = fs::File::open(root).unwrap();
    save.lock().unwrap();
    for directory in spellings {
        let report = draft(directory);
        assert_eq!(report["ok"], false, "{directory}");
        assert_eq!(report["diagnostics"][0]["code"], "coordinator.output.busy");
        assert_eq!(files(root), before);
    }
    drop(save);
    for directory in spellings {
        assert_eq!(draft(directory)["ok"], true, "{directory}");
    }
}

#[test]
fn a_person_reads_which_version_is_replaced_and_how_to_save_it() {
    let temp = permits_with_draft();
    let root = temp.path();
    let shown = run(root, "author", &["--promote"], true);
    let text = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(["author", "--promote"])
            .args(arguments)
            .arg(root)
            .output()
            .unwrap();
        assert!(output.status.success() && output.stderr.is_empty());
        String::from_utf8(output.stdout).unwrap()
    };
    let first = text(&[]);
    for part in [
        "Version 1 is the first version.",
        shown["review"].as_str().unwrap(),
    ] {
        assert!(first.contains(part), "{first}");
    }
    save_version(root, &shown["review"], true);
    run(
        root,
        "author",
        &["--draft", "--output", root.join("draft").to_str().unwrap()],
        true,
    );
    let second = text(&[]);
    let words = "Version 2 replaces version 1. The tool keeps no copy of version 1.";
    assert!(second.contains(words), "{second}");
}
