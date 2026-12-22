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

/// A draft here would be read as a checked procedure. A new checked procedure
/// would leave the draft beside it based on one that is gone.
#[test]
fn nothing_is_written_over_the_project_itself() {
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
        let step = [
            "--promote",
            "--force",
            "--output",
            project.to_str().unwrap(),
        ];
        let report = run(root, "author", &step, false);
        let error = &report["diagnostics"][0];
        assert_eq!(error["code"], "coordinator.output.project", "{error}");
        let repair = error["suggestedAction"].as_str().unwrap();
        assert!(repair.contains("new directory"), "{error}");
        assert_eq!(files(root), before);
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
