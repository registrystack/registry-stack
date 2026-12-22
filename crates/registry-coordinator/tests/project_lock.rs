// SPDX-License-Identifier: Apache-2.0
//! Renew the digests that an author records after a reviewed change. Every
//! changed file is named with the digest it had and the digest it has.
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const SERVICE: &str = "packs/north/service.yaml";
const NORTH: &str = "packs/north/pack.yaml";
const PAIR: &str = "packs/pair/pack.yaml";
const DEPENDENCIES: &str = "dependencies.yaml";

/// A project with a service release and an activity release.
fn project() -> tempfile::TempDir {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/shared-journey");
    let temp = tempfile::tempdir().unwrap();
    fs::copy(source.join(DEPENDENCIES), temp.path().join(DEPENDENCIES)).unwrap();
    for release in ["packs/north", "packs/pair"] {
        fs::create_dir_all(temp.path().join(release)).unwrap();
        for entry in fs::read_dir(source.join(release)).unwrap() {
            let entry = entry.unwrap();
            let target = temp.path().join(release).join(entry.file_name());
            fs::copy(entry.path(), target).unwrap();
        }
    }
    temp
}

fn command(root: &Path, options: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
    command.args(options).args(["project", "lock"]).arg(root);
    command
}

fn lock(root: &Path, check: bool, success: bool) -> Value {
    let mut command = command(root, &["--format", "json"]);
    if check {
        command.arg("--check");
    }
    let output = command.output().unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.stderr.is_empty());
    assert_eq!(output.status.success(), success, "{report}");
    assert_eq!(report["command"], "project lock");
    report
}

fn snapshot(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut open = vec![root.to_path_buf()];
    while let Some(directory) = open.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                open.push(path);
            } else {
                found.push((path.clone(), fs::read(path).unwrap()));
            }
        }
    }
    found.sort();
    found
}

fn digest(root: &Path, file: &str) -> String {
    sha256_uri(&fs::read(root.join(file)).unwrap())
}

fn append(root: &Path, file: &str, text: &str) {
    let mut bytes = fs::read(root.join(file)).unwrap();
    bytes.extend(text.as_bytes());
    fs::write(root.join(file), bytes).unwrap();
}

fn replace(root: &Path, file: &str, old: &str, new: &str) {
    let text = fs::read_to_string(root.join(file)).unwrap();
    assert!(text.contains(old), "{file}: {old}");
    fs::write(root.join(file), text.replacen(old, new, 1)).unwrap();
}

fn author(root: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "author", "--draft"])
        .arg(root)
        .output()
        .unwrap()
}

#[test]
fn a_locked_project_stays_as_it_is() {
    let temp = project();
    let before = snapshot(temp.path());
    for check in [true, false] {
        let report = lock(temp.path(), check, true);
        assert_eq!(report["changed"], false);
        assert_eq!(report["written"], json!([]));
        assert!(report["pins"]
            .as_array()
            .unwrap()
            .iter()
            .all(|pin| { pin["status"] == "unchanged" && pin.get("previousDigest").is_none() }));
        // Every file of both releases and both manifests.
        assert_eq!(report["pins"].as_array().unwrap().len(), 6, "{report}");
    }
    assert_eq!(snapshot(temp.path()), before);
}

#[test]
fn a_changed_file_is_named_with_both_digests_and_its_pins_are_renewed() {
    let temp = project();
    let root = temp.path();
    // Only the service. An activity is made for one exact service release.
    let selected = fs::read_to_string(root.join(DEPENDENCIES)).unwrap();
    let without_activity = selected
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("  pair:"))
        .collect::<String>();
    fs::write(root.join(DEPENDENCIES), without_activity).unwrap();
    let old = [SERVICE, NORTH].map(|file| digest(root, file));
    let comments = |file: &str| {
        let text = fs::read_to_string(root.join(file)).unwrap();
        text.lines()
            .filter(|line| !line.contains("sha256:"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    append(root, NORTH, "# Reviewed by the records office.\n");
    append(root, SERVICE, "# A reviewed change.\n");
    let kept = [NORTH, DEPENDENCIES].map(comments);
    assert!(!author(root).status.success());

    // Checking reports each file that no longer matches and writes nothing.
    let before = snapshot(root);
    let report = lock(root, true, false);
    let findings = report["diagnostics"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "{report}");
    for (finding, path, file, now) in [
        (
            &findings[0],
            "/members/service.yaml",
            NORTH,
            digest(root, SERVICE),
        ),
        (
            &findings[1],
            "/releases/north/digest",
            DEPENDENCIES,
            digest(root, NORTH),
        ),
    ] {
        assert_eq!(finding["code"], "coordinator.project.lock-stale");
        assert_eq!(finding["path"], path);
        assert!(finding["source"]["file"].as_str().unwrap().ends_with(file));
        assert!(finding["source"]["line"].is_u64());
        // The new digest of pack.yaml also depends on the renewed member.
        if file == NORTH {
            assert!(finding["message"].as_str().unwrap().contains(&now));
        }
        let action = finding["suggestedAction"].as_str().unwrap();
        assert!(action.contains("coordinatorctl project lock"), "{action}");
    }
    assert_eq!(snapshot(root), before);

    let report = lock(root, false, true);
    assert_eq!(report["changed"], true);
    assert_eq!(report["written"], json!([NORTH, DEPENDENCIES]));
    let changed = report["pins"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|pin| pin["status"] == "updated")
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(
        changed,
        [
            json!({"file":SERVICE,"recordedIn":NORTH,"path":"/members/service.yaml",
                "status":"updated","previousDigest":old[0],"digest":digest(root, SERVICE)}),
            json!({"file":NORTH,"recordedIn":DEPENDENCIES,"path":"/releases/north/digest",
                "status":"updated","previousDigest":old[1],"digest":digest(root, NORTH)}),
        ]
    );
    // Only digests changed. The author's comments and layout stay.
    assert_eq!([NORTH, DEPENDENCIES].map(comments), kept);
    assert!(author(root).status.success());
    assert_eq!(lock(root, true, true)["changed"], false);
}

// The lock never decides that an activity fits another release of its service.
#[test]
fn an_activity_still_requires_the_service_release_it_was_made_for() {
    let temp = project();
    let root = temp.path();
    append(root, SERVICE, "# A reviewed change.\n");
    let activity = fs::read(root.join("packs/pair/workflow.yaml")).unwrap();
    assert_eq!(lock(root, false, true)["changed"], true);
    assert_eq!(
        fs::read(root.join("packs/pair/workflow.yaml")).unwrap(),
        activity
    );
    let output = author(root);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let message = report["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains("service release required"), "{message}");
}

#[test]
fn a_digest_is_renewed_where_the_author_wrote_it() {
    let temp = project();
    let root = temp.path();
    let old = digest(root, PAIR);
    let before = fs::read_to_string(root.join(DEPENDENCIES)).unwrap();
    append(root, "packs/pair/examples.yaml", "# A reviewed change.\n");
    lock(root, false, true);
    // This pin stands inside a mapping on one line, in quotes.
    assert_eq!(
        fs::read_to_string(root.join(DEPENDENCIES)).unwrap(),
        before.replace(&old, &digest(root, PAIR))
    );
    assert_eq!(lock(root, true, true)["changed"], false);
}

#[test]
fn a_new_member_is_locked_from_a_digest_of_zeros() {
    let temp = project();
    let root = temp.path();
    fs::write(root.join("packs/north/notes.txt"), "Reviewed.").unwrap();
    let member = format!("members:\n  notes.txt: sha256:{}", "0".repeat(64));
    replace(root, NORTH, "members:", &member);
    lock(root, false, true);
    let manifest = fs::read_to_string(root.join(NORTH)).unwrap();
    let digest = digest(root, "packs/north/notes.txt");
    assert!(manifest.contains(&format!("notes.txt: {digest}")));
}

#[cfg(unix)]
#[test]
fn nothing_changes_when_the_last_file_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;
    let temp = project();
    let root = temp.path();
    append(root, SERVICE, "# A reviewed change.\n");
    let before = snapshot(root);
    // pack.yaml could be replaced, but dependencies.yaml beside packs cannot.
    fs::set_permissions(root, fs::Permissions::from_mode(0o555)).unwrap();
    let report = lock(root, false, false);
    fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(report["diagnostics"][0]["code"], "coordinator.output.write");
    assert_eq!(snapshot(root), before);
}

/// A run that was stopped cannot clean up. The next one says what it left.
#[test]
fn an_interrupted_run_is_named_with_what_it_left() {
    for (file, directory) in [(DEPENDENCIES, ""), (NORTH, "packs/north/")] {
        let project = project();
        let root = project.path();
        append(root, SERVICE, "# reviewed\n");
        let name = file.rsplit('/').next().unwrap();
        let left = |end: &str| format!("{directory}.coordinatorctl-4242-{name}.{end}");
        fs::hard_link(root.join(file), root.join(left("old"))).unwrap();
        fs::write(root.join(left("new")), "planned").unwrap();
        let before = snapshot(root);
        for check in [true, false] {
            let report = lock(root, check, false);
            let finding = &report["diagnostics"][0];
            assert_eq!(finding["code"], "coordinator.output.interrupted");
            let message = finding["message"].as_str().unwrap();
            for end in ["old", "new"] {
                let name = format!(".coordinatorctl-4242-{name}.{end}");
                assert!(message.contains(&name), "{message}");
            }
            let action = finding["suggestedAction"].as_str().unwrap();
            for part in [".old", ".new", "remove"] {
                assert!(action.contains(part), "{action}");
            }
        }
        assert_eq!(snapshot(root), before);
        // Following the repair: the original is still under its own name.
        for end in ["old", "new"] {
            fs::remove_file(root.join(left(end))).unwrap();
        }
        assert_eq!(lock(root, false, true)["changed"], true);
    }
}

#[test]
fn a_person_reads_which_files_changed() {
    let temp = project();
    let root = temp.path();
    let old = digest(root, SERVICE);
    append(root, SERVICE, "# A reviewed change.\n");
    let output = command(root, &[]).output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success() && output.stderr.is_empty());
    for part in [SERVICE, &old, &digest(root, SERVICE), NORTH, DEPENDENCIES] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(!text.contains(PAIR), "{text}");
    // A renewed digest does not say that the content is right.
    assert!(
        !text.contains("valid") && !text.contains("checked"),
        "{text}"
    );
    let next = format!("next: coordinatorctl author {}\n", root.display());
    assert!(text.ends_with(&next), "{text}");
    let output = command(root, &[]).output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("No files changed"), "{text}");
}

// The lock renews digests. Which release and which files are used stays a
// decision of the author.
#[test]
fn another_release_or_another_file_list_is_refused() {
    for (file, old, new, path) in [
        (NORTH, "version: 1.0.1", "version: 1.0.2", "/version"),
        (NORTH, "id: journey-services", "id: other-services", "/id"),
        (
            NORTH,
            "publisher: district-office",
            "publisher: other",
            "/publisher",
        ),
        (
            NORTH,
            "service.yaml: sha256",
            "missing.yaml: sha256",
            "/entry",
        ),
    ] {
        let temp = project();
        replace(temp.path(), file, old, new);
        let before = snapshot(temp.path());
        let report = lock(temp.path(), false, false);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["path"], path, "{finding}");
        assert_eq!(snapshot(temp.path()), before);
    }
    let temp = project();
    fs::write(temp.path().join("packs/north/extra.yaml"), "{}").unwrap();
    let before = snapshot(temp.path());
    let report = lock(temp.path(), false, false);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "coordinator.pack.inventory"
    );
    assert_eq!(snapshot(temp.path()), before);
}

#[test]
fn a_directory_without_dependencies_is_refused() {
    let temp = tempfile::tempdir().unwrap();
    let report = lock(temp.path(), false, false);
    let finding = &report["diagnostics"][0];
    assert!(finding["source"]["file"]
        .as_str()
        .unwrap()
        .ends_with(DEPENDENCIES));
    assert!(finding["suggestedAction"]
        .as_str()
        .unwrap()
        .contains(DEPENDENCIES));
}

#[cfg(unix)]
#[test]
fn a_linked_file_is_neither_read_nor_replaced() {
    use std::os::unix::fs::symlink;
    for file in [SERVICE, NORTH, DEPENDENCIES] {
        let temp = project();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("target.yaml");
        append(temp.path(), SERVICE, "# A reviewed change.\n");
        fs::rename(temp.path().join(file), &target).unwrap();
        symlink(&target, temp.path().join(file)).unwrap();
        let before = fs::read(&target).unwrap();
        lock(temp.path(), false, false);
        assert_eq!(fs::read(&target).unwrap(), before);
        assert!(temp.path().join(file).is_symlink());
    }
}
