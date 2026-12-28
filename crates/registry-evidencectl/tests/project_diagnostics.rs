//! Process-level tests for the diagnostics an authoring project that cannot
//! be read, or whose Adapter pack is wrong, gives an adopter: which file to
//! open and what to change.

use std::{fs, path::Path, process::Command};

use serde_json::{json, Value};

fn run(
    command: &str,
    working_directory: &Path,
    project: &Path,
    evidence_bin: Option<&Path>,
) -> (Option<i32>, Value) {
    let mut process = Command::new(env!("CARGO_BIN_EXE_evidencectl"));
    process
        .current_dir(working_directory)
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--format", "json", command]);
    if let Some(evidence_bin) = evidence_bin {
        process
            .env_remove("RSTACK_GENERATION_DIR")
            .arg("--evidence-bin")
            .arg(evidence_bin);
    }
    let output = process.arg(project).output().expect("run evidencectl");
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON: {error}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code(), report)
}

fn first_diagnostic(report: &Value) -> &Value {
    &report["diagnostics"][0]
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create copied directory");
    for entry in fs::read_dir(from).expect("read source directory") {
        let entry = entry.expect("directory entry");
        let destination = to.join(entry.file_name());
        if entry.file_type().expect("entry type").is_dir() {
            copy_tree(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), destination).expect("copy file");
        }
    }
}

fn standalone_copy() -> tempfile::TempDir {
    let temporary = tempfile::tempdir().expect("temporary project");
    copy_tree(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence/examples/standalone"),
        temporary.path(),
    );
    temporary
}

const PACK: &str = "adapter-packs/synthetic-register/pack.yaml";

#[test]
fn a_directory_without_evidence_yaml_is_refused_naming_the_path_given() {
    let temporary = tempfile::tempdir().expect("temporary directory");
    let relative = Path::new("old-layout");
    let absolute = temporary.path().join(relative);
    fs::create_dir(&absolute).unwrap();
    let missing_bin = temporary.path().join("missing-evidence");
    for project in [absolute.as_path(), relative] {
        let expected_file = project.join("evidence.yaml");
        for (command, evidence_bin) in [("check", None), ("test", Some(missing_bin.as_path()))] {
            let (code, report) = run(command, temporary.path(), project, evidence_bin);
            assert_eq!(code, Some(1), "{command}: {report}");
            let diagnostic = first_diagnostic(&report);
            assert_eq!(diagnostic["code"], "evidence.project.not-found", "{report}");
            assert_eq!(
                diagnostic["source"]["file"].as_str(),
                Some(expected_file.to_str().unwrap()),
                "{command}: {report}"
            );
            let shown = report.to_string();
            assert!(!shown.contains("snapshot"), "{shown}");
            let action = diagnostic["suggestedAction"].as_str().unwrap();
            assert!(action.contains("evidencectl init"), "{action}");
            if command == "test" {
                // `test` also runs a deployment directory, which it knows by its
                // runtime.yaml, so the action names that shape too.
                assert!(action.contains("runtime.yaml"), "{action}");
            }
        }
    }
}

#[test]
fn an_unparseable_pack_is_refused_at_the_pack_file() {
    let project = standalone_copy();
    fs::write(project.path().join(PACK), "apiVersion: [unterminated\n").unwrap();
    let (code, report) = run("check", project.path(), project.path(), None);
    assert_eq!(code, Some(1), "{report}");
    let diagnostic = first_diagnostic(&report);
    assert_ne!(diagnostic["code"], "evidence.check.failed", "{report}");
    assert!(
        diagnostic["source"]["file"]
            .as_str()
            .is_some_and(|file| file.ends_with(PACK)),
        "{report}"
    );
}

#[test]
fn a_pack_with_an_unknown_key_is_refused_at_that_key() {
    let project = standalone_copy();
    let path = project.path().join(PACK);
    let mut authored = registry_platform_yaml::Reader::new("pack.yaml")
        .scan(&fs::read(&path).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    assert!(authored
        .as_object_mut()
        .unwrap()
        .insert("bogusKey".to_owned(), json!(1))
        .is_none());
    fs::write(&path, serde_norway::to_string(&authored).unwrap()).unwrap();
    let (code, report) = run("check", project.path(), project.path(), None);
    assert_eq!(code, Some(1), "{report}");
    let diagnostic = first_diagnostic(&report);
    assert_ne!(diagnostic["code"], "evidence.check.failed", "{report}");
    assert_eq!(diagnostic["path"], "/bogusKey", "{report}");
    assert!(
        diagnostic["source"]["file"]
            .as_str()
            .is_some_and(|file| file.ends_with(PACK)),
        "{report}"
    );
}

#[test]
fn an_unknown_source_route_is_refused_at_the_route_naming_the_declared_ones() {
    let project = standalone_copy();
    let path = project.path().join("evidence.yaml");
    let authored = fs::read_to_string(&path).unwrap();
    assert!(authored.contains("route: person\n"));
    fs::write(
        &path,
        authored.replacen("route: person\n", "route: no-such-route\n", 1),
    )
    .unwrap();
    let (code, report) = run("check", project.path(), project.path(), None);
    assert_eq!(code, Some(1), "{report}");
    let diagnostic = first_diagnostic(&report);
    assert_eq!(
        diagnostic["code"], "evidence.pack.route-missing",
        "{report}"
    );
    assert_eq!(
        diagnostic["path"], "/sources/person-record/route",
        "{report}"
    );
    assert!(
        diagnostic["source"]["file"]
            .as_str()
            .is_some_and(|file| file.ends_with("evidence.yaml")),
        "{report}"
    );
    let text = diagnostic.to_string();
    for needle in ["no-such-route", "person", "licence", "parents"] {
        assert!(text.contains(needle), "missing {needle}: {text}");
    }
}

/// Evidence reads the compiled bundle, so its refusal names a requirement by
/// position in a staged file. The author sees their own definition instead,
/// at a path that opens from where the command ran.
#[test]
fn a_definition_evidence_refuses_is_named_in_the_authored_file() {
    use std::os::unix::fs::PermissionsExt as _;

    let temporary = tempfile::tempdir().expect("temporary directory");
    let project = temporary.path().join("project");
    copy_tree(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence/examples/standalone"),
        &project,
    );
    let evidence = temporary.path().join("evidence");
    let script = format!(
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "evidence {}"
  exit 0
fi
cat >&2 <<'REPORT'
evidence: the configuration reader refused the configuration
error[evidence.bundle.invalid-requirement] /staged/bundle/evidence.yaml:44:5 /requirements/0
  observation timezone is not an IANA timezone
  next: Change this member so it meets the rule the message states.
1 error, 0 warnings in 1 file
REPORT
exit 1
"#,
        registry_platform_buildinfo::DISPLAY_VERSION
    );
    fs::write(&evidence, script).expect("write stub");
    fs::set_permissions(&evidence, fs::Permissions::from_mode(0o700)).expect("stub mode");

    let (code, report) = run(
        "test",
        temporary.path(),
        Path::new("project"),
        Some(&evidence),
    );
    assert_eq!(code, Some(1), "{report}");
    let diagnostic = first_diagnostic(&report);
    assert_eq!(diagnostic["code"], "evidence.definition.invalid");
    assert_eq!(
        diagnostic["path"], "/assertionDefinitions/adult-status",
        "{report}"
    );
    assert_eq!(diagnostic["source"]["file"], "project/evidence.yaml");
    assert_eq!(
        diagnostic["message"],
        "Evidence refused this definition: observation timezone is not an IANA timezone"
    );
    assert!(!report.to_string().contains("/staged/"));
}
