// SPDX-License-Identifier: Apache-2.0
use super::{installation, replace_service, run};
use std::{fs, path::Path};

fn checked_installation() -> tempfile::TempDir {
    let temp = installation();
    let root = temp.path();
    let example = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/school-transport");
    for name in [
        "workflow.yaml",
        "procedure.bpmn",
        "functions.rhai",
        "runtime.yaml",
    ] {
        fs::copy(example.join(name), root.join(name)).unwrap();
    }
    fs::create_dir(root.join("draft")).unwrap();
    fs::create_dir(root.join("fixtures")).unwrap();
    for entry in fs::read_dir(example.join("fixtures")).unwrap() {
        let fixture = entry.unwrap();
        fs::copy(
            fixture.path(),
            root.join("fixtures").join(fixture.file_name()),
        )
        .unwrap();
    }
    temp
}

#[test]
fn verified_authoring_files_do_not_change_the_executable_project() {
    let temp = checked_installation();
    let root = temp.path();
    let checked = run(root, "check", &["--explain", "--deny-warnings"], true);
    assert!(checked["diagnostics"].as_array().unwrap().is_empty());
    assert!(checked["procedureCases"]
        .as_array()
        .unwrap()
        .iter()
        .any(|case| case["name"] == "conditional"));
    replace_service(root, |source| format!("{source}\n"));
    let revised = run(root, "check", &["--deny-warnings"], true);
    assert_eq!(checked["workflowRevision"], revised["workflowRevision"]);
    assert!(revised["workflowRevision"].is_string());
}

#[test]
fn a_checked_project_still_verifies_service_pins_and_inventory() {
    for (file, code) in [
        ("packs/district/service.yaml", "coordinator.pack.digest"),
        ("packs/district/pack.yaml", "coordinator.pack.digest"),
        ("packs/district/other.yaml", "coordinator.pack.inventory"),
        ("packs/extra", "coordinator.pack.inventory"),
        ("dependencies.yaml", "coordinator.pack.pin"),
        ("service", "coordinator.pack.contract"),
    ] {
        let temp = checked_installation();
        let root = temp.path();
        match file {
            "packs/extra" => fs::create_dir(root.join(file)).unwrap(),
            "dependencies.yaml" => {
                let text = fs::read_to_string(root.join(file)).unwrap();
                fs::write(
                    root.join(file),
                    text.replace("version: 1.0.1", "version: 2.0.0"),
                )
                .unwrap();
            }
            "service" => replace_service(root, |text| {
                text.replace("kind: action", "kind: check-report")
            }),
            _ => fs::write(root.join(file), "changed\n").unwrap(),
        }
        let report = run(root, "check", &[], false);
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["code"] == code),
            "{file}: {report}"
        );
    }
}

#[test]
fn authoring_does_not_hide_unchecked_directories_or_a_saved_draft() {
    let temp = checked_installation();
    let root = temp.path();
    fs::create_dir(root.join("unknown")).unwrap();
    fs::write(root.join("draft/workflow.yaml"), "draft\n").unwrap();
    let report = run(root, "check", &["--deny-warnings"], false);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    for folder in ["unknown", "draft"] {
        assert!(
            diagnostics.iter().any(|finding| finding["code"]
                == "coordinator.project.unread-directory"
                && finding["severity"] == "warning"
                && finding["source"]["file"]
                    .as_str()
                    .unwrap()
                    .ends_with(folder)),
            "{folder}: {report}"
        );
    }
}
