// SPDX-License-Identifier: Apache-2.0
use registry_coordinator::{definition::Definition, scenarios};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn project() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/household-membership")
}

#[test]
fn the_household_project_checks_routes_and_packages_without_subject_material() {
    let project = project();
    let target = tempfile::tempdir().unwrap();
    let output = target.path().join("bundle");
    for cmd in ["check", "test", "package"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
        command.args(["--format", "json", cmd]).arg(&project);
        if cmd == "check" {
            command.arg("--explain");
        }
        if cmd == "package" {
            command.arg("--output").arg(&output);
        }
        let result = command.output().unwrap();
        assert!(
            result.status.success(),
            "{cmd} {} {}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
    assert!(output.is_dir());
    let definition = Definition::load(&project).unwrap();
    for name in ["member", "nonmember", "withheld", "unbound"] {
        let cases = scenarios::load(&project.join(format!("fixtures/{name}.yaml"))).unwrap();
        scenarios::run(&definition, &cases.cases[0]).unwrap();
    }
}

#[test]
fn the_question_is_pinned_and_subject_material_cannot_be_authored() {
    let root = project();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path();
    fs::copy(root.join("procedure.bpmn"), path.join("procedure.bpmn")).unwrap();
    let yaml = fs::read_to_string(root.join("workflow.yaml")).unwrap();
    let load = |source: String| {
        fs::write(path.join("workflow.yaml"), source).unwrap();
        Definition::load(path)
    };
    let checked = load(yaml.clone()).unwrap();
    for (old, new) in [
        ("role: candidate", "role: household"),
        ("field: person-id", "field: personId"),
        ("field: person-id", "field: person-id, binding: supplied"),
        (
            "type: input, path: /revision",
            "type: literal, value: older",
        ),
        ("path: /finding", "path: /reference"),
        ("equals: true", "present: true"),
        (
            "uses: evidence.request-and-verify/v1",
            "uses: external.get/v1",
        ),
    ] {
        assert!(load(yaml.replace(old, new)).is_err(), "accepted {new}");
    }
    assert_ne!(
        load(yaml.replace(
            "maximumObservationAgeSeconds: 60",
            "maximumObservationAgeSeconds: 90"
        ))
        .unwrap()
        .digest,
        checked.digest
    );
}
