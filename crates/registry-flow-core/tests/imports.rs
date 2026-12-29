// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, load_sources, verify, Project};
use std::fs;

#[path = "support/legacy_date.rs"]
mod legacy_date;

#[test]
fn mismatched_supplier_approval_explains_the_digest_failure_at_the_import() {
    let tmp = tempfile::tempdir().unwrap();
    let package = tmp.path().join("checks.flowpkg");
    let supplier = legacy_date::project();
    supplier.export_callable(&package).unwrap();
    let reviewed = fs::read_to_string(&package).unwrap();
    let altered = reviewed.replace(&supplier.digest().unwrap(), "unapproved-supplier-canary");
    fs::write(&package, altered).unwrap();
    let root = tmp.path().join("licences");
    consumer(&root, "licences");
    let errors = Project::import_callable(&root, &package, "classify", "licences").unwrap_err();
    assert_eq!(errors[0].code, "flow.import.package");
    assert_eq!(errors[0].file, "vendor/licences.flowpkg");
    assert!(errors[0].message.contains("digest"));
    assert!(errors[0].suggested_action.contains("flow procedure export"));
    assert!(!serde_json::to_string(&errors)
        .unwrap()
        .contains("unapproved-supplier-canary"));
}

#[test]
fn a_pinned_callable_from_a_previously_approved_dated_project_still_imports() {
    let tmp = tempfile::tempdir().unwrap();
    let package = tmp.path().join("checks.flowpkg");
    legacy_date::project().export_callable(&package).unwrap();
    let root = tmp.path().join("licences");
    consumer(&root, "licences");
    let project = Project::import_callable(&root, &package, "classify", "licences").unwrap();
    assert!(project.test().diagnostics.is_empty());
}

fn consumer(root: &std::path::Path, alias: &str) {
    let project = load("../../products/flow/examples/waiting-room").unwrap();
    let mut files = project.sources().clone();
    files.remove("processes/classify.bpmn");
    for (name, bytes) in &files {
        let text = std::str::from_utf8(bytes).unwrap();
        let data = match name.as_str() {
            "flow.yaml" => format!(
                "{}connections: {{office: desk.incoming}}\n",
                text.split_once("  classify:")
                    .unwrap()
                    .0
                    .replace("waiting_room", alias)
            ),
            "processes/accept.bpmn" => text.replace("classify", alias),
            _ => text.into(),
        };
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }
}

#[test]
fn two_consumers_one_pinned_package_and_no_live_imports() {
    let tmp = tempfile::tempdir().unwrap();
    let package = tmp.path().join("checks.flowpkg");
    let supplier = load("../../products/flow/examples/classification").unwrap();
    let digest = supplier.export_callable(&package).unwrap();
    let mut projects = Vec::new();
    for alias in ["licences", "benefits"] {
        let root = tmp.path().join(alias);
        consumer(&root, alias);
        let project = Project::import_callable(&root, &package, "classify", alias).unwrap();
        assert_eq!(
            project.plan.composition.as_ref().unwrap().imports[alias]
                .digest
                .as_str(),
            digest
        );
        assert!(project.plan.callable(alias).is_some());
        assert!(!project.plan.admits_machine_role(alias, "intake"));
        assert!(!project.plan.processes.contains_key("classify"));
        assert!(project.test().diagnostics.is_empty());
        let installed = tmp.path().join(format!("{alias}-reviewed"));
        let approval = project.build(&installed).unwrap();
        let restored = verify(installed, &approval).unwrap();
        assert_eq!(restored.digest().unwrap(), approval);
        projects.push(restored);
    }
    let mut bytes = projects[0].sources().clone();
    let file = &projects[0].plan.composition.as_ref().unwrap().imports["licences"].file;
    bytes.get_mut(file).unwrap().push(b' ');
    let err = load_sources(bytes).unwrap_err();
    assert_eq!(err[0].code, "flow.import.digest");
    assert!(projects[1].test().diagnostics.is_empty());
    assert!(supplier.export_callable(&package).is_err());
    let root = tmp.path().join("benefits");
    assert!(Project::import_callable(&root, &package, "missing", "benefits").is_err());
    assert!(Project::import_callable(&root, &package, "classify", "../outside").is_err());
}
