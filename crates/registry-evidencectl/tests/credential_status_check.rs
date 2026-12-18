//! `evidencectl check` reports a `credentialStatus` declaration the authoring
//! form refuses, at the member and with the fix.

use std::{fs, path::Path, process::Command};

use serde_json::Value;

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

fn check(project: &Path) -> (Option<i32>, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .current_dir(project)
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--format", "json", "check"])
        .arg(project)
        .output()
        .expect("run evidencectl");
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON: {error}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code(), report)
}

#[test]
fn credential_status_without_an_sd_jwt_vc_representation_is_an_authoring_diagnostic() {
    let project = tempfile::tempdir().expect("temporary project");
    copy_tree(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence/examples/standalone"),
        project.path(),
    );
    let path = project.path().join("evidence.yaml");
    let authored = fs::read_to_string(&path).unwrap();
    let anchor = "    validitySeconds: 300\n    subjectBinding: audience-scoped\n    representations:\n    - signed-jws\n    observationTimezone: Asia/Bangkok\n    fixtures: fixtures/adult-status.yaml\n";
    assert!(authored.contains(anchor));
    fs::write(
        &path,
        authored.replacen(anchor, &format!("{anchor}    credentialStatus: {{}}\n"), 1),
    )
    .unwrap();

    let (code, report) = check(project.path());
    assert_eq!(code, Some(1), "{report}");
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
    let diagnostic = diagnostics
        .iter()
        .find(|diagnostic| {
            diagnostic["code"] == "evidence.project.credential-status-representation"
        })
        .unwrap_or_else(|| panic!("no credential status diagnostic: {report}"));
    assert_eq!(
        diagnostic["path"], "/assertionDefinitions/adult-status/credentialStatus",
        "{report}"
    );
    let message = diagnostic["message"].as_str().unwrap();
    assert!(
        message.contains("add sd-jwt-vc or sd-jwt-vc-batch"),
        "{message}"
    );
    let action = diagnostic["suggestedAction"].as_str().unwrap();
    assert!(action.contains("remove credentialStatus"), "{action}");
}
