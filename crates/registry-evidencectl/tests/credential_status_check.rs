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

const ANCHOR: &str = "    validitySeconds: 300\n    subjectBinding: audience-scoped\n    representations:\n    - signed-jws\n    observationTimezone: Asia/Bangkok\n    fixtures: fixtures/adult-status.yaml\n";

/// Checks the standalone example with its adult-status definition block
/// replaced by `edit(ANCHOR)`.
fn check_edited(edit: impl FnOnce(&str) -> String) -> (Option<i32>, Value) {
    let project = tempfile::tempdir().expect("temporary project");
    copy_tree(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence/examples/standalone"),
        project.path(),
    );
    let path = project.path().join("evidence.yaml");
    let authored = fs::read_to_string(&path).unwrap();
    assert!(authored.contains(ANCHOR));
    fs::write(&path, authored.replacen(ANCHOR, &edit(ANCHOR), 1)).unwrap();
    check(project.path())
}

fn diagnostics_with_code<'a>(report: &'a Value, code: &str) -> Vec<&'a Value> {
    report["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .filter(|diagnostic| diagnostic["code"] == code)
        .collect()
}

#[test]
fn credential_status_without_an_sd_jwt_vc_representation_is_an_authoring_diagnostic() {
    let (code, report) = check_edited(|anchor| format!("{anchor}    credentialStatus: {{}}\n"));
    assert_eq!(code, Some(1), "{report}");
    let [diagnostic] =
        diagnostics_with_code(&report, "evidence.project.credential-status-representation")[..]
    else {
        panic!("one credential status diagnostic: {report}");
    };
    assert_eq!(
        diagnostic["path"], "/assertionDefinitions/adult-status/credentialStatus",
        "{report}"
    );
    let message = diagnostic["message"].as_str().unwrap();
    assert!(
        message.contains("offer only sd-jwt-vc and sd-jwt-vc-batch"),
        "{message}"
    );
    let action = diagnostic["suggestedAction"].as_str().unwrap();
    assert!(action.contains("remove credentialStatus"), "{action}");
}

#[test]
fn credential_status_beside_signed_jws_is_an_authoring_diagnostic() {
    let (code, report) = check_edited(|anchor| {
        format!(
            "{}    credentialStatus: {{}}\n",
            anchor.replace("    - signed-jws\n", "    - signed-jws\n    - sd-jwt-vc\n")
        )
    });
    assert_eq!(code, Some(1), "{report}");
    assert_eq!(
        diagnostics_with_code(&report, "evidence.project.credential-status-representation").len(),
        1,
        "{report}"
    );
}

#[test]
fn validity_past_one_year_without_credential_status_is_a_warning_and_the_check_passes() {
    for seconds in [31_536_001_u64, 315_360_000] {
        let (code, report) = check_edited(|anchor| {
            anchor.replace(
                "    validitySeconds: 300\n",
                &format!("    validitySeconds: {seconds}\n"),
            )
        });
        assert_eq!(code, Some(0), "{seconds}: {report}");
        let [diagnostic] =
            diagnostics_with_code(&report, "evidence.project.credential-status-long-validity")[..]
        else {
            panic!("{seconds}: one long-validity warning: {report}");
        };
        assert_eq!(diagnostic["severity"], "warning", "{report}");
        let message = diagnostic["message"].as_str().unwrap();
        assert!(message.contains("adult-status"), "{message}");
        assert!(message.contains(&seconds.to_string()), "{message}");
        assert_eq!(
            diagnostic["path"], "/assertionDefinitions/adult-status/validitySeconds",
            "{report}"
        );
        // The starter offers a signed JWS, which cannot carry status, so
        // the only remedy named is a shorter validity.
        let action = diagnostic["suggestedAction"].as_str().unwrap();
        assert!(action.contains("Lower validitySeconds"), "{action}");
        assert!(!action.contains("credentialStatus"), "{action}");
    }
}

#[test]
fn a_long_validity_warning_names_status_where_the_definition_can_declare_it() {
    let (_, report) = check_edited(|anchor| {
        anchor
            .replace(
                "    validitySeconds: 300\n",
                "    validitySeconds: 315360000\n",
            )
            .replace("    - signed-jws\n", "    - sd-jwt-vc\n")
    });
    let [diagnostic] =
        diagnostics_with_code(&report, "evidence.project.credential-status-long-validity")[..]
    else {
        panic!("one long-validity warning: {report}");
    };
    assert_eq!(diagnostic["severity"], "warning", "{report}");
    let action = diagnostic["suggestedAction"].as_str().unwrap();
    assert!(action.contains("credentialStatus: {}"), "{action}");
    assert!(action.contains("lower validitySeconds"), "{action}");
}

#[test]
fn ten_years_of_validity_with_credential_status_raises_no_status_diagnostic() {
    let (_, report) = check_edited(|anchor| {
        format!(
            "{}    credentialStatus: {{}}\n",
            anchor
                .replace(
                    "    validitySeconds: 300\n",
                    "    validitySeconds: 315360000\n"
                )
                .replace("    - signed-jws\n", "    - sd-jwt-vc\n")
        )
    });
    for code in [
        "evidence.project.credential-status-long-validity",
        "evidence.project.credential-status-representation",
    ] {
        assert!(diagnostics_with_code(&report, code).is_empty(), "{report}");
    }
}

#[test]
fn source_change_fields_that_are_not_the_lookup_fields_are_an_authoring_diagnostic() {
    let project = tempfile::tempdir().expect("temporary project");
    copy_tree(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence/examples/standalone"),
        project.path(),
    );
    let path = project.path().join("evidence.yaml");
    let authored = fs::read_to_string(&path).unwrap();
    let anchor = "    validitySeconds: 300\n    subjectBinding: audience-scoped\n    representations:\n    - signed-jws\n    observationTimezone: Asia/Bangkok\n    fixtures: fixtures/adult-status.yaml\n";
    assert!(authored.contains(anchor));
    let declared = format!(
        "{}{}    credentialStatus:\n      sourceChanges:\n        publisher: https://registry.example.org\n        mappingVersion: 1\n        recordType: person\n        fields:\n          nickname: nick\n        statusField: status\n        statusValues:\n          withdrawn: revoked\n",
        anchor[..anchor.find("    observationTimezone").unwrap()]
            .replace("    - signed-jws\n", "    - sd-jwt-vc\n"),
        &anchor[anchor.find("    observationTimezone").unwrap()..],
    );
    fs::write(&path, authored.replacen(anchor, &declared, 1)).unwrap();

    let (code, report) = check(project.path());
    assert_eq!(code, Some(1), "{report}");
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
    let diagnostic = diagnostics
        .iter()
        .find(|diagnostic| diagnostic["code"] == "evidence.project.credential-status-source-fields")
        .unwrap_or_else(|| panic!("no source-change diagnostic: {report}"));
    assert_eq!(
        diagnostic["path"],
        "/assertionDefinitions/adult-status/credentialStatus/sourceChanges/fields",
        "{report}"
    );
    let action = diagnostic["suggestedAction"].as_str().unwrap();
    assert!(action.contains("selector field"), "{action}");
}
