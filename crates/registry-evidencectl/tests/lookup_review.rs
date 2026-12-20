// SPDX-License-Identifier: Apache-2.0
use serde_json::{json, Value};
use std::{path::Path, process::Command};

#[test]
fn explain_distinguishes_missing_target_and_missing_grant() {
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/examples/linked-lookups");
    let mut explain = Command::new(env!("CARGO_BIN_EXE_evidencectl"));
    explain.arg("explain").arg(&project);
    let no_target = explain.output().unwrap();
    assert!(no_target.status.success() && no_target.stderr.is_empty());
    assert!(String::from_utf8(no_target.stdout)
        .unwrap()
        .contains("No target selected"));

    let directory = tempfile::tempdir().unwrap();
    let target = directory.path().join("selected.yaml");
    std::fs::copy(project.join("local-target.yaml"), &target).unwrap();
    let grants =
        include_str!("../../../products/evidence/examples/linked-lookups/dev-authority.yaml");
    let (first, _) = grants
        .split_once("    - definition: residence-region")
        .unwrap();
    std::fs::write(directory.path().join("dev-authority.yaml"), first).unwrap();
    let selected = explain.arg("--target").arg(target).output().unwrap();
    assert!(selected.status.success() && selected.stderr.is_empty());
    assert!(String::from_utf8(selected.stdout)
        .unwrap()
        .contains("No matching grant"));
}

#[test]
fn check_points_the_operator_to_the_missing_binding_before_any_key_exists() {
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/examples/linked-lookups");
    let temporary = tempfile::tempdir().unwrap();
    let target = temporary.path().join("selected.yaml");
    std::fs::copy(
        project.join("dev-authority.yaml"),
        temporary.path().join("dev-authority.yaml"),
    )
    .unwrap();
    let initial =
        include_str!("../../../products/evidence/examples/linked-lookups/local-target.yaml");
    for (key, part) in [
        ("household-registers", "/connections/household-registers"),
        (
            "rosters",
            "/connections/household-registers/endpoints/rosters",
        ),
    ] {
        std::fs::write(
            &target,
            initial.replacen(&format!("{key}:"), "different:", 1),
        )
        .unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
            .args(["--format", "json", "check", "--posture", "development"])
            .arg(&project)
            .arg("--target")
            .arg(&target)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["ok"], false);
        assert_eq!(report["status"], "domain-refusal");
        let refusal = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|diagnostic| diagnostic["code"] == "evidence.target.source-connection-missing")
            .unwrap();
        assert_eq!(refusal["path"], part);
        assert!(refusal["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("operator"));
        assert!(!refusal.to_string().contains("publication"));
        assert!(!refusal.to_string().contains("secret:"));
        assert!(!temporary.path().join(".generated").exists());
    }
}

#[test]
fn explain_shows_actual_linked_uses_and_distinguishes_the_derivation_only_selector() {
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/examples/linked-lookups");
    let run = |format: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
            .args(["--format", format, "explain"])
            .arg(&project)
            .arg("--target")
            .arg(project.join("local-target.yaml"))
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        String::from_utf8(output.stdout).unwrap()
    };
    let report: Value = serde_json::from_str(&run("json")).unwrap();
    let reviews = report["lookupReview"]
        .as_array()
        .expect("offline project review");
    assert_eq!(reviews.len(), 2);
    let first = &reviews[0];
    assert_eq!(
        first["project"]["uses"][0]["definition"],
        "household-membership"
    );
    assert_eq!(
        first["project"]["uses"][0]["derivationInputs"][0]["role"],
        "candidate"
    );
    assert_eq!(
        first["project"]["uses"][0]["targetGrantProfiles"],
        json!([{"profile":"standalone-service","authority":"organizational","actorKind":"service"}])
    );
    assert_eq!(first["project"]["uses"][0]["grantCoverage"], "declared");
    assert!(first["project"]["uses"][0]["checkPurposeAt"]
        .as_str()
        .unwrap()
        .ends_with("/purpose"));
    assert_eq!(
        first["project"]["reads"][1]["path"],
        "/households/{{household-id}}/members"
    );
    assert_eq!(
        first["project"]["inputs"]["householdRef"]["role"],
        "household"
    );
    assert_eq!(first["selectedEnvironment"]["recipient"], "unverified");
    assert_eq!(first["selectedEnvironment"]["maximumDataOperations"], 5);
    assert_eq!(first["project"]["maximumDataAttempts"], 2);
    assert_eq!(first["project"]["uses"][0]["validitySeconds"], 300);
    assert!(!first["project"]["reads"].to_string().contains("member-id"));
    assert!(!first.to_string().contains("secret:"));
    assert_eq!(
        reviews[1]["project"]["reads"][1]["path"],
        "/districts/{{district-id}}"
    );
    let human = run("human");
    for line in [
        "Do not use",
        "Examples",
        "Project",
        "Selected environment",
        "household-id",
        "residence-region",
        "standalone-service",
        "organizational",
        "purpose",
    ] {
        assert!(human.contains(line), "missing {line}");
    }
}
