// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

#[test]
fn a_refused_check_lists_explicit_settings_after_posture() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("runtime.yaml");
    let runtime = include_str!("../../../products/evidence/examples/oid4vci-runtime/runtime.yaml")
        .replace(
            "      allowedClients:",
            "      accessTokenType: JWT\n      allowedClients:",
        )
        .replace(
            "  maximumOffers: 4096",
            "  maximumOffers: 4096\n  nonceLifetimeSeconds: 900",
        );
    std::fs::write(&path, runtime).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
        .args(["check", "--format", "json", "--runtime-config"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let report: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["status"], "domain-refusal");
    let settings = report["explicitProductionSettings"].as_array().unwrap();
    assert_eq!(settings.len(), 1);
    assert_eq!(settings[0]["code"], "platform.posture.jwt-access-token");
    assert_eq!(
        settings[0]["pointer"],
        "/offers/issuers/primary/accessTokenType"
    );
    assert_eq!(settings[0]["file"], path.to_string_lossy().as_ref());
    assert!(
        text.find("\"posture\"").unwrap() < text.find("\"explicitProductionSettings\"").unwrap()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn check_returns_an_operational_failure_when_the_report_cannot_be_written() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("runtime.yaml");
    std::fs::write(
        &path,
        include_str!("../../../products/evidence/examples/oid4vci-runtime/runtime.yaml"),
    )
    .unwrap();
    let sink = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
        .args(["check", "--format", "json", "--runtime-config"])
        .arg(&path)
        .stdout(sink)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("the check report could not be written")
    );
    let refused = std::fs::read_to_string(&path).unwrap() + "\nunknownMember: true\n";
    std::fs::write(&path, refused).unwrap();
    let sink = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
        .args(["check", "--format", "human", "--runtime-config"])
        .arg(&path)
        .stderr(sink)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn a_deferred_scope_claim_is_absent_from_explicit_settings() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("runtime.yaml");
    let runtime = include_str!("../../../products/evidence/examples/oid4vci-runtime/runtime.yaml")
        .replace(
            "      allowedClients: [adopter-front-end]",
            "      scopeClaim: \"${UNSET_OFFER_SCOPE_CLAIM}\"\n      accessTokenType: \"${UNSET_OFFER_TOKEN_TYPE}\"\n      actorKind: \"${UNSET_OFFER_ACTOR_KIND}\"\n      allowedClients: \"${UNSET_OFFER_CLIENTS}\"",
        );
    std::fs::write(&path, runtime).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
        .args(["check", "--format", "json", "--runtime-config"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["explicitProductionSettings"], serde_json::json!([]));
    assert_eq!(report["diagnostics"], serde_json::json!([]));

    let with_env = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
        .args([
            "check",
            "--format",
            "json",
            "--environment",
            "--runtime-config",
        ])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!with_env.status.success());
    let env_report: serde_json::Value = serde_json::from_slice(&with_env.stdout).unwrap();
    for pointer in [
        "/offers/issuers/primary/scopeClaim",
        "/offers/issuers/primary/accessTokenType",
        "/offers/issuers/primary/actorKind",
        "/offers/issuers/primary/allowedClients",
    ] {
        assert!(
            env_report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|diagnostic| {
                    diagnostic["code"] == "config.substitution" && diagnostic["path"] == pointer
                }),
            "expected config.substitution at {pointer}: {env_report}"
        );
    }
}
