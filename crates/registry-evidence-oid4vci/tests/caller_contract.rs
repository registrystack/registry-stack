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
