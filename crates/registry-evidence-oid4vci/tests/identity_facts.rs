// SPDX-License-Identifier: Apache-2.0

use std::{fs, process::Command};

use serde_json::json;

const EXAMPLE: &str =
    include_str!("../../../products/evidence/examples/oid4vci-runtime/runtime.yaml");

#[test]
fn selects_one_issuer_and_refuses_ambiguous_or_unknown_ids() {
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("runtime.yaml");
    let output = work.path().join("facts.yaml");
    let mut authored = registry_platform_yaml::Reader::new("runtime.yaml")
        .scan(EXAMPLE.as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value();
    let issuers = &mut authored["offers"]["issuers"];
    let mut partner = issuers.get("primary").unwrap().clone();
    partner["issuer"] = json!("https://partner.example");
    partner["jwksSource"]["uri"] = json!("https://partner.example/.well-known/jwks.json");
    partner["allowedClients"] = json!(["partner-client"]);
    issuers["partner"] = partner;
    fs::write(&config, serde_json::to_vec(&authored).unwrap()).unwrap();

    for (selection, code, diagnostic) in [
        (None, 1, "identity.facts.issuer-required"),
        (Some("absent"), 1, "identity.facts.unknown-issuer"),
        (Some("primary"), 0, ""),
    ] {
        let mut tool = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"));
        tool.args(["generate", "identity-facts", "--runtime-config"])
            .arg(&config)
            .arg("--output")
            .arg(&output);
        if let Some(id) = selection {
            tool.args(["--issuer", id]);
        }
        let result = tool.output().unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(code), "{stderr}");
        if code == 0 {
            assert!(stderr.is_empty(), "{stderr}");
            let facts = fs::read_to_string(&output).unwrap();
            assert!(facts.contains("product: oid4vci"), "{facts}");
            assert!(
                facts.contains("issuer: https://mint.example.org"),
                "{facts}"
            );
            assert!(facts.contains("oid4vci:offer"), "{facts}");
            assert!(!facts.contains("partner.example"), "{facts}");
        } else {
            assert!(stderr.contains(diagnostic), "{stderr}");
            assert!(!output.exists());
        }
    }
}

#[test]
fn unrestricted_offer_scopes_cannot_be_stated_as_facts() {
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("runtime.yaml");
    fs::write(
        &config,
        EXAMPLE.replace(
            "requiredScopes: [oid4vci:offer]",
            "requiredScopes: unrestricted",
        ),
    )
    .unwrap();
    let output = work.path().join("facts.yaml");
    for posture in ["development", "production"] {
        let result = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
            .args([
                "generate",
                "identity-facts",
                "--posture",
                posture,
                "--runtime-config",
            ])
            .arg(&config)
            .arg("--output")
            .arg(&output)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("identity.facts.unstatable")
                && stderr.contains("offers.requiredScopes"),
            "{stderr}"
        );
        assert!(!output.exists());
    }
}

/// The task-grant claim names are fixed, so a runtime file that still writes
/// `offers.claims` is refused by the reader before any fact is derived.
#[test]
fn an_offer_claim_name_block_is_refused_before_facts_are_stated() {
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("runtime.yaml");
    let output = work.path().join("facts.yaml");
    for member in ["actorKind", "purpose", "grantId", "approver"] {
        fs::write(
            &config,
            EXAMPLE.replace(
                "offers:\n",
                &format!("offers:\n  claims: {{{member}: renamed_claim_canary}}\n"),
            ),
        )
        .unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
            .args(["generate", "identity-facts", "--runtime-config"])
            .arg(&config)
            .arg("--output")
            .arg(&output)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("config.removed-key") && stderr.contains("/offers/claims"),
            "{stderr}"
        );
        assert!(!stderr.contains("renamed_claim_canary"), "{stderr}");
        assert!(result.stdout.is_empty());
        assert!(!output.exists());
    }
}

#[test]
fn issuer_help_names_the_offer_issuers() {
    let result = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
        .args(["generate", "identity-facts", "--help"])
        .output()
        .unwrap();
    assert!(result.status.success());
    let help = String::from_utf8(result.stdout).unwrap();
    assert!(help.contains("offers.issuers"), "{help}");
    assert!(!help.contains("selected role"), "{help}");
}
