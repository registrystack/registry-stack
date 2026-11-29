// SPDX-License-Identifier: Apache-2.0

use std::{fs, process::Command};

const EXAMPLE: &str =
    include_str!("../../../products/evidence/examples/oid4vp-runtime/runtime.yaml");
const ENTRY: &str = "    primary:\n      issuer: https://mint.example.org\n      audience: https://verifier.example.org\n      allowedClients: unrestricted\n";

#[test]
fn selects_one_issuer_and_refuses_ambiguous_or_unknown_ids() {
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("runtime.yaml");
    let output = work.path().join("facts.yaml");
    let second = ENTRY
        .replacen("    primary:", "    partner:", 1)
        .replace("https://mint.example.org", "https://partner.example");
    fs::write(
        &config,
        EXAMPLE.replacen(ENTRY, &format!("{ENTRY}{second}"), 1),
    )
    .unwrap();

    for (selection, code, diagnostic) in [
        (None, 1, "identity.facts.issuer-required"),
        (Some("absent"), 1, "identity.facts.unknown-issuer"),
        (Some("primary"), 0, ""),
    ] {
        let mut tool = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vp"));
        tool.args(["generate", "identity-facts", "--runtime-config"])
            .arg(&config)
            .arg("--output")
            .arg(&output);
        tool.args(["--role", "applicant"]);
        if let Some(id) = selection {
            tool.args(["--issuer", id]);
        }
        let result = tool.output().unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(code), "{stderr}");
        if code == 0 {
            assert!(stderr.is_empty(), "{stderr}");
            let facts = fs::read_to_string(&output).unwrap();
            assert!(facts.contains("product: oid4vp-applicant"), "{facts}");
            assert!(
                facts.contains("issuer: https://mint.example.org"),
                "{facts}"
            );
            assert!(facts.contains("oid4vp:session"), "{facts}");
            assert!(!facts.contains("partner.example"), "{facts}");
        } else {
            assert!(stderr.contains(diagnostic), "{stderr}");
            assert!(!output.exists());
        }
    }
}

#[test]
fn the_evidence_role_uses_its_own_scope_and_single_client() {
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("runtime.yaml");
    fs::write(&config, EXAMPLE).unwrap();
    let output = work.path().join("facts.yaml");
    let result = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vp"))
        .args([
            "generate",
            "identity-facts",
            "--role",
            "evidence",
            "--runtime-config",
        ])
        .arg(&config)
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let facts = fs::read_to_string(output).unwrap();
    assert!(facts.contains("product: oid4vp-evidence"), "{facts}");
    assert!(facts.contains("id: evidence"), "{facts}");
    assert!(facts.contains("oid4vp:read-result"), "{facts}");
    assert!(!facts.contains("oid4vp:session"), "{facts}");
    assert_eq!(facts.matches("- evidence").count(), 2, "{facts}");
    assert!(
        facts.contains("allowedClients:") && facts.contains("requesterClients:"),
        "{facts}"
    );
}

#[test]
fn unrestricted_applicant_client_actor_kinds_cannot_be_stated() {
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("runtime.yaml");
    fs::write(
        &config,
        EXAMPLE.replace(
            "allowedClients: unrestricted",
            "allowedClients: unrestricted\n      clientActorKinds: {portal: human}",
        ),
    )
    .unwrap();
    let output = work.path().join("facts.yaml");
    let result = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vp"))
        .args([
            "generate",
            "identity-facts",
            "--role",
            "applicant",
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
        stderr.contains("identity.facts.unstatable") && stderr.contains("clientActorKinds"),
        "{stderr}"
    );
    assert!(!output.exists());
}

#[test]
fn config_read_failures_and_invalid_input_have_distinct_exits() {
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("runtime.yaml");
    let output = work.path().join("facts.yaml");
    fs::create_dir(work.path().join("unreadable-as-file")).unwrap();
    fs::write(&config, "apiVersion: invalid-schema-canary\n").unwrap();
    for (path, exit) in [
        ("missing.yaml", 3),
        ("unreadable-as-file", 1),
        ("runtime.yaml", 1),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vp"))
            .current_dir(work.path())
            .args([
                "generate",
                "identity-facts",
                "--role",
                "applicant",
                "--runtime-config",
                path,
            ])
            .arg("--output")
            .arg(&output)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(exit), "{stderr}");
        assert!(
            !stderr.contains(&*work.path().to_string_lossy()),
            "{stderr}"
        );
        assert!(!stderr.contains("invalid-schema-canary"), "{stderr}");
        assert!(result.stdout.is_empty());
        assert!(!output.exists());
    }
}
