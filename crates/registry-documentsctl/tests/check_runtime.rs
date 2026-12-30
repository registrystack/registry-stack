// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

use registry_documents::config::{RuntimeConfig, RuntimeConfigError};

const STARTER_RUNTIME: &str =
    include_str!("../../../products/documents/examples/starter/runtime.example.yaml");

const RESIDENT_LETTER: &str =
    include_str!("../../../products/documents/examples/resident-letter/documents.yaml");
const RESIDENT_LETTER_RUNTIME: &str =
    include_str!("../../../products/documents/examples/resident-letter/runtime.example.yaml");

const CALL_CONTEXT: &str = "  callContext:
    trustDomain: https://session.example.test
    jwksSource:
      type: static
      documentRef: secret:file/session-context-jwks
";

fn representation_runtime(register: &str, context: &str) -> String {
    let runtime =
        STARTER_RUNTIME.replace("authentication:\n", &format!("authentication:\n{context}"));
    format!(
        "{runtime}
mandateChecks:
  {register}:
    audience: https://register.example.test
    baseUrl: https://register.example.test
    tokenEndpoint: https://identity.example.test/oauth2/token
    clientAssertionAudience: https://identity.example.test
    clientId: documents-mandate-check
    privateKeyRef: secret:file/documents-mandate-check-private-jwk
"
    )
}

fn check_representation(runtime: &str, expected: Option<(&str, &str, &str, &str)>) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("runtime.yaml");
    let project = include_str!("../../../products/documents/examples/starter/documents.yaml")
        .replace(
            "    label: Citizen delivery",
            "    label: Citizen delivery
    representation:
      register: civil-register
      mandateSources: [guardianship]
      representativeProfiles: [citizen]",
        );
    std::fs::write(temp.path().join("documents.yaml"), &project).unwrap();
    std::fs::write(&path, runtime).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_documentsctl"))
        .args(["--format", "json", "check"])
        .arg(temp.path())
        .arg("--runtime-config")
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();

    // Exercise the same project check as startup without resolving keys or opening a database.
    let decoded =
        registry_documents_core::DocumentsProject::decode("documents.yaml", project.as_bytes())
            .unwrap();
    let findings = match RuntimeConfig::load(&path) {
        Ok(config) => config.project_findings(&decoded.value),
        Err(RuntimeConfigError::Refused(findings)) => findings,
        Err(error) => panic!("unexpected runtime configuration error: {error}"),
    };
    let Some((code, pointer, message, action)) = expected else {
        assert_eq!(output.status.code(), Some(0), "{report}");
        assert!(diagnostics.is_empty(), "{report}");
        assert!(findings.is_empty(), "{findings:?}");
        return;
    };
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert_eq!(report["status"], "domain-refusal");
    assert_eq!(diagnostics.len(), 1, "{report}");
    let diagnostic = &diagnostics[0];
    assert_eq!(diagnostic["source"]["file"], path.to_str().unwrap());
    assert_eq!(diagnostic["code"], code);
    assert_eq!(diagnostic["path"], pointer);
    assert_eq!(diagnostic["message"], message);
    assert_eq!(diagnostic["suggestedAction"], action);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, code);
    assert_eq!(findings[0].pointer, pointer);
    assert_eq!(findings[0].message, message);
    assert_eq!(findings[0].suggested_action, action);
}

/// `documentsctl check` over the example for a letter to a resident, with
/// `runtime` as its runtime file: the exit status and each diagnostic's code.
fn check_resident_letter(runtime: &str) -> (Option<i32>, Vec<String>) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("runtime.yaml");
    std::fs::write(temp.path().join("documents.yaml"), RESIDENT_LETTER).unwrap();
    std::fs::write(&path, runtime).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_documentsctl"))
        .args(["--format", "json", "check"])
        .arg(temp.path())
        .arg("--runtime-config")
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.stderr.is_empty(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let codes = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|diagnostic| diagnostic["code"].as_str().unwrap().to_owned())
        .collect();
    (output.status.code(), codes)
}

#[test]
fn the_example_policy_for_a_letter_to_a_resident_is_accepted() {
    assert_eq!(
        check_resident_letter(RESIDENT_LETTER_RUNTIME),
        (Some(0), Vec::new())
    );
    // The profile without a scope is worth nothing without Session's key.
    let start = RESIDENT_LETTER_RUNTIME.find("  callContext:\n").unwrap();
    let end = RESIDENT_LETTER_RUNTIME.find("  oidc:\n").unwrap();
    let mut without = RESIDENT_LETTER_RUNTIME.to_owned();
    without.replace_range(start..end, "");
    assert_eq!(
        check_resident_letter(&without),
        (
            Some(1),
            vec!["documents.runtime.unrestricted-scopes-without-call-context".to_owned()]
        )
    );
}

#[test]
fn check_refuses_a_mandate_register_the_runtime_does_not_bind() {
    check_representation(
        &representation_runtime("civil-register", CALL_CONTEXT),
        None,
    );
    check_representation(
        &representation_runtime("other-register", CALL_CONTEXT),
        Some((
            "documents.runtime.unbound-mandate-register",
            "/mandateChecks",
            "mandateChecks must bind every register documents.yaml documentPolicies[].representation.register names",
            "Add a mandateChecks entry for each register documents.yaml documentPolicies[].representation.register names.",
        )),
    );
}

#[test]
fn check_refuses_representation_without_a_call_context_key() {
    check_representation(
        &representation_runtime("civil-register", CALL_CONTEXT),
        None,
    );
    check_representation(
        &representation_runtime("civil-register", ""),
        Some((
            "documents.runtime.representation-without-call-context",
            "/authentication/callContext",
            "authentication.callContext is required when a document policy declares representation",
            "Add authentication.callContext with Session's trust domain and public key set.",
        )),
    );
}

#[test]
fn check_refuses_a_mandate_binding_with_two_scopes() {
    let mut runtime = representation_runtime("civil-register", CALL_CONTEXT);
    runtime.push_str("    scope: two scopes\n");
    check_representation(
        &runtime,
        Some((
            "documents.runtime.invalid-mandate-checks",
            "/mandateChecks",
            "mandateChecks must contain at most 32 entries with distinct audiences, safe register and token URLs, a non-empty client and assertion audience, and one scope token",
            "Correct the mandateChecks entry.",
        )),
    );
}

#[test]
fn deferred_hook_transport_preserves_runtime_checks() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("runtime.yaml");
    let runtime = STARTER_RUNTIME.replace(
        "      url: https://civil-registry.example.test/document-events",
        "      url: https://civil-registry.example.test/document-events\n      transport: \"${TEST_DOCUMENTS_HOOK_TRANSPORT}\"",
    );
    assert_ne!(runtime, STARTER_RUNTIME);
    let check = |environment, transport| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_documentsctl"));
        command
            .args([
                "--format",
                "json",
                "check",
                "--deny-warnings",
                "--runtime-config",
            ])
            .arg(&path)
            .env("TEST_DOCUMENTS_HOOK_TRANSPORT", transport);
        if environment {
            command.arg("--environment");
        }
        let output = command.output().unwrap();
        assert!(output.stderr.is_empty(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code(), report["diagnostics"].clone())
    };

    std::fs::write(&path, &runtime).unwrap();
    for environment in [false, true] {
        assert_eq!(
            check(environment, "verified-tls"),
            (Some(0), serde_json::json!([]))
        );
    }

    assert_eq!(check(false, "unknown"), (Some(0), serde_json::json!([])));
    let (status, diagnostics) = check(true, "unknown");
    assert_eq!(status, Some(1), "{diagnostics}");
    assert_eq!(diagnostics.as_array().unwrap().len(), 1, "{diagnostics}");
    assert_eq!(diagnostics[0]["code"], "config.unknown-variant");
    assert_eq!(
        diagnostics[0]["path"],
        "/destinations/hooks/owning-system-events/transport"
    );

    let invalid = runtime.replace(
        "allowedClients: [civil-registry-app, citizen-portal, case-portal, partner-portal, operations-console]",
        "allowedClients: unrestricted",
    );
    assert_ne!(invalid, runtime);
    std::fs::write(&path, invalid).unwrap();
    for environment in [false, true] {
        let (status, diagnostics) = check(environment, "verified-tls");
        assert_eq!(status, Some(1), "{diagnostics}");
        assert_eq!(diagnostics.as_array().unwrap().len(), 1, "{diagnostics}");
        assert_eq!(
            diagnostics[0]["code"],
            "documents.runtime.allowed-clients-required"
        );
        assert_eq!(
            diagnostics[0]["path"],
            "/authentication/oidc/issuers/main/allowedClients"
        );
    }
}
