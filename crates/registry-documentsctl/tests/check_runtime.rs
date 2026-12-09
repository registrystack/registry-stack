// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

const STARTER_RUNTIME: &str =
    include_str!("../../../products/documents/examples/starter/runtime.example.yaml");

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
