// SPDX-License-Identifier: Apache-2.0

use std::{fs, process::Command};

const EXAMPLE: &str = include_str!("../../../products/breg/examples/mcp-runtime/runtime.yaml");
const ENTRY: &str = "    main:\n      issuer: https://login.example.test\n      audience: https://gateway.example.test/mcp\n      jwksSource:\n        type: uri\n        uri: https://login.example.test/jwks.json\n      algorithms: [EdDSA, ES256]\n      allowedClients: [chat-host]\n      maximumTokenLifetimeSeconds: 3600\n";

#[test]
fn selects_one_issuer_and_refuses_ambiguous_or_unknown_ids() {
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("runtime.yaml");
    let output = work.path().join("facts.yaml");
    let second = ENTRY
        .replacen("    main:", "    partner:", 1)
        .replace("https://login.example.test", "https://partner.example")
        .replace("[chat-host]", "[partner-client]");
    fs::write(
        &config,
        EXAMPLE.replacen(ENTRY, &format!("{ENTRY}{second}"), 1),
    )
    .unwrap();

    for (selection, code, diagnostic) in [
        (None, 1, "identity.facts.issuer-required"),
        (Some("absent"), 1, "identity.facts.unknown-issuer"),
        (Some("main"), 0, ""),
    ] {
        let mut tool = Command::new(env!("CARGO_BIN_EXE_breg-mcp"));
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
            assert!(facts.contains("product: breg-mcp"), "{facts}");
            assert!(
                facts.contains("issuer: https://login.example.test"),
                "{facts}"
            );
            assert!(facts.contains("address-correction:self"), "{facts}");
            assert!(!facts.contains("partner.example"), "{facts}");
        } else {
            assert!(stderr.contains(diagnostic), "{stderr}");
            assert!(!output.exists());
        }
    }
}
