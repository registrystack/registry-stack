// SPDX-License-Identifier: Apache-2.0

use std::{fs, process::Command};

const EXAMPLE: &str =
    include_str!("../../../products/platform/examples/mcp-runtime/runtime.example.yaml");
const ENTRY: &str = "    main:\n      issuer: https://login.example.invalid\n      audience: https://citizen-assistant.example.invalid/mcp\n      jwksSource:\n        type: static\n        documentRef: secret:env/MCP_JWKS\n      # Enable only for an explicitly isolated local fixture, never to bypass TLS.\n      allowInsecureHttp: false\n      algorithms: [EdDSA]\n      allowedClients: [chat-host]\n      scopeClaim: scope\n";

#[test]
fn selects_one_issuer_and_refuses_ambiguous_or_unknown_ids() {
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("runtime.yaml");
    let output = work.path().join("facts.yaml");
    let second = ENTRY
        .replacen("    main:", "    partner:", 1)
        .replace("https://login.example.invalid", "https://partner.example")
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
        let mut tool = Command::new(env!("CARGO_BIN_EXE_registry-mcp"));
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
            assert!(facts.contains("product: mcp"), "{facts}");
            assert!(
                facts.contains("issuer: https://login.example.invalid"),
                "{facts}"
            );
            assert!(facts.contains("citizen:self"), "{facts}");
            assert!(!facts.contains("partner.example"), "{facts}");
        } else {
            assert!(stderr.contains(diagnostic), "{stderr}");
            assert!(!output.exists());
        }
    }
}

#[test]
fn custom_scopes_and_uniform_actor_kinds_are_represented() {
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("runtime.yaml");
    for (index, actor_config) in [
        "allowedClients: [chat-host]\n      actorKind: human",
        "allowedClients: [chat-host, other-host]\n      clientActorKinds: {chat-host: human, other-host: human}",
    ].into_iter().enumerate() {
        fs::write(&config, EXAMPLE
            .replace("allowedClients: [chat-host]", actor_config)
            .replace("scopeClaim: scope", "scopeClaim: chat_scopes")).unwrap();
        let output = work.path().join(format!("facts-{index}.yaml"));
        let result = Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
            .args(["generate", "identity-facts", "--runtime-config"])
            .arg(&config)
            .arg("--output")
            .arg(&output)
            .output()
            .unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        let facts = fs::read_to_string(output).unwrap();
        assert!(facts.contains("chat_scopes: string-array"), "{facts}");
        assert!(facts.contains("registry_actor_kind: string"), "{facts}");
        assert!(facts.contains("selectedBy:") && facts.contains("chat_scopes:\n"), "{facts}");
        assert_eq!(facts.matches("- citizen:self").count(), 2, "{facts}");
        assert!(facts.contains("actorKind: human"), "{facts}");
        assert!(!facts.contains("exchange:"), "{facts}");
    }
}

#[test]
fn an_unstatable_scope_claim_or_actor_kind_map_creates_no_facts() {
    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("runtime.yaml");
    let output = work.path().join("facts.yaml");
    for (from, to, member) in [
        ("scopeClaim: scope", "scopeClaim: bad-claim", "scopeClaim"),
        ("allowedClients: [chat-host]", "allowedClients: [chat-host, other-host]\n      clientActorKinds: {chat-host: human, other-host: agent}", "clientActorKinds"),
        ("allowedClients: [chat-host]", "allowedClients: [chat-host, other-host]\n      clientActorKinds: {chat-host: human}", "clientActorKinds"),
    ] {
        fs::write(&config, EXAMPLE.replace(from, to)).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
            .args(["generate", "identity-facts", "--runtime-config"])
            .arg(&config)
            .arg("--output")
            .arg(&output)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("identity.facts.unstatable") && stderr.contains(member), "{stderr}");
        assert!(!output.exists());
    }
}
