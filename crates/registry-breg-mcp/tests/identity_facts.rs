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
        let result = Command::new(env!("CARGO_BIN_EXE_breg-mcp"))
            .current_dir(work.path())
            .args(["generate", "identity-facts", "--runtime-config", path])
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

#[test]
fn authoring_checks_the_literal_runtime_path_before_writing_facts() {
    let work = tempfile::tempdir().unwrap();
    let nested = work.path().join("nested");
    fs::create_dir(&nested).unwrap();
    fs::write(nested.join("runtime.yaml"), EXAMPLE).unwrap();
    std::os::unix::fs::symlink("runtime.yaml", nested.join("link.yaml")).unwrap();
    let output = work.path().join("facts.yaml");
    for (path, exit, code) in [
        ("./runtime.yaml", 1, "platform.runtime-config.path"),
        ("../nested/runtime.yaml", 1, "platform.runtime-config.path"),
        ("link.yaml", 1, "platform.runtime-config.unsafe-file"),
        ("runtime.yaml", 0, ""),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_breg-mcp"))
            .current_dir(&nested)
            .args(["generate", "identity-facts", "--runtime-config", path])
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
        if exit != 0 {
            assert!(stderr.contains(code), "{stderr}");
        }
        assert_eq!(output.exists(), exit == 0);
    }
}

#[test]
fn every_gateway_help_synopsis_requires_the_runtime_config() {
    for command in [
        &[][..],
        &["check"],
        &["generate"],
        &["generate", "identity-facts"],
        &["serve"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_breg-mcp"))
            .args(command)
            .arg("--help")
            .output()
            .unwrap();
        assert!(result.status.success());
        let help = String::from_utf8(result.stdout).unwrap();
        let usage = help
            .lines()
            .find(|line| line.starts_with("Usage: "))
            .unwrap();
        assert!(usage.contains("--runtime-config <FILE>"), "{help}");
    }
}
