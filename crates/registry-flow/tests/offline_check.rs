// SPDX-License-Identifier: Apache-2.0
use std::{path::Path, process::Command};

fn check(path: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_flow-runtime"));
    command
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("FLOW_PACKAGE_PATH")
        .args(["--posture", "development", "--runtime"])
        .arg(path)
        .arg("check");
    command
}

#[test]
fn runtime_check_reads_only_the_requested_file_and_locates_refusals() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory
        .path()
        .canonicalize()
        .unwrap()
        .join("runtime.yaml");
    let example = include_str!("../../../products/flow/examples/runtime/runtime.yaml");
    std::fs::write(&file, example).unwrap();
    let output = check(&file).args(["--format", "json"]).output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "complete");
    assert_eq!(report["kind"], "FlowReport");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert!(diagnostics
        .iter()
        .all(|d| d["severity"] == "warning" && d["code"].as_str().unwrap().contains(".posture.")));
    let strict = check(&file).arg("--deny-warnings").output().unwrap();
    assert_eq!(
        strict.status.code(),
        Some(i32::from(!diagnostics.is_empty()))
    );

    let substituted = check(&file)
        .args(["--format", "json", "--environment"])
        .output()
        .unwrap();
    assert_eq!(substituted.status.code(), Some(1));
    let refused: serde_json::Value = serde_json::from_slice(&substituted.stdout).unwrap();
    assert!(refused["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == "config.substitution" && d["path"] == "/package/root"));

    std::fs::write(&file, format!("{example}\nextraKey: PRIVATE_MARKER\n")).unwrap();
    let output = check(&file).args(["--format", "json"]).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "domain-refusal");
    assert!(!report.to_string().contains("PRIVATE_MARKER"));
    let errors = report["diagnostics"].as_array().unwrap();
    assert!(errors.iter().any(|d| d["code"] == "config.unknown-key"
        && d["path"] == "/extraKey"
        && d["source"]["file"] == file.to_str().unwrap()));
    let human = check(&file).output().unwrap();
    assert_eq!(human.status.code(), Some(1));
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(text.contains("error[config.unknown-key]"));
    assert!(text.contains("1 error, "));
    assert!(!text.contains("PRIVATE_MARKER"));
}

/// Each change startup refuses, as the check must report it.
#[test]
fn runtime_check_refuses_what_startup_refuses() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let file = root.join("runtime.yaml");
    let example = include_str!("../../../products/flow/examples/runtime/runtime.yaml");
    let filled: String = example
        .lines()
        .map(|line| match line.split_once("\"${") {
            Some((before, rest)) if rest.starts_with("FLOW_APPROVED_DIGEST") => {
                format!("{before}\"sha256:{}\"\n", "0".repeat(64))
            }
            Some((before, _)) => format!("{before}{}\n", root.join("absent").display()),
            None => format!("{line}\n"),
        })
        .collect();
    let codes = |text: &str| {
        std::fs::write(&file, text).unwrap();
        let output = check(&file).args(["--format", "json"]).output().unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let found: Vec<(String, String)> = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["severity"] == "error")
            .map(|finding| {
                assert!(finding["source"]["line"].is_u64(), "{finding}");
                (
                    finding["path"].as_str().unwrap().to_owned(),
                    finding["code"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            output.status.code(),
            Some(i32::from(!found.is_empty())),
            "{report}"
        );
        found
    };
    assert_eq!(codes(&filled), []);
    let digest = format!("  expectedDigest: \"sha256:{}\"\n", "0".repeat(64));
    for (from, to, pointer, code) in [
        (
            "runtimeUrlRef: secret:env/",
            "runtimeUrlRef: secret:other/",
            "/database/runtimeUrlRef",
            "invalid-secret-reference",
        ),
        (
            "migrationUrlRef: secret:env/FLOW_MIGRATION_URL",
            "migrationUrlRef: secret:file/migration-url",
            "/database/migrationUrlRef",
            "secret-provider-disabled",
        ),
        (
            "transport: loopback-plaintext",
            "transport: private-network-plaintext",
            "/database/transport",
            "database-transport",
        ),
        (
            "transport: loopback-plaintext",
            "transport: loopback-plaintext\n  caBundleRef: secret:env/CA",
            "/database/caBundleRef",
            "unused-ca-bundle",
        ),
        (&digest, "", "/package", "package-not-pinned"),
        ("service: /", "service: ", "/service", "relative-path"),
        ("auditFile: /", "auditFile: ", "/auditFile", "relative-path"),
        (
            "bind: \"127.0.0.1:",
            "bind: \"10.0.0.1:",
            "/listener/bind",
            "listener-not-loopback",
        ),
        (
            "type: static",
            "type: test-issuer",
            "/authentication/jwksSource/type",
            "key-source-not-static",
        ),
        (
            "documentRef: secret:env/FLOW_JWKS",
            "documentRef: secret:file/jwks.json",
            "/authentication/jwksSource/documentRef",
            "secret-provider-disabled",
        ),
        (
            "maximumDelaySeconds: 30",
            "maximumDelaySeconds: 1",
            "/maximumDelaySeconds",
            "delay-within-sweep",
        ),
    ] {
        assert_eq!(filled.matches(from).count(), 1, "{from}");
        assert_eq!(
            codes(&filled.replace(from, to)),
            [(pointer.to_owned(), format!("flow.runtime.{code}"))],
            "{to}"
        );
    }
    let clients = filled.find("clients:\n").unwrap();
    let audit = filled.find("audit:\n").unwrap();
    let with_clients =
        |clients_block: &str| format!("{}{clients_block}{}", &filled[..clients], &filled[audit..]);
    let none = with_clients("clients: {}\n");
    let unscoped = with_clients("clients:\n  counter:\n    role: counter-intake\n    scopes: {}\n");
    assert_eq!(
        codes(&none),
        [("/clients".to_owned(), "flow.runtime.no-client".to_owned())]
    );
    assert_eq!(
        codes(&unscoped),
        [(
            "/clients/counter/scopes".to_owned(),
            "flow.runtime.no-scope".to_owned()
        )]
    );

    // Startup applies the same rules, and before it opens the service file,
    // which is absent here and answers with another code.
    for (text, code) in [
        (filled.clone(), "flow.request.invalid"),
        (unscoped, "flow.access.denied"),
        (
            filled.replace("type: static", "type: test-issuer"),
            "flow.deployment.incompatible",
        ),
        (
            filled.replace(
                "transport: loopback-plaintext",
                "transport: private-network-plaintext",
            ),
            "flow.deployment.incompatible",
        ),
    ] {
        std::fs::write(&file, text).unwrap();
        let started = Command::new(env!("CARGO_BIN_EXE_flow-runtime"))
            .args(["--posture", "development", "--runtime"])
            .arg(&file)
            .arg("capabilities")
            .output()
            .unwrap();
        assert_eq!(started.status.code(), Some(1));
        let answer: serde_json::Value = serde_json::from_slice(&started.stderr).unwrap();
        assert_eq!(answer["code"], code);
    }
}
