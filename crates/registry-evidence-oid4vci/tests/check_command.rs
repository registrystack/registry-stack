//! `evidence-oid4vci check` as an operator runs it (CFG-CHECK-1): the
//! committed example passes, every refusal is reported in the shared
//! diagnostic shape, and the exit status tells a refused file from one that
//! could not be read.

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

/// The committed minimal deployment the platform registry names.
fn example() -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/examples/oid4vci-runtime/runtime.yaml"),
    )
    .expect("the committed example is readable")
}

fn canonical_tempdir() -> tempfile::TempDir {
    // The reader refuses a path through a symbolic link, and the system
    // temporary directory is one on some hosts.
    let base = std::env::temp_dir()
        .canonicalize()
        .expect("the temporary directory resolves");
    tempfile::tempdir_in(base).expect("a temporary directory")
}

fn write(text: &str) -> (tempfile::TempDir, PathBuf) {
    let root = canonical_tempdir();
    let path = root.path().join("runtime.yaml");
    std::fs::write(&path, text).expect("the runtime file is written");
    (root, path)
}

fn check(path: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
        .arg("check")
        .arg("--runtime-config")
        .arg(path)
        .args(extra)
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("EVIDENCE_OID4VCI_CONFIG")
        .env_remove("EVIDENCE_OID4VCI_RUNTIME_CONFIG")
        .output()
        .expect("the binary runs")
}

fn json(output: &Output) -> Value {
    let document: Value = serde_json::from_slice(&output.stdout)
        .expect("check --format json prints one JSON document");
    assert_eq!(
        document["apiVersion"],
        "id.registrystack.org/formats/evidence/ctl-report/v1alpha1"
    );
    assert_eq!(document["kind"], "EvidenceCtlReport");
    document
}

fn codes(document: &Value) -> Vec<String> {
    document["diagnostics"]
        .as_array()
        .expect("a diagnostics list")
        .iter()
        .map(|diagnostic| diagnostic["code"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn the_committed_example_passes_in_both_formats() {
    let (_root, path) = write(&example());

    let output = check(&path, &["--format", "json"]);
    assert_eq!(output.status.code(), Some(0));
    let document = json(&output);
    assert_eq!(document["ok"], true);
    assert_eq!(document["command"], "check");
    assert_eq!(document["status"], "complete");
    assert_eq!(document["filesChecked"], 1);
    assert_eq!(document["diagnostics"], serde_json::json!([]));

    let output = check(&path, &[]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "0 errors, 0 warnings in 1 file\n"
    );
}

#[test]
fn production_check_lists_the_loopback_offer_token_issuer() {
    let text = example().replace(
        "issuer: https://mint.example.org",
        "issuer: http://127.0.0.1:8082",
    );
    let (_root, path) = write(&text);
    let output = check(
        &path,
        &[
            "--format",
            "json",
            "--posture",
            "production",
            "--deny-warnings",
        ],
    );
    assert_eq!(output.status.code(), Some(0));
    let report = json(&output);
    let settings = report["explicitProductionSettings"].as_array().unwrap();
    assert_eq!(settings.len(), 1);
    assert_eq!(
        settings[0]["code"],
        "platform.posture.issuer-loopback-plaintext"
    );
    assert_eq!(settings[0]["pointer"], "/offers/issuers/primary/issuer");
}

#[test]
fn supervised_validation_listing_does_not_fail_deny_warnings() {
    let text = example().replace(
        "credentialIssuer: https://wallet.example.org",
        "credentialIssuer: http://127.0.0.1:8090\nvalidationMode: supervised-local-development",
    );
    let (_root, path) = write(&text);
    let output = check(
        &path,
        &[
            "--posture",
            "development",
            "--deny-warnings",
            "--format",
            "json",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(codes(&json(&output))
        .iter()
        .any(|code| code == "evidence.posture.supervised-validation"));
}

#[test]
fn audit_retention_and_rotation_are_refused_at_their_own_member() {
    let retention = "  retentionDays: 90\n";
    assert_eq!(example().matches(retention).count(), 1);
    for (members, code, pointer) in [
        ("", "evidence.oid4vci.invalid-audit", "/audit/retentionDays"),
        (
            "  retentionDays: 0\n",
            "config.out-of-range",
            "/audit/retentionDays",
        ),
        (
            "  retentionDays: 36501\n",
            "config.out-of-range",
            "/audit/retentionDays",
        ),
        (
            "  retentionDays: 90\n  rotateBytes: 1048575\n",
            "config.out-of-range",
            "/audit/rotateBytes",
        ),
        (
            "  retentionDays: 90\n  rotateBytes: 4294967296\n",
            "config.out-of-range",
            "/audit/rotateBytes",
        ),
    ] {
        let (_root, path) = write(&example().replace(retention, members));
        let output = check(&path, &["--format", "json"]);
        assert_eq!(output.status.code(), Some(1), "{members}");
        let report = json(&output);
        let findings = report["diagnostics"].as_array().unwrap();
        let finding = findings
            .iter()
            .find(|finding| finding["severity"] == "error")
            .expect("audit refusal");
        assert_eq!(finding["code"], code, "{members}");
        assert_eq!(finding["path"], pointer, "{members}");
        if members.is_empty() {
            assert!(finding["suggestedAction"]
                .as_str()
                .unwrap()
                .contains("Add audit.retentionDays"));
        }
    }
    for members in [
        "  retentionDays: 1\n",
        "  retentionDays: 36500\n  rotateBytes: 1048576\n",
        "  retentionDays: 90\n  rotateBytes: 4294967295\n",
    ] {
        let (_root, path) = write(&example().replace(retention, members));
        let output = check(&path, &["--format", "json"]);
        assert!(output.status.success(), "{members}");
    }
}

#[test]
fn a_refused_file_exits_one_with_positioned_diagnostics_that_repeat_no_value() {
    let text = example()
        .replace(
            "  privateKeyRef: secret:file/delivery-client.jwk.json",
            "  privateKeyFile: /run/secrets/planted-marker.jwk",
        )
        .replace(
            "  clientId: evidence-oid4vci",
            "  clientId: \"planted marker\"",
        );
    let (_root, path) = write(&text);

    let output = check(&path, &["--format", "json"]);
    assert_eq!(output.status.code(), Some(1));
    let document = json(&output);
    assert_eq!(document["ok"], false);
    assert_eq!(document["status"], "domain-refusal");
    assert_eq!(document["filesChecked"], 1);
    let codes = codes(&document);
    assert!(
        codes.iter().any(|code| code == "config.removed-key"),
        "{codes:?}"
    );
    let removed = document["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "config.removed-key")
        .unwrap();
    assert_eq!(removed["path"], "/tokenClient/privateKeyFile");
    assert_eq!(removed["source"]["line"], 25);
    assert_eq!(removed["source"]["column"], 3);
    assert!(removed["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("tokenClient.privateKeyRef"));

    let output = check(&path, &[]);
    assert_eq!(output.status.code(), Some(1));
    let human = String::from_utf8(output.stderr).unwrap();
    assert!(human.contains("error[config.removed-key]"), "{human}");
    let machine = String::from_utf8(check(&path, &["--format", "json"]).stdout).unwrap();
    for stream in [&human, &machine] {
        assert!(
            !stream.contains("planted"),
            "a value was repeated: {stream}"
        );
    }
}

#[test]
fn a_file_that_cannot_be_read_exits_three() {
    let root = canonical_tempdir();
    let output = check(&root.path().join("absent.yaml"), &["--format", "json"]);
    assert_eq!(output.status.code(), Some(3));
    let document = json(&output);
    assert_eq!(document["ok"], false);
    assert_eq!(document["status"], "operational-failure");
    assert_eq!(document["filesChecked"], 0);
    assert_eq!(codes(&document), ["platform.runtime-config.unavailable"]);
}

#[test]
fn an_invalid_command_line_exits_two() {
    let output = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
        .args(["check", "--format", "yaml"])
        .env_remove("EVIDENCE_OID4VCI_CONFIG")
        .env_remove("EVIDENCE_OID4VCI_RUNTIME_CONFIG")
        .output()
        .expect("the binary runs");
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn a_warning_passes_unless_warnings_are_denied() {
    let text = example().replace(
        "  allowedClients: [adopter-front-end]",
        "  allowedClients: [\"*\"]",
    );
    let (_root, path) = write(&text);

    let output = check(&path, &["--format", "json"]);
    assert_eq!(output.status.code(), Some(0));
    let document = json(&output);
    assert_eq!(document["ok"], true);
    assert_eq!(codes(&document), ["evidence.oid4vci.wildcard-spelled-item"]);
    assert_eq!(document["diagnostics"][0]["severity"], "warning");

    let output = check(&path, &["--format", "json", "--deny-warnings"]);
    assert_eq!(output.status.code(), Some(1));
    let document = json(&output);
    assert_eq!(document["ok"], false);
    assert_eq!(document["status"], "domain-refusal");
}

#[test]
fn the_check_reads_no_secret_material() {
    // The example names a file secret under a root that does not exist on
    // this host; the check passes because it never resolves the reference.
    let (_root, path) = write(&example());
    assert!(!Path::new("/run/secrets/evidence-oid4vci/delivery-client.jwk.json").exists());
    let output = check(&path, &["--format", "json"]);
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn only_the_runtime_config_environment_variable_selects_the_file() {
    let (_root, path) = write(&example());
    let output = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
        .args(["check", "--format", "json"])
        .env_remove("EVIDENCE_OID4VCI_CONFIG")
        .env_remove("EVIDENCE_OID4VCI_RUNTIME_CONFIG")
        .env("EVIDENCE_OID4VCI_RUNTIME_CONFIG", &path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(json(&output)["ok"], true);
    let output = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
        .arg("check")
        .env_remove("EVIDENCE_OID4VCI_RUNTIME_CONFIG")
        .env("EVIDENCE_OID4VCI_CONFIG", &path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn writable_secret_root_passes_offline_check_and_is_refused_by_serve_and_inspect() {
    use std::{fs, os::unix::fs::PermissionsExt as _};

    let root = canonical_tempdir();
    let secrets = root.path().join("synthetic-private-root");
    fs::create_dir(&secrets).expect("create the secret root");
    fs::set_permissions(&secrets, fs::Permissions::from_mode(0o770)).expect("set root mode");
    let example = example();
    let text = example.replace(
        "root: /run/secrets/evidence-oid4vci",
        &format!("root: {}", secrets.display()),
    );
    assert_ne!(text, example);
    let path = root.path().join("runtime.yaml");
    fs::write(&path, text).expect("write runtime configuration");
    assert!(check(&path, &[]).status.success());

    for entry in ["serve", "inspect"] {
        let output = Command::new(env!("CARGO_BIN_EXE_evidence-oid4vci"))
            .arg(entry)
            .arg("--runtime-config")
            .arg(&path)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .expect("run the adapter");
        assert_eq!(output.status.code(), Some(1), "{entry}");
        let diagnostics = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            diagnostics.contains("/secretProviders/file/root"),
            "{entry}: {diagnostics}"
        );
        assert!(
            diagnostics.contains("group and other write"),
            "{entry}: {diagnostics}"
        );
        assert!(
            !diagnostics.contains("synthetic-private-root"),
            "{entry}: {diagnostics}"
        );
    }
}

#[test]
fn compose_native_secret_mounts_are_refused_under_the_version_1_key_rule() {
    let text = example().replace(
        "    root: /run/secrets/evidence-oid4vci\n",
        "    root: /run/secrets/evidence-oid4vci\n    mountPolicy: compose-native\n",
    );
    assert_ne!(text, example(), "the member is written");
    let (_root, path) = write(&text);

    let output = check(&path, &["--format", "json"]);
    assert_eq!(output.status.code(), Some(1));
    let document = json(&output);
    assert!(
        document["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |diagnostic| diagnostic["code"] == "evidence.oid4vci.secret-providers"
                    && diagnostic["path"] == "/secretProviders/file/mountPolicy"
            ),
        "{document}"
    );
}
