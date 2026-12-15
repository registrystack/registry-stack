//! Process-level conformance for the shared ctl convention: under
//! `--format json` every command writes one report on standard output, opening
//! with `ok`, `command`, and `status`; `ok` is true exactly when the process
//! exits 0; the exit code is one of the four classes; every key is camelCase;
//! and nothing is written to standard error.

#![cfg(unix)]

use std::{fs, path::Path, process::Output};

use serde_json::Value;

#[path = "support/ctl_report.rs"]
mod ctl_report;
#[path = "support/executable.rs"]
mod executable;

use ctl_report::{evidencectl, DOMAIN_REFUSAL, OPERATIONAL_FAILURE, SUCCESS, USAGE};

/// A stub `evidence` binary that answers the version handshake with this
/// build's version and accepts every delegated check, so the envelope is
/// proved without depending on an installed runtime.
fn stub_evidence(dir: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join("evidence");
    let script = format!(
        r#"#!/bin/sh
if [ "${{1:-}}" = "--version" ]; then
  printf 'evidence %s\n' "{version}"
  exit 0
fi
for arg in "$@"; do
  if [ "$arg" = "bundle-check" ]; then
    printf '{{"packageDigest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","requirements":[{{"id":"urn:example:stub:record-active","configurationRevision":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}]}}\n'
    exit 0
  fi
done
if [ "${{1:-}}" = "render-discovery-description" ]; then
  printf '{{}}\n'
fi
exit 0
"#,
        version = registry_platform_buildinfo::DISPLAY_VERSION
    );
    fs::write(&path, script).expect("write stub evidence");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod stub");
    executable::wait_until_executable(&path);
    path
}

/// Assert the envelope contract on one run and return its report.
fn conforming(output: &Output, command: &str, exit: i32, status: &str) -> Value {
    let report = ctl_report::assert_envelope(output, command, exit, status);
    if exit != SUCCESS {
        for diagnostic in report["diagnostics"]
            .as_array()
            .expect("refusal diagnostics checked by assert_envelope")
        {
            assert!(
                diagnostic.get("artifact").is_some(),
                "{command}: no artifact"
            );
        }
    }
    report
}

fn scaffold(root: &Path) -> std::path::PathBuf {
    let project = root.join("project");
    let output = evidencectl()
        .args(["--format", "json", "init"])
        .arg(&project)
        .args(["--transport", "sqlite-extract", "--profile", "local"])
        .output()
        .expect("run init");
    let report = conforming(&output, "init", SUCCESS, "complete");
    assert_eq!(report["outcome"], "created");
    project
}

#[test]
fn usage_errors_use_the_envelope_and_exit_two() {
    let output = evidencectl()
        .args(["--format", "json", "check"])
        .output()
        .expect("run check");
    let report = conforming(&output, "usage", USAGE, "usage-error");
    assert_eq!(report["diagnostics"][0]["code"], "evidencectl.usage");

    let output = evidencectl()
        .args(["--format", "json", "status"])
        .output()
        .expect("run status without --runtime-config");
    let report = conforming(&output, "usage", USAGE, "usage-error");
    assert_eq!(report["diagnostics"][0]["code"], "evidencectl.usage");

    let output = evidencectl()
        .args(["--format", "json", "target", "new", "target", "--local"])
        .output()
        .expect("run target new");
    let report = conforming(&output, "target new", USAGE, "usage-error");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "evidencectl.format.unsupported"
    );
}

#[test]
fn init_check_and_explain_share_the_envelope() {
    let workspace = tempfile::tempdir().expect("workspace");
    let project = scaffold(workspace.path());
    let evidence = stub_evidence(workspace.path());

    let output = evidencectl()
        .env("EVIDENCE_BIN", &evidence)
        .args(["--format", "json", "check"])
        .arg(&project)
        .output()
        .expect("run check");
    let passing = conforming(&output, "check", SUCCESS, "complete");

    let output = evidencectl()
        .env("EVIDENCE_BIN", &evidence)
        .args(["--format", "json", "explain"])
        .arg(&project)
        .output()
        .expect("run explain");
    let explained = conforming(&output, "explain", SUCCESS, "complete");

    let question = project.join("evidence.yaml");
    let text = fs::read_to_string(&question).expect("question text");
    fs::write(
        &question,
        text.replacen("purpose:", "purpose: [unclosed", 1),
    )
    .expect("corrupt");

    for (command, passing) in [("check", &passing), ("explain", &explained)] {
        let output = evidencectl()
            .env("EVIDENCE_BIN", &evidence)
            .args(["--format", "json", command])
            .arg(&project)
            .output()
            .expect("run refused command");
        let refused = conforming(&output, command, DOMAIN_REFUSAL, "domain-refusal");
        assert_eq!(refused["outcome"], "refused", "{command}");
        let mut expected_refused_keys = ctl_report::object_keys(passing);
        assert!(
            expected_refused_keys.insert("outcome"),
            "{command} successful report unexpectedly carried an outcome"
        );
        assert_eq!(
            ctl_report::object_keys(&refused),
            expected_refused_keys,
            "{command} key sets diverge"
        );
    }
}

#[test]
fn key_and_access_commands_share_the_envelope() {
    let workspace = tempfile::tempdir().expect("workspace");
    let keys = workspace.path().join("keys");
    let output = evidencectl()
        .args(["--format", "json", "keygen", "signing", "--output-dir"])
        .arg(&keys)
        .output()
        .expect("run keygen");
    let report = conforming(&output, "keygen signing", SUCCESS, "complete");
    let public = report["files"]
        .as_array()
        .expect("keygen names its files")
        .iter()
        .filter_map(Value::as_str)
        .find(|file| file.ends_with("public.jwk.json"))
        .expect("keygen names its public JWK")
        .to_owned();

    let output = evidencectl()
        .args(["--format", "json", "jwks", "--output"])
        .arg(workspace.path().join("jwks.json"))
        .arg(&public)
        .output()
        .expect("run jwks");
    conforming(&output, "jwks", SUCCESS, "complete");

    let project = scaffold(workspace.path());
    let output = evidencectl()
        .current_dir(&project)
        .args(["--format", "json", "access", "profile", "list"])
        .output()
        .expect("run access policy list");
    conforming(&output, "access profile list", SUCCESS, "complete");
}

#[test]
fn refusals_name_the_command_that_refused() {
    let workspace = tempfile::tempdir().expect("workspace");
    let missing = workspace.path().join("missing");

    let output = evidencectl()
        .args(["--format", "json", "artifact", "inspect"])
        .arg(&missing)
        .output()
        .expect("run artifact inspect");
    conforming(
        &output,
        "artifact inspect",
        DOMAIN_REFUSAL,
        "domain-refusal",
    );

    let output = evidencectl()
        .args(["--format", "json", "target", "explain"])
        .arg(&missing)
        .arg(&missing)
        .output()
        .expect("run target explain");
    // A target file that cannot be read is an unavailable file, not a
    // refused one.
    conforming(
        &output,
        "target explain",
        OPERATIONAL_FAILURE,
        "operational-failure",
    );

    let output = evidencectl()
        .args(["--format", "json", "jwks", "--output"])
        .arg(workspace.path().join("jwks.json"))
        .arg(&missing)
        .output()
        .expect("run jwks");
    conforming(&output, "jwks", OPERATIONAL_FAILURE, "operational-failure");
}

#[test]
fn the_retired_project_flag_is_refused() {
    const CANARY: &str = "retired-project-canary";
    const SELECTOR_CANARY: &str = "person-canary-123";
    let workspace = tempfile::tempdir().expect("workspace");
    let root = workspace.path().join(CANARY);
    fs::create_dir_all(&root).expect("canary root");
    let project = scaffold(&root);
    let runtime = root.join("runtime.yaml");
    let profile = root.join("client.json");
    let export = root.join("export");
    let target = root.join("target");
    let (runtime, profile, export, target_str) = (
        runtime.to_str().expect("runtime path"),
        profile.to_str().expect("profile path"),
        export.to_str().expect("export path"),
        target.to_str().expect("target path"),
    );
    let evidence_url = format!("http://{}:1", std::net::Ipv4Addr::LOCALHOST);

    let cases: &[(&str, &[&str])] = &[
        ("tooling editor", &["tooling", "editor"]),
        ("access profile list", &["access", "profile", "list"]),
        (
            "request prepare (definition)",
            &[
                "request",
                "prepare",
                "--definition",
                "adult-status",
                "--purpose",
                "age-check",
                "--subject",
                "person_id=person-canary-123",
                "--name",
                "req",
                "--evidence-url",
                &evidence_url,
                "--header",
                "@headers",
                "--runtime-config",
                runtime,
            ],
        ),
        (
            "request prepare (profile)",
            &[
                "request",
                "prepare",
                "--profile",
                profile,
                "--requirement",
                "urn:example:requirement",
                "--name",
                "req",
            ],
        ),
        ("source diff", &["source", "diff", "--export", export]),
        ("source import", &["source", "import", "--export", export]),
        ("source update", &["source", "update", "--export", export]),
        (
            "target new (--local)",
            &["target", "new", target_str, "--local"],
        ),
        ("doctor", &["doctor", "--runtime-config", runtime]),
    ];

    for &(case, prefix) in cases {
        let output = evidencectl()
            .args(["--format", "json"])
            .args(prefix)
            .arg("--project")
            .arg(&project)
            .output()
            .expect("run evidencectl");
        let report = conforming(&output, "usage", USAGE, "usage-error");
        assert_eq!(
            report["diagnostics"][0]["code"], "evidencectl.usage",
            "{case}: expected parser usage refusal"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains(CANARY) && !stdout.contains(SELECTOR_CANARY),
            "{case}: usage refusal echoed input value"
        );
    }
    assert!(
        !target.exists(),
        "refused target new invocation must not create target directory"
    );
}

#[test]
fn check_deny_warnings_is_standard_for_project_and_file_checks() {
    let workspace = tempfile::tempdir().expect("workspace");
    let project = scaffold(workspace.path());
    let output = evidencectl()
        .args(["--format", "json", "check"])
        .arg(&project)
        .arg("--deny-warnings")
        .output()
        .expect("run project check");
    conforming(&output, "check", SUCCESS, "complete");

    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/examples/client-profile/client-profile.json");
    let output = evidencectl()
        .args(["--format", "json", "check", "--deny-warnings", "--file"])
        .arg(&file)
        .output()
        .expect("run file check");
    conforming(&output, "check", SUCCESS, "complete");
}

#[test]
fn an_undeliverable_report_exits_operational() {
    let workspace = tempfile::tempdir().expect("workspace");
    let keys = workspace.path().join("keys");
    // A pipe whose reader is already gone refuses every write, as a
    // consumer that went away would.
    let (reader, stdout) = std::io::pipe().expect("stdout pipe");
    drop(reader);
    let output = evidencectl()
        .args(["--format", "json", "keygen", "signing", "--output-dir"])
        .arg(&keys)
        .stdout(stdout)
        .output()
        .expect("run keygen");
    assert_eq!(
        output.status.code(),
        Some(OPERATIONAL_FAILURE),
        "stderr {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("could not write the JSON report"),
        "the only channel left names the failure: {stderr}"
    );
}

#[test]
fn undeliverable_json_help_exits_operational() {
    let (reader, stdout) = std::io::pipe().expect("stdout pipe");
    drop(reader);
    let output = evidencectl()
        .args(["--format", "json", "--help"])
        .stdout(stdout)
        .output()
        .expect("run help");
    assert_eq!(
        output.status.code(),
        Some(OPERATIONAL_FAILURE),
        "stderr {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("could not write the JSON report"));
}
