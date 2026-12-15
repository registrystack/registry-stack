// SPDX-License-Identifier: Apache-2.0
//! Offline contract tests for `bregctl history erase`. They prove that the
//! command previews by default, accepts optional `--apply`, refuses the retired
//! `--acknowledge-irreversible` flag as a usage error, and refuses unsafe or
//! invalid inputs before reading runtime configuration or opening any database
//! connection in both modes.

use super::*;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;

struct EraseFixture {
    root: PathBuf,
}

impl EraseFixture {
    fn create() -> Self {
        let root = std::env::current_dir()
            .expect("current directory is available")
            .join(format!(
                "bregctl-history-erase-{}-{}",
                std::process::id(),
                TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&root).expect("test directory is created");
        Self { root }
    }

    fn write_request(&self, name: &str, body: &str, mode: u32) -> PathBuf {
        let path = self.root.join(name);
        fs::write(&path, body).expect("request file is written");
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))
            .expect("request permissions are set");
        let _ = mode;
        path
    }

    fn runtime_config(&self) -> PathBuf {
        self.root.join("runtime.yaml")
    }
}

impl Drop for EraseFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

const REQUEST: &str = r#"{"recordType":"membership-record","recordId":"00000000-0000-4000-8000-000000000001","eraseThroughRevision":2,"operatorReference":"ops-ticket-1","reason":"approved-retention-request"}"#;
const RECORD_ID_VALUE: &str = "00000000-0000-4000-8000-000000000001";

fn assert_value_free(text: &str, forbidden: &[&str]) {
    for value in forbidden {
        assert!(
            !text.contains(value),
            "refusal output leaked a caller value"
        );
    }
}

fn assert_erase_refusal(
    runtime_config: &Path,
    request_file: &Path,
    apply: bool,
    expected: (&str, &str, &str, &str),
    forbidden: &[&str],
) {
    let (code, field, artifact, action) = expected;
    let mut arguments = vec![
        "--format",
        "json",
        "history",
        "erase",
        "--runtime-config",
        path(runtime_config),
        "--request-file",
        path(request_file),
    ];
    if apply {
        arguments.push("--apply");
    }
    let output = bregctl(&arguments);
    assert_eq!(
        output.status.code(),
        Some(1),
        "history erase input validation exits with domain refusal"
    );
    assert!(
        output.stderr.is_empty(),
        "JSON history erase refusal writes nothing to stderr"
    );
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    assert_value_free(stdout, forbidden);
    let report = json_stdout(&output);
    assert_eq!(report["ok"], false);
    assert_eq!(report["command"], "history erase");
    assert_eq!(
        report["diagnostics"]
            .as_array()
            .expect("diagnostics array")
            .len(),
        1
    );
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], code);
    assert_eq!(diagnostic["path"], field);
    assert_tool_diagnostic(diagnostic, artifact, action);
}

#[test]
fn history_erase_help_documents_optional_apply_without_acknowledgement() {
    let output = bregctl(&["history", "erase", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let help = String::from_utf8(output.stdout).expect("help is UTF-8");
    for option in [
        "--runtime-config <ABSOLUTE_FILE>",
        "--posture <POSTURE>",
        "--request-file <ABSOLUTE_FILE>",
        "--apply",
    ] {
        assert!(help.contains(option));
    }
    assert!(!help.contains("--acknowledge-irreversible"));
}

#[test]
fn history_erase_refuses_retired_acknowledge_irreversible_flag_as_usage_error() {
    let fixture = EraseFixture::create();
    let request = fixture.write_request("request.json", REQUEST, 0o600);
    let runtime = fixture.runtime_config();
    let runtime_str = path(&runtime);
    let request_str = path(&request);
    let forbidden = [
        runtime_str,
        request_str,
        RECORD_ID_VALUE,
        "ops-ticket-1",
        "approved-retention-request",
    ];
    let base = [
        "history",
        "erase",
        "--runtime-config",
        runtime_str,
        "--request-file",
        request_str,
        "--acknowledge-irreversible",
    ];

    let human = bregctl(&base);
    assert_eq!(human.status.code(), Some(2));
    assert!(human.stdout.is_empty());
    let stderr = String::from_utf8(human.stderr).expect("stderr is UTF-8");
    assert!(stderr.contains("unexpected argument"));
    assert!(stderr.contains("--acknowledge-irreversible"));
    assert_value_free(&stderr, &forbidden);

    let mut json_arguments = vec!["--format", "json"];
    json_arguments.extend_from_slice(&base);
    let json = bregctl(&json_arguments);
    assert_eq!(json.status.code(), Some(2));
    assert!(json.stderr.is_empty());
    let stdout = std::str::from_utf8(&json.stdout).expect("stdout is UTF-8");
    assert_value_free(stdout, &forbidden);
    let report = json_stdout(&json);
    assert_eq!(report["ok"], false);
    assert_eq!(report["command"], "usage");
    assert_eq!(
        report["diagnostics"]
            .as_array()
            .expect("diagnostics array")
            .len(),
        1
    );
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "usage.invalid");
    assert_eq!(diagnostic["path"], "arguments");
    assert_tool_diagnostic(diagnostic, "command-arguments", "correct-command-usage");
    let message = diagnostic["message"].as_str().expect("message is text");
    assert!(message.contains("unexpected argument"));
    assert!(message.contains("--acknowledge-irreversible"));
}

#[test]
fn history_erase_validates_inputs_before_runtime_in_preview_and_apply_modes() {
    let fixture = EraseFixture::create();
    let runtime = fixture.runtime_config();
    let runtime_str = path(&runtime);
    let request = fixture.write_request("request.json", REQUEST, 0o600);
    let invalid_request = fixture.write_request(
        "invalid-target.json",
        r#"{"recordType":"membership-record","recordId":"history-erase-record-value-canary","eraseThroughRevision":2,"operatorReference":"ops-ticket-1","reason":"approved-retention-request"}"#,
        0o600,
    );
    let relative_runtime = Path::new("history-erase-runtime-path-canary/runtime.yaml");
    let relative_request = Path::new("history-erase-request-path-canary/request.json");

    for apply in [false, true] {
        assert_erase_refusal(
            relative_runtime,
            &request,
            apply,
            (
                "history.erase.runtime-config.path-invalid",
                "runtimeConfig",
                "runtime-configuration",
                "correct-runtime-configuration",
            ),
            &[
                "history-erase-runtime-path-canary",
                RECORD_ID_VALUE,
                "ops-ticket-1",
                "approved-retention-request",
            ],
        );
        assert_erase_refusal(
            &runtime,
            relative_request,
            apply,
            (
                "history.erase.request-file.refused",
                "requestFile",
                "history-erasure",
                "prepare-history-erasure-request",
            ),
            &[runtime_str, "history-erase-request-path-canary"],
        );
        assert_erase_refusal(
            &runtime,
            &invalid_request,
            apply,
            (
                "history.erase.request.refused",
                "requestFile",
                "history-erasure",
                "prepare-history-erasure-request",
            ),
            &[
                runtime_str,
                "history-erase-record-value-canary",
                "invalid-target.json",
                "ops-ticket-1",
                "approved-retention-request",
            ],
        );
    }
}

#[cfg(unix)]
#[test]
fn erase_refuses_unsafe_request_file_before_runtime_in_both_modes() {
    let fixture = EraseFixture::create();
    let request = fixture.write_request("group-readable.json", REQUEST, 0o644);
    let runtime = fixture.runtime_config();
    let runtime_str = path(&runtime);

    for apply in [false, true] {
        assert_erase_refusal(
            &runtime,
            &request,
            apply,
            (
                "history.erase.request-file.refused",
                "requestFile",
                "history-erasure",
                "prepare-history-erasure-request",
            ),
            &[
                runtime_str,
                "group-readable.json",
                RECORD_ID_VALUE,
                "ops-ticket-1",
                "approved-retention-request",
            ],
        );
    }
}
