// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsString;
use std::process::ExitCode;

use serde_json::Value;

const PATH_VALUE_CANARY: &str = "proposal-retention-runtime-path-value-canary";
const REQUEST_VALUE_CANARY: &str = "proposal-retention-request-value-canary";
const PROPOSAL_ID_VALUE: &str = "00000000-0000-4000-8000-000000000001";

fn run<I, T>(arguments: I) -> (ExitCode, String, String)
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let status = registry_bregctl::run_from(arguments, &mut stdout, &mut stderr);
    (
        status,
        String::from_utf8(stdout).expect("stdout is UTF-8"),
        String::from_utf8(stderr).expect("stderr is UTF-8"),
    )
}

fn run_json<I, T>(arguments: I, forbidden: &[&str]) -> (ExitCode, Value)
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let (status, stdout, stderr) = run([
        OsString::from("bregctl"),
        OsString::from("--format"),
        OsString::from("json"),
    ]
    .into_iter()
    .chain(arguments.into_iter().map(Into::into)));
    assert!(stderr.is_empty());
    assert_value_free(&stdout, forbidden);
    (
        status,
        serde_json::from_str(&stdout).expect("stdout is JSON"),
    )
}

fn assert_value_free(text: &str, forbidden: &[&str]) {
    for value in forbidden {
        assert!(
            !text.contains(value),
            "refusal output leaked a caller value"
        );
    }
}

fn assert_operator_refusal(arguments: &[&str], command: &str, forbidden: &[&str]) {
    let (status, report) = run_json(arguments.iter().copied(), forbidden);
    assert_eq!(status, ExitCode::from(1));
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "domain-refusal");
    assert_eq!(report["command"], command);
    assert_eq!(
        report["diagnostics"]
            .as_array()
            .expect("diagnostics array")
            .len(),
        1
    );
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "proposal-retention.operation.refused");
    assert_eq!(diagnostic["path"], "proposalRetention");
    assert_eq!(diagnostic["artifact"], "proposal-retention-operation");
    assert_eq!(
        diagnostic["suggestedAction"],
        "verify-proposal-retention-operation"
    );
}

#[test]
fn operator_commands_share_one_value_free_refusal() {
    let forbidden = [PATH_VALUE_CANARY, REQUEST_VALUE_CANARY, PROPOSAL_ID_VALUE];
    assert_operator_refusal(
        &[
            "proposal-retention",
            "list",
            "--runtime-config",
            PATH_VALUE_CANARY,
        ],
        "proposal-retention list",
        &forbidden,
    );
    for apply in [false, true] {
        let mut arguments = vec![
            "proposal-retention",
            "erase",
            "--runtime-config",
            PATH_VALUE_CANARY,
            "--action-id",
            REQUEST_VALUE_CANARY,
            "--proposal-id",
            PROPOSAL_ID_VALUE,
            "--submission-version",
            "1",
        ];
        if apply {
            arguments.push("--apply");
        }
        assert_operator_refusal(&arguments, "proposal-retention erase", &forbidden);
    }
}

#[test]
fn proposal_retention_erase_validates_scope_inputs_in_preview_and_apply_modes() {
    const INVALID_PROPOSAL_ID_CANARY: &str = "proposal-retention-id-value-canary";
    let runtime = std::env::temp_dir()
        .join(PATH_VALUE_CANARY)
        .join("runtime.yaml");
    let runtime_str = runtime.to_str().expect("path is UTF-8");
    let forbidden = [
        runtime_str,
        PATH_VALUE_CANARY,
        REQUEST_VALUE_CANARY,
        PROPOSAL_ID_VALUE,
        INVALID_PROPOSAL_ID_CANARY,
    ];

    for apply in [false, true] {
        for (proposal_id, submission_version) in
            [(INVALID_PROPOSAL_ID_CANARY, "1"), (PROPOSAL_ID_VALUE, "0")]
        {
            let mut arguments = vec![
                "proposal-retention",
                "erase",
                "--runtime-config",
                runtime_str,
                "--action-id",
                REQUEST_VALUE_CANARY,
                "--proposal-id",
                proposal_id,
                "--submission-version",
                submission_version,
            ];
            if apply {
                arguments.push("--apply");
            }
            assert_operator_refusal(&arguments, "proposal-retention erase", &forbidden);
        }
    }
}

#[test]
fn proposal_retention_help_describes_bounded_exact_operator_contract() {
    let (group_status, group_stdout, group_stderr) =
        run(["bregctl", "proposal-retention", "--help"]);
    assert_eq!(group_status, ExitCode::SUCCESS);
    assert!(group_stderr.is_empty());
    for subcommand in ["list", "erase", "cleanup-attachments"] {
        assert!(group_stdout.contains(subcommand));
    }
    assert!(!group_stdout.contains("dry-run"));

    let (status, stdout, stderr) = run(["bregctl", "proposal-retention", "erase", "--help"]);
    assert_eq!(status, ExitCode::SUCCESS);
    assert!(stderr.is_empty());
    for option in [
        "--runtime-config <ABSOLUTE_FILE>",
        "--posture <POSTURE>",
        "--action-id <ACTION>",
        "--proposal-id <UUID>",
        "--submission-version <VERSION>",
        "--apply",
    ] {
        assert!(stdout.contains(option));
    }
}

#[test]
fn proposal_retention_dry_run_subcommand_is_refused_as_usage_error() {
    let forbidden = [PATH_VALUE_CANARY, REQUEST_VALUE_CANARY, PROPOSAL_ID_VALUE];
    let base = [
        "proposal-retention",
        "dry-run",
        "--runtime-config",
        PATH_VALUE_CANARY,
        "--action-id",
        REQUEST_VALUE_CANARY,
        "--proposal-id",
        PROPOSAL_ID_VALUE,
        "--submission-version",
        "1",
    ];

    let (help_status, help_stdout, help_stderr) =
        run(["bregctl", "proposal-retention", "dry-run", "--help"]);
    assert_eq!(help_status, ExitCode::from(2));
    assert!(help_stdout.is_empty());
    assert!(help_stderr.contains("unrecognized subcommand"));

    let (human_status, human_stdout, human_stderr) = run(std::iter::once("bregctl").chain(base));
    assert_eq!(human_status, ExitCode::from(2));
    assert!(human_stdout.is_empty());
    assert!(human_stderr.contains("unrecognized subcommand"));
    assert_value_free(&human_stderr, &forbidden);

    let (json_status, report) = run_json(base, &forbidden);
    assert_eq!(json_status, ExitCode::from(2));
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "usage-error");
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
    assert_eq!(diagnostic["artifact"], "command-arguments");
    assert_eq!(diagnostic["suggestedAction"], "correct-command-usage");
    assert!(diagnostic["message"]
        .as_str()
        .expect("message is text")
        .contains("unrecognized subcommand"));
}
