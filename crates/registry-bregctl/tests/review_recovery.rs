// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsStr;
use std::path::Path;

use serde_json::Value;

const PATH_VALUE_CANARY: &str = "review-recovery-runtime-path-value-canary";
const REQUEST_VALUE_CANARY: &str = "review-recovery-request-value-canary";

fn run<I, T>(arguments: I) -> (u8, String, String)
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let status = registry_bregctl::run_from(arguments, &mut stdout, &mut stderr);
    (
        if status == std::process::ExitCode::SUCCESS {
            0
        } else {
            1
        },
        String::from_utf8(stdout).expect("stdout is UTF-8"),
        String::from_utf8(stderr).expect("stderr is UTF-8"),
    )
}

#[test]
fn review_recovery_commands_share_one_value_free_refusal() {
    let relative = Path::new(PATH_VALUE_CANARY);
    for operation in ["resubmit", "close", "retry-application"] {
        let (status, stdout, stderr) = run([
            OsStr::new("bregctl"),
            OsStr::new("--format"),
            OsStr::new("json"),
            OsStr::new("review-recovery"),
            OsStr::new(operation),
            OsStr::new("--runtime-config"),
            relative.as_os_str(),
            OsStr::new("--action-id"),
            OsStr::new(REQUEST_VALUE_CANARY),
            OsStr::new("--proposal-id"),
            OsStr::new("00000000-0000-4000-8000-000000000001"),
            OsStr::new("--submission-version"),
            OsStr::new("1"),
        ]);
        assert_eq!(status, 1);
        assert!(stderr.is_empty());
        assert!(!stdout.contains(PATH_VALUE_CANARY));
        assert!(!stdout.contains(REQUEST_VALUE_CANARY));
        let report: Value = serde_json::from_str(&stdout).expect("failure is JSON");
        assert_eq!(report["command"], format!("review-recovery {operation}"));
        assert_eq!(
            report["diagnostics"][0]["code"],
            "review-recovery.operation.refused"
        );
        assert_eq!(report["diagnostics"][0]["path"], "reviewRecovery");
        assert_eq!(
            report["diagnostics"][0]["artifact"],
            "review-recovery-operation"
        );
        assert_eq!(
            report["diagnostics"][0]["suggestedAction"],
            "verify-review-recovery-operation"
        );
    }
}

#[test]
fn review_recovery_help_describes_the_exact_operator_contract() {
    for operation in ["resubmit", "close", "retry-application"] {
        let (status, stdout, stderr) = run(["bregctl", "review-recovery", operation, "--help"]);

        assert_eq!(status, 0);
        assert!(stderr.is_empty());
        assert!(stdout.contains("--runtime-config <ABSOLUTE_FILE>"));
        assert!(stdout.contains("--action-id <ACTION>"));
        assert!(stdout.contains("--proposal-id <UUID>"));
        assert!(stdout.contains("--submission-version <VERSION>"));
    }
}

#[test]
fn retry_application_help_explains_blocked_work_and_attempt_limits() {
    let plain_help = |args: &[&str]| {
        let (status, stdout, stderr) = run(args);
        assert_eq!(status, 0);
        assert!(stderr.is_empty());
        let help = stdout
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        assert!(
            !help.contains("blocked by executor authorization"),
            "{help}"
        );
        assert!(
            !help.contains("correcting its credentials or grants"),
            "{help}"
        );
        help
    };
    plain_help(&["bregctl", "--help"]);
    plain_help(&["bregctl", "review-recovery", "--help"]);
    let help = plain_help(&["bregctl", "review-recovery", "retry-application", "--help"]);
    for term in [
        "current",
        "submitted",
        "blocked",
        "withdraw",
        "dependency-outage",
        "source-unavailable",
        "executor-unavailable",
        "lease-expired",
    ] {
        assert!(help.contains(term), "missing {term} in {help}");
    }
    assert!(
        help.contains("attempts remain") || help.contains("attempts left"),
        "{help}"
    );
    assert!(
        help.contains("one more attempt")
            || help.contains("one extra attempt")
            || help.contains("one further attempt"),
        "{help}"
    );
    assert!(help.contains("1,000") || help.contains("1000"), "{help}");
}

#[test]
fn cancel_proposal_requires_a_well_formed_operator_reference_and_stays_value_free() {
    let cancel = |runtime_config: &OsStr, reference: &str| {
        run([
            OsStr::new("bregctl"),
            OsStr::new("--format"),
            OsStr::new("json"),
            OsStr::new("review-recovery"),
            OsStr::new("cancel-proposal"),
            OsStr::new("--runtime-config"),
            runtime_config,
            OsStr::new("--action-id"),
            OsStr::new(REQUEST_VALUE_CANARY),
            OsStr::new("--proposal-id"),
            OsStr::new("00000000-0000-4000-8000-000000000001"),
            OsStr::new("--operator-reference"),
            OsStr::new(reference),
        ])
    };
    let (status, stdout, stderr) = cancel(OsStr::new("/runtime.yaml"), "not a reference");
    assert_eq!(status, 1);
    assert!(stderr.is_empty());
    assert!(!stdout.contains("not a reference"));
    let report: Value = serde_json::from_str(&stdout).expect("failure is JSON");
    assert_eq!(report["command"], "review-recovery cancel-proposal");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "review-recovery.request.invalid"
    );
    assert!(report["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .starts_with("--operator-reference must be 1 to 64 ASCII characters"));

    let (status, stdout, stderr) = cancel(Path::new(PATH_VALUE_CANARY).as_os_str(), "OPS-1042");
    assert_eq!(status, 1);
    assert!(stderr.is_empty());
    assert!(!stdout.contains(PATH_VALUE_CANARY));
    assert!(!stdout.contains(REQUEST_VALUE_CANARY));
    let report: Value = serde_json::from_str(&stdout).expect("failure is JSON");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "review-recovery.operation.refused"
    );

    let (status, stdout, _) = run([
        "bregctl",
        "review-recovery",
        "cancel-proposal",
        "--help",
    ]);
    assert_eq!(status, 0);
    for flag in [
        "--runtime-config <ABSOLUTE_FILE>",
        "--action-id <ACTION>",
        "--proposal-id <UUID>",
        "--operator-reference <REFERENCE>",
    ] {
        assert!(stdout.contains(flag), "missing {flag}");
    }
    assert!(!stdout.contains("--submission-version"));
}
