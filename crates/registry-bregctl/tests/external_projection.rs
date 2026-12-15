// SPDX-License-Identifier: Apache-2.0

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::process::ExitCode;

use serde_json::Value;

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
    let (status, output, stderr) = run([
        OsString::from("bregctl"),
        OsString::from("--format"),
        OsString::from("json"),
    ]
    .into_iter()
    .chain(arguments.into_iter().map(Into::into)));
    assert!(stderr.is_empty());
    assert_value_free(&output, forbidden);
    (
        status,
        serde_json::from_str(&output).expect("stdout is JSON"),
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

/// A refused runtime file is reported with the shared reader's diagnostics,
/// exactly as `status` reports the same file, and never as the doctor's
/// unusable-binding warning.
#[test]
fn a_refused_runtime_configuration_is_reported_as_status_reports_it() {
    const PATH_CANARY: &str = "external-projection-path-canary";
    const CONFIG_CANARY: &str = "external-projection-config-canary";
    let mut config = tempfile::Builder::new()
        .prefix(PATH_CANARY)
        .tempfile()
        .unwrap();
    writeln!(config, "invalid: [{CONFIG_CANARY}").unwrap();
    let (status_exit, status_report) = run_json(
        [
            OsStr::new("status"),
            OsStr::new("--runtime-config"),
            config.path().as_os_str(),
        ],
        &[PATH_CANARY, CONFIG_CANARY],
    );

    for (command, apply) in [("inspect", false), ("purge", false), ("purge", true)] {
        let mut arguments = vec![
            OsStr::new("external-projection"),
            OsStr::new(command),
            OsStr::new("--runtime-config"),
            config.path().as_os_str(),
            OsStr::new("--projection"),
            OsStr::new("holdings-indexed"),
        ];
        if apply {
            arguments.push(OsStr::new("--apply"));
        }
        let (status, report) =
            run_json(arguments, &[PATH_CANARY, CONFIG_CANARY, "holdings-indexed"]);
        assert_eq!(report["ok"], false);
        assert_eq!(report["status"], status_report["status"]);
        assert_eq!(report["command"], format!("external-projection {command}"));
        assert_eq!(status, status_exit);
        assert_ne!(status, ExitCode::SUCCESS);
        assert!(!report["diagnostics"].as_array().unwrap().is_empty());
        assert_eq!(report["diagnostics"], status_report["diagnostics"]);
        for diagnostic in report["diagnostics"].as_array().unwrap() {
            assert!(
                !diagnostic["code"]
                    .as_str()
                    .unwrap()
                    .starts_with("external-projection."),
                "runtime configuration refusal used an external-projection code"
            );
            assert_eq!(diagnostic["artifact"], "runtime-configuration");
            assert_eq!(
                diagnostic["suggestedAction"],
                "correct-runtime-configuration"
            );
        }
    }
}

#[test]
fn a_relative_runtime_configuration_is_refused_before_it_is_read() {
    for (command, apply) in [("inspect", false), ("purge", false), ("purge", true)] {
        let mut arguments = vec![
            "external-projection",
            command,
            "--runtime-config",
            "relative/runtime.yaml",
            "--projection",
            "holdings-indexed",
        ];
        if apply {
            arguments.push("--apply");
        }
        let (status, report) = run_json(arguments, &["relative/runtime.yaml", "holdings-indexed"]);
        assert_eq!(status, ExitCode::from(1));
        assert_eq!(report["ok"], false);
        assert_eq!(report["status"], "domain-refusal");
        assert_eq!(report["command"], format!("external-projection {command}"));
        assert_eq!(report["diagnostics"].as_array().unwrap().len(), 1);
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(
            diagnostic["code"],
            "external-projection.runtime-config.path-invalid"
        );
        assert_eq!(diagnostic["path"], "runtimeConfig");
        assert_eq!(diagnostic["artifact"], "runtime-configuration");
        assert_eq!(
            diagnostic["suggestedAction"],
            "correct-runtime-configuration"
        );
    }
}

#[test]
fn external_projection_purge_help_documents_optional_apply_and_inspect_omits_it() {
    for (command, expects_apply) in [("purge", true), ("inspect", false)] {
        let (status, help, stderr) = run(["bregctl", "external-projection", command, "--help"]);
        assert_eq!(status, ExitCode::SUCCESS);
        assert!(stderr.is_empty());
        for option in [
            "--runtime-config <ABSOLUTE_FILE>",
            "--posture <POSTURE>",
            "--projection <ID>",
        ] {
            assert!(help.contains(option));
        }
        assert_eq!(help.contains("--apply"), expects_apply);
    }
}

#[test]
fn external_projection_inspect_refuses_apply_as_usage_error() {
    const PATH_CANARY: &str = "external-projection-inspect-path-canary";
    const PROJECTION_CANARY: &str = "external-projection-inspect-id-canary";
    let runtime = std::env::temp_dir().join(PATH_CANARY).join("runtime.yaml");
    let runtime_str = runtime.to_str().expect("path is UTF-8");
    let forbidden = [runtime_str, PATH_CANARY, PROJECTION_CANARY];
    let base = [
        "external-projection",
        "inspect",
        "--runtime-config",
        runtime_str,
        "--projection",
        PROJECTION_CANARY,
        "--apply",
    ];

    let (human_status, human_stdout, human_stderr) = run(std::iter::once("bregctl").chain(base));
    assert_eq!(human_status, ExitCode::from(2));
    assert!(human_stdout.is_empty());
    assert!(human_stderr.contains("unexpected argument"));
    assert!(human_stderr.contains("--apply"));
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
    let message = diagnostic["message"].as_str().expect("message is text");
    assert!(message.contains("unexpected argument"));
    assert!(message.contains("--apply"));
}
