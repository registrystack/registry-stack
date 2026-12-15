// SPDX-License-Identifier: Apache-2.0
//! Offline command-contract tests for `bregctl timer`.

use serde_json::Value;

const MISSING_RUNTIME: &str = "/registry/timer-operator-runtime-that-does-not-exist.yaml";
const OCCURRENCE_ID: &str = "00000000-0000-4000-8000-000000000001";
const OPERATOR_CANARY: &str = "timer-operator-canary-9a3f";
const REASON_CANARY: &str = "timer-reason-canary-7c1d";

fn run(arguments: &[&str]) -> (u8, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let status = registry_bregctl::run_from(arguments.iter().copied(), &mut stdout, &mut stderr);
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

fn help(arguments: &[&str]) -> String {
    let (status, stdout, stderr) = run(arguments);
    assert_eq!(status, 0, "{arguments:?}: {stdout}{stderr}");
    assert!(stderr.is_empty(), "{arguments:?}: {stderr}");
    stdout
}

#[test]
fn timer_help_exposes_only_the_bounded_operator_commands() {
    let rendered = help(&["bregctl", "timer", "--help"]);
    for subcommand in ["status", "list", "show", "retry", "pause", "resume"] {
        assert!(
            rendered
                .lines()
                .any(|line| line.trim_start().starts_with(subcommand)),
            "{subcommand}: {rendered}"
        );
    }
    for unsupported in ["force-run", "run-now", "retention"] {
        assert!(!rendered.contains(unsupported), "{unsupported}: {rendered}");
    }
}

#[test]
fn timer_read_command_help_names_the_bounded_selection_contract() {
    let status = help(&["bregctl", "timer", "status", "--help"]);
    assert!(
        status.contains("--runtime-config <ABSOLUTE_FILE>"),
        "{status}"
    );

    let list = help(&["bregctl", "timer", "list", "--help"]);
    for flag in [
        "--runtime-config <ABSOLUTE_FILE>",
        "--state <STATE>",
        "--record-type <ID>",
        "--timer <ID>",
        "--after-cursor <CURSOR>",
        "--limit <COUNT>",
    ] {
        assert!(list.contains(flag), "{flag}: {list}");
    }
    for unsupported in ["--record-id", "--payload"] {
        assert!(!list.contains(unsupported), "{unsupported}: {list}");
    }

    let show = help(&["bregctl", "timer", "show", "--help"]);
    for flag in ["--runtime-config <ABSOLUTE_FILE>", "--occurrence-id <UUID>"] {
        assert!(show.contains(flag), "{flag}: {show}");
    }
}

#[test]
fn timer_mutation_help_requires_exact_epochs_and_audit_inputs() {
    let retry = help(&["bregctl", "timer", "retry", "--help"]);
    for flag in [
        "--runtime-config <ABSOLUTE_FILE>",
        "--occurrence-id <UUID>",
        "--expected-attempt-count <COUNT>",
        "--operator-reference <REFERENCE>",
        "--reason <TEXT>",
    ] {
        assert!(retry.contains(flag), "{flag}: {retry}");
    }

    for command in ["pause", "resume"] {
        let rendered = help(&["bregctl", "timer", command, "--help"]);
        for flag in [
            "--runtime-config <ABSOLUTE_FILE>",
            "--expected-control-epoch <EPOCH>",
            "--operator-reference <REFERENCE>",
            "--reason <TEXT>",
        ] {
            assert!(rendered.contains(flag), "{command} {flag}: {rendered}");
        }
    }
}

fn push_flag(arguments: &mut Vec<String>, flag: &str, value: &str) {
    if value.starts_with('-') {
        arguments.push(format!("{flag}={value}"));
    } else {
        arguments.extend([flag.to_owned(), value.to_owned()]);
    }
}

fn mutation_args(
    format: &str,
    command: &str,
    operator_reference: &str,
    reason: &str,
) -> Vec<String> {
    let mut arguments = vec![
        "bregctl".to_owned(),
        "--format".to_owned(),
        format.to_owned(),
        "timer".to_owned(),
        command.to_owned(),
        "--runtime-config".to_owned(),
        MISSING_RUNTIME.to_owned(),
    ];
    match command {
        "retry" => arguments.extend(
            [
                "--occurrence-id",
                OCCURRENCE_ID,
                "--expected-attempt-count",
                "0",
            ]
            .map(str::to_owned),
        ),
        "pause" | "resume" => {
            arguments.extend(["--expected-control-epoch", "1"].map(str::to_owned))
        }
        other => panic!("unexpected timer mutation command {other}"),
    }
    push_flag(&mut arguments, "--operator-reference", operator_reference);
    push_flag(&mut arguments, "--reason", reason);
    arguments
}

fn json_refusal(
    arguments: &[String],
    expected_command: &str,
    code: &str,
    path: &str,
    artifact: &str,
) -> Value {
    let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    let (status, stdout, stderr) = run(&arguments);
    assert_eq!(status, 1, "{expected_command}: {stdout}{stderr}");
    assert!(stderr.is_empty(), "{expected_command}: {stderr}");
    for canary in [OPERATOR_CANARY, REASON_CANARY, MISSING_RUNTIME] {
        assert!(
            !stdout.contains(canary),
            "{expected_command} leaked {canary}: {stdout}"
        );
    }
    let report: Value = serde_json::from_str(&stdout).expect("failure is JSON");
    assert_eq!(report["ok"], false, "{stdout}");
    assert_eq!(report["command"], expected_command, "{stdout}");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], code, "{stdout}");
    assert_eq!(diagnostic["path"], path, "{stdout}");
    assert_eq!(diagnostic["artifact"], artifact, "{stdout}");
    report
}

fn assert_human_refusal(arguments: &[String], context: &str) {
    let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    let (status, stdout, stderr) = run(&arguments);
    assert_eq!(status, 1, "{context}: {stderr}");
    assert!(stdout.is_empty(), "{context}: {stdout}");
    let normalized_stderr = stderr.split_whitespace().collect::<Vec<_>>().join(" ");
    for fragment in [
        "--operator-reference",
        "starting with an ASCII letter or digit",
        "1 to 64 ASCII characters",
        ". _ : / # -",
        "OPS-1042",
        "free text",
    ] {
        assert!(
            normalized_stderr.contains(fragment),
            "{context} missing grammar guidance {fragment}: {stderr}"
        );
    }
    for canary in [OPERATOR_CANARY, REASON_CANARY, MISSING_RUNTIME] {
        assert!(
            !stderr.contains(canary),
            "{context} leaked {canary}: {stderr}"
        );
    }
}

#[test]
fn timer_mutations_enforce_shared_operator_reference_grammar_before_runtime_config() {
    let max_valid = format!("A.b_c:d/e#f-{}", "9".repeat(64 - 12));
    assert_eq!(max_valid.len(), 64);
    let free_text_reason = format!(
        "retry after outage ({REASON_CANARY}); café ticket #42 with free text beyond 64 bytes"
    );
    assert!(free_text_reason.len() > 64);

    let over_max = format!(
        "A{OPERATOR_CANARY}{}",
        "9".repeat(64 - OPERATOR_CANARY.len())
    );
    assert_eq!(over_max.len(), 65);
    let invalid_cases = [
        ("blank", String::new()),
        ("65-char", over_max),
        ("512-char", "r".repeat(512)),
        ("internal-space", format!("change {OPERATOR_CANARY}")),
        ("lead-space", format!(" {OPERATOR_CANARY}")),
        ("trail-space", format!("{OPERATOR_CANARY} ")),
        ("lead-hyphen", format!("-{OPERATOR_CANARY}")),
        ("lead-dot", format!(".{OPERATOR_CANARY}")),
        ("disallowed-punct", format!("{OPERATOR_CANARY}@1")),
        ("non-ascii", format!("{OPERATOR_CANARY}-é")),
        ("control-newline", format!("{OPERATOR_CANARY}\n1")),
        ("control-cr", format!("{OPERATOR_CANARY}\r1")),
        ("control-tab", format!("{OPERATOR_CANARY}\t1")),
        ("control-nul", format!("{OPERATOR_CANARY}\u{0}1")),
    ];

    for (command, expected_command) in [
        ("retry", "timer retry"),
        ("pause", "timer pause"),
        ("resume", "timer resume"),
    ] {
        for valid in ["a", "Z", "7", "A.b_c:d/e#f-g", max_valid.as_str()] {
            json_refusal(
                &mutation_args("json", command, valid, &free_text_reason),
                expected_command,
                "timer.runtime-config.refused",
                "runtimeConfig",
                "runtime-configuration",
            );
        }

        for (case, invalid) in &invalid_cases {
            let report = json_refusal(
                &mutation_args("json", command, invalid, &free_text_reason),
                expected_command,
                "timer.operation.refused",
                "timer",
                "timer-operator",
            );
            let message = report["diagnostics"][0]["message"]
                .as_str()
                .expect("diagnostic message");
            for fragment in [
                "--operator-reference",
                "starting with an ASCII letter or digit",
                "1 to 64 ASCII characters",
                ". _ : / # -",
                "OPS-1042",
                "free text",
            ] {
                assert!(
                    message.contains(fragment),
                    "{expected_command} {case} missing {fragment}: {message}"
                );
            }
            assert!(
                !message.contains(';'),
                "{expected_command} {case}: {message}"
            );
            assert!(
                !message.replace(". _ : / # -", "").contains(':'),
                "{expected_command} {case}: {message}"
            );

            if matches!(*case, "65-char" | "internal-space") {
                assert_human_refusal(
                    &mutation_args("human", command, invalid, &free_text_reason),
                    &format!("{expected_command} {case}"),
                );
            }
        }
    }
}
