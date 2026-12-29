// SPDX-License-Identifier: Apache-2.0

use std::process::{Command, Output};

const MEMBERS: [&str; 4] = ["breg", "casework", "notifications", "evidence"];
const CONFIG: &str = "/missing-service-runtime/runtime.yaml";
const CANARY: &str = "sensitive-canary";

fn runtime() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_registry-service-runtime"));
    for variable in [
        "REGISTRY_STACK_POSTURE",
        "REGISTRY_EVIDENCE_RUNTIME",
        "BREG_LOG",
        "CASEWORK_LOG",
        "NOTIFICATIONS_LOG",
        "EVIDENCE_LOG",
    ] {
        command.env_remove(variable);
    }
    command
}

fn assert_refusal(output: Output, code: i32, expected: &str) {
    assert_eq!(output.status.code(), Some(code));
    let stderr = String::from_utf8(output.stderr).unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stderr.contains(CANARY) && !stdout.contains(CANARY));
    assert!(stderr.contains(expected), "{stderr}");
}

#[test]
fn only_one_explicit_product_and_one_absolute_runtime_file() {
    let invalid: &[&[&str]] = &[
        &[],
        &["--runtime-config", CONFIG],
        &["breg"],
        &["breg", "--runtime-config", "runtime.yaml"],
        &[
            "breg",
            "--runtime-config",
            CONFIG,
            "--runtime-config",
            CONFIG,
        ],
        &["breg", "casework", "--runtime-config", CONFIG],
        &["multi", "--runtime-config", CONFIG],
        &["dev", "--runtime-config", CONFIG],
        &["admin", "--runtime-config", CONFIG],
        &["migrate", "--runtime-config", CONFIG],
        &[
            "notifications",
            "--runtime-config",
            CONFIG,
            "--posture",
            "development",
        ],
        &["coordinator", "--runtime-config", CONFIG],
        &["coordinator", "--runtime-config", CONFIG, "--recovery-only"],
        &["evidence", "--runtime-config", CONFIG, "--help"],
        &[CANARY, "--runtime-config", CONFIG],
    ];
    for args in invalid {
        assert_refusal(runtime().args(*args).output().unwrap(), 2, "Usage:");
    }
}

#[test]
fn retired_products_are_refused_before_reading_the_runtime() {
    let output = runtime()
        .args(["coordinator", "--runtime-config", CONFIG])
        .output()
        .unwrap();
    assert_refusal(output, 2, "Coordinator is retired.");
}

#[test]
fn production_is_mandatory_before_any_runtime_file_is_read() {
    for member in MEMBERS {
        for (posture, diagnostic) in [
            ("development", "platform.posture.conflict"),
            (CANARY, "platform.posture.invalid-value"),
        ] {
            let output = runtime()
                .args([member, "--runtime-config", CONFIG])
                .env("REGISTRY_STACK_POSTURE", posture)
                .output()
                .unwrap();
            assert_refusal(output, 2, diagnostic);
        }
    }
}

#[test]
fn each_product_refuses_a_missing_production_config() {
    for member in MEMBERS {
        for posture in [None, Some("production")] {
            let mut cmd = runtime();
            if let Some(posture) = posture {
                cmd.env("REGISTRY_STACK_POSTURE", posture);
            }
            let output = cmd
                .args([member, "--runtime-config", CONFIG])
                .output()
                .unwrap();
            assert_refusal(output, 1, member);
        }
    }
}

#[test]
fn configuration_refusals_do_not_echo_values() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/invalid-runtime.yaml");
    assert!(std::fs::read_to_string(path).unwrap().contains(CANARY));
    for member in MEMBERS {
        let output = runtime()
            .args([member, "--runtime-config", path])
            .output()
            .unwrap();
        assert_refusal(output, 1, member);
    }
}

#[test]
fn the_selected_products_closed_log_level_is_enforced() {
    for (member, setting) in [
        ("breg", "BREG_LOG"),
        ("casework", "CASEWORK_LOG"),
        ("notifications", "NOTIFICATIONS_LOG"),
        ("evidence", "EVIDENCE_LOG"),
    ] {
        let output = runtime()
            .args([member, "--runtime-config", CONFIG])
            .env(setting, CANARY)
            .output()
            .unwrap();
        assert_refusal(output, 2, setting);
    }
}

#[test]
fn evidence_accepts_operational_levels_only_on_the_serving_image() {
    for level in ["error", "warn", "info"] {
        let output = runtime()
            .args(["evidence", "--runtime-config", CONFIG])
            .env("EVIDENCE_LOG", level)
            .output()
            .unwrap();
        assert_refusal(output, 1, "evidence");
    }
    for level in ["", "off", "debug", "trace", "info,hyper=trace"] {
        let output = runtime()
            .args(["evidence", "--runtime-config", CONFIG])
            .env("EVIDENCE_LOG", level)
            .output()
            .unwrap();
        assert_refusal(output, 2, "EVIDENCE_LOG");
    }
}

#[test]
fn evidence_refuses_the_removed_runtime_environment_variable() {
    let output = runtime()
        .args(["evidence", "--runtime-config", CONFIG])
        .env("REGISTRY_EVIDENCE_RUNTIME", CANARY)
        .output()
        .unwrap();
    assert_refusal(output, 2, "REGISTRY_EVIDENCE_RUNTIME");
}

#[test]
fn standalone_help_and_version_need_no_config() {
    let output = runtime().arg("--help").output().unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(!help.contains("coordinator"));
    for member in MEMBERS {
        assert!(help.contains(member));
    }
    let output = runtime().arg("--version").output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!(
            "registry-service-runtime {}\n",
            registry_platform_buildinfo::DISPLAY_VERSION
        )
    );
}
