// SPDX-License-Identifier: Apache-2.0
//! Shared `--format json` envelope, casing, and process scaffolding helpers for
//! `evidencectl` integration tests (`ctl_convention.rs` and `status.rs`).
//!
//! Each test binary includes this file with
//! `#[path = "support/ctl_report.rs"] mod ctl_report;` and uses a subset.
#![allow(dead_code)]

use std::{
    collections::BTreeSet,
    process::{Command, Output},
};

use serde_json::Value;

pub const VERSION: &str = registry_platform_buildinfo::DISPLAY_VERSION;
pub const API_VERSION: &str = "id.registrystack.org/formats/evidence/ctl-report/v1alpha1";
pub const KIND: &str = "EvidenceCtlReport";

pub const SUCCESS: i32 = 0;
pub const DOMAIN_REFUSAL: i32 = 1;
pub const USAGE: i32 = 2;
pub const OPERATIONAL_FAILURE: i32 = 3;

const AMBIENT_ENV_KEYS: [&str; 9] = [
    "BREGCTL_BIN",
    "EVIDENCE_BIN",
    "RSTACK_EVIDENCE_BIN",
    "RSTACK_GENERATION_DIR",
    "RSTACK_RELEASE_TAG",
    "REGISTRY_STACK_POSTURE",
    "REGISTRY_EVIDENCE_RUNTIME",
    "EVIDENCECTL_TEST_DOCTOR_DEADLINE_MS",
    "EVIDENCECTL_TEST_DOCTOR_VERSION_DEADLINE_MS",
];

pub fn evidencectl() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_evidencectl"));
    for key in AMBIENT_ENV_KEYS {
        command.env_remove(key);
    }
    command
}

pub fn object_keys(value: &Value) -> BTreeSet<&str> {
    value
        .as_object()
        .expect("JSON object")
        .keys()
        .map(String::as_str)
        .collect()
}

/// Assert the shared `--format json` envelope contract on one run and return
/// the parsed report.
pub fn assert_envelope(output: &Output, command: &str, exit: i32, status: &str) -> Value {
    let stdout = String::from_utf8(output.stdout.clone()).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{command}: stdout={stdout} stderr={stderr}"
    );
    assert!(
        output.stderr.is_empty(),
        "{command} wrote to stderr under --format json: {stderr}"
    );
    assert_eq!(
        stdout.trim_end().lines().count(),
        1,
        "{command} must write exactly one report line: {stdout}"
    );
    let expected_head = format!(
        r#"{{"ok":{},"command":{},"status":{},"apiVersion":"{API_VERSION}","kind":"{KIND}","version":{},"#,
        exit == SUCCESS,
        Value::String(command.to_owned()),
        Value::String(status.to_owned()),
        Value::String(VERSION.to_owned()),
    );
    assert!(
        stdout.starts_with(&expected_head),
        "{command} report must open with {expected_head}: {stdout}"
    );
    let report: Value = serde_json::from_str(&stdout).expect("one JSON report");
    assert_camel_case(&report, "$");
    if exit != SUCCESS {
        let diagnostics = report["diagnostics"]
            .as_array()
            .filter(|diagnostics| !diagnostics.is_empty())
            .unwrap_or_else(|| panic!("{command}: a refusal carries diagnostics: {stdout}"));
        for diagnostic in diagnostics {
            for key in ["severity", "code", "path", "message"] {
                assert!(diagnostic.get(key).is_some(), "{command}: no {key}");
            }
            assert!(
                diagnostic["suggestedAction"]
                    .as_str()
                    .is_some_and(|action| !action.is_empty()),
                "{command}: every refusal names the next step"
            );
        }
    }
    report
}

pub fn assert_camel_case(value: &Value, path: &str) {
    // Authored map keys and JSON Schema properties retain their own vocabulary.
    // The surrounding report fields remain camelCase.
    if matches!(
        path.rsplit('.').next(),
        Some(
            "properties"
                | "facts"
                | "outputs"
                | "lookups"
                | "accessProfiles"
                | "parameters"
                | "profiles"
                | "fields"
        )
    ) {
        return;
    }
    match value {
        Value::Object(members) => {
            for (key, member) in members {
                assert!(
                    key.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                        && key.chars().all(|c| c.is_ascii_alphanumeric()),
                    "{path}.{key} is not a camelCase key"
                );
                assert_camel_case(member, &format!("{path}.{key}"));
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                assert_camel_case(item, &format!("{path}[{index}]"));
            }
        }
        _ => {}
    }
}
