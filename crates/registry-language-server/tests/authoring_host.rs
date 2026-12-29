// SPDX-License-Identifier: Apache-2.0
//! The two host commands consume admitted bytes, never a project path.
use registry_language_server::authoring::{Basis, File, Snapshot, PROTOCOL};
use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn host(command: &str, body: Value, ok: bool) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_registry-language-server"))
        .arg(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.success(),
        ok,
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}
const REVIEW: &str = "--authoring-review";
fn pair(file: &str, before: &str, after: &str) -> Value {
    let snapshot = |source: &str, basis| Snapshot {
        selection: file.into(),
        basis,
        files: vec![File::source(file.into(), source, 0)],
    };
    json!({"protocol":PROTOCOL,"before":snapshot(before,Basis::Saved),"after":snapshot(after,Basis::Review)})
}
#[test]
fn only_the_reviewed_owner_classifies_a_filter_change() {
    let source = include_str!("fixtures/authoring/licences/registry.yaml");
    let changed = source.replace(
        "filterableFields: [licence-number]",
        "filterableFields: [licence-number, holder-name]",
    );
    let mut input = pair("registry.yaml", source, &changed);
    let answer = host(REVIEW, input.clone(), true);
    assert_ne!(answer["beforeRevision"], answer["afterRevision"]);
    assert_eq!(answer["readable"], "unchanged");
    let change = &answer["changes"][0];
    assert_eq!(change["subject"], "filter");
    assert_eq!(change["direction"], "widening");
    assert_eq!(change["after"], json!(["holder-name", "licence-number"]));
    assert_eq!(change["required"], json!(["licence-number"]));
    assert_eq!(change["minimum"], 4);
    input["after"]["files"][0]["sha256"] = json!("0".repeat(64));
    assert!(host(REVIEW, input, false).get("changes").is_none());
}
#[test]
fn preserve_consent_review_and_hide_unrelated_profile_values() {
    let source = include_str!("../../registry-breg/tests/fixtures/consent-access.yaml");
    let changed = source.replace(
        "filterableFields: [district]",
        "filterableFields: [district, given-name]",
    );
    let response = host(REVIEW, pair("registry.yaml", source, &changed), true);
    let change = &response["changes"][0];
    assert_eq!(response["readable"], "unchanged");
    assert_eq!(change["direction"], "review-required");
    assert!(change["reason"].as_str().unwrap().contains("consent"));
    assert!(!response.to_string().contains("principalClaim"));
}
const SERVICE: &str = include_str!(
    "../../../products/platform/examples/service-previews/medical-renewal/service.yaml"
);
const REGISTRY: &str = include_str!(
    "../../../products/platform/examples/service-previews/medical-renewal/project/registry.yaml"
);
#[test]
fn prepare_real_renewal_and_invalidate_missing_or_mismatched_inputs() {
    let discovery = host("--authoring-capabilities", json!({}), true);
    assert_eq!(discovery["hostActions"], json!(["prepare", "review"]));
    let snapshot = Snapshot {
        selection: "service.yaml".into(),
        basis: Basis::Editing,
        files: vec![
            File::source("service.yaml".into(), SERVICE, 0),
            File::source("project/registry.yaml".into(), REGISTRY, 0),
            File::source("project/plans/issue.rhai".into(),include_str!("../../../products/platform/examples/service-previews/medical-renewal/project/plans/issue.rhai"),0),
            File::source("project/plans/renew.rhai".into(),include_str!("../../../products/platform/examples/service-previews/medical-renewal/project/plans/renew.rhai"),0),
        ],
    };
    let mut body = json!({"protocol":PROTOCOL,"snapshot":snapshot});
    let mode = "--authoring-prepare";
    let result = host(mode, body.clone(), true);
    assert_eq!(result["functions"]["renew"]["products"]["licences"], "breg");
    let reg = &result["registers"]["licences"];
    assert_eq!(reg["project"], "project/registry.yaml");
    assert_eq!(reg["member"], "licences");
    let api: Value = serde_json::from_str(reg["openapi"].as_str().unwrap()).unwrap();
    assert!(api["paths"]
        .as_object()
        .unwrap()
        .keys()
        .any(|p| p.contains("renew")));
    body["snapshot"]["files"].as_array_mut().unwrap().pop();
    assert!(host(mode, body, false).get("registers").is_none());
}
#[test]
fn service_removing_a_caller_product_is_narrowing() {
    let after = SERVICE.replace("    asCaller: [licences]\n", "");
    let result = host(REVIEW, pair("service.yaml", SERVICE, &after), true);
    assert_eq!(result["changes"][0]["label"], "renew");
    assert_eq!(result["changes"][0]["direction"], "narrowing");
    assert_eq!(result["changes"][0]["owner"], "service");
}
