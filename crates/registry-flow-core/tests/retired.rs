// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, load_sources, verify_provider};
use registry_platform_config::sha256_uri;
use serde_json::json;

#[test]
fn retired_files_name_the_replacement_before_decoding_the_body() {
    let source = load("../../products/flow/examples/permit").unwrap();
    for (name, kind, format) in [
        ("flow.yaml", "FlowProject", "project"),
        (
            "contracts/providers/breg.events.json",
            "FlowProvider",
            "provider",
        ),
        ("examples/refused.json", "FlowExample", "example"),
    ] {
        let version = format!("id.registrystack.org/formats/flow/{format}/v1alpha1");
        let bytes = serde_json::to_vec(&json!({"apiVersion":version, "kind":kind})).unwrap();
        let mut files = source.sources().clone();
        files.insert(name.into(), bytes.clone());
        let errors = load_sources(files).unwrap_err();
        let d = &errors[0];
        assert_eq!(
            (d.code.as_str(), d.path.as_str()),
            ("config.retired-api-version", "/apiVersion"),
            "{d:?}"
        );
        assert_eq!(d.file, name);
        assert!(d.suggested_action.contains("v1alpha2"));
        if format == "provider" {
            let errors = verify_provider(&bytes, "breg.events", &sha256_uri(&bytes)).unwrap_err();
            assert_eq!(errors[0].code, "config.retired-api-version");
        }
    }
}

#[test]
fn a_retired_mapping_never_writes_a_provider() {
    let home = tempfile::tempdir().unwrap();
    let mapping = home.path().join("mapping.json");
    let report = home.path().join("report.json");
    let target = home.path().join("provider.json");
    std::fs::write(&mapping,serde_json::to_vec(&json!({"kind":"FlowMapping","apiVersion":"id.registrystack.org/formats/flow/mapping/v1alpha1"})).unwrap()).unwrap();
    std::fs::write(&report, b"{}").unwrap();
    let errors = registry_flow_core::export::export(&mapping, &report, &target, None)
        .err()
        .unwrap();
    assert_eq!(errors[0].code, "config.retired-api-version");
    assert!(errors[0].suggested_action.contains("v1alpha2"));
    assert!(!target.exists());
}

#[test]
fn checked_plans_omit_the_redundant_capability_version() {
    let source = load("../../products/flow/examples/permit").unwrap();
    let plan = serde_json::to_value(&source.plan).unwrap();
    assert!(!plan.to_string().contains("capabilityVersion"));
}

#[test]
fn remove_the_project_capability_line() {
    check_removed_line("flow.yaml")
}

#[test]
fn remove_the_provider_capability_line_and_repin_the_contract() {
    check_removed_line("contracts/providers/breg.events.json")
}

fn check_removed_line(name: &str) {
    let source = load("../../products/flow/examples/permit").unwrap();
    let mut files = source.sources().clone();
    let data = files.get_mut(name).unwrap();
    if name == "flow.yaml" {
        data.extend_from_slice(b"\ncapabilityVersion: 2\n");
    } else {
        let mut value: serde_json::Value = serde_json::from_slice(data).unwrap();
        value["capabilityVersion"] = json!(2);
        *data = serde_json::to_vec(&value).unwrap();
        let errors = verify_provider(data, "breg.events", &sha256_uri(data))
            .expect_err("obsolete declaration accepted");
        let d = &errors[0];
        assert_eq!(d.code, "config.removed-key");
        assert!(d.suggested_action.contains("export") && d.suggested_action.contains("digest"));
    }
    let errors = load_sources(files).unwrap_err();
    let d = &errors[0];
    assert_eq!(
        (d.code.as_str(), d.path.as_str()),
        ("config.removed-key", "/capabilityVersion"),
        "{d:?}"
    );
    assert_eq!(d.file, name);
    assert!(d.suggested_action.to_lowercase().contains("remove"));
}

#[test]
fn a_mapping_names_the_removed_line_before_export() {
    let dir = tempfile::tempdir().unwrap();
    let mapping = dir.path().join("mapping.json");
    let report = dir.path().join("report.json");
    let target = dir.path().join("provider.json");
    let mut value: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../products/flow/mappings/enquiry/casework.json"
    ))
    .unwrap();
    value["capabilityVersion"] = json!(2);
    std::fs::write(&mapping, serde_json::to_vec(&value).unwrap()).unwrap();
    std::fs::write(&report, b"{}").unwrap();
    let errors = registry_flow_core::export::export(&mapping, &report, &target, None)
        .err()
        .unwrap();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].code, "config.removed-key");
    assert_eq!(errors[0].path, "/capabilityVersion");
    assert!(errors[0].suggested_action.contains("Remove"));
    assert!(!target.exists());
}

#[cfg(feature = "schema")]
#[test]
fn only_targets_describe_a_capability_version() {
    let docs = registry_flow_core::schema::documents().unwrap();
    for (name, bytes) in docs {
        assert_eq!(
            std::str::from_utf8(&bytes)
                .unwrap()
                .contains("capabilityVersion"),
            name == "target.schema.json",
            "{name}"
        );
    }
}

#[test]
fn no_target_match_without_checked_composition_requirements() {
    use registry_flow_core::target::{compare, example, read, Requirement, Status};

    let target = read(&serde_json::to_vec(&example()).unwrap()).unwrap();
    let mut plan = load("../../products/flow/examples/quote").unwrap().plan;
    assert_eq!(
        compare(Some(&plan), Some(&target), true).status,
        Status::Match
    );
    plan.composition = None;
    let result = compare(Some(&plan), Some(&target), true);
    assert_eq!(result.status, Status::Unresolved);
    assert!(result
        .findings
        .iter()
        .any(|f| f.requirement == Requirement::Plan && f.field == "requirements"));
}
