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
