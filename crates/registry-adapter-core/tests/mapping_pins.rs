// SPDX-License-Identifier: Apache-2.0

use registry_adapter_core::ProjectScript;
use serde_json::json;

#[test]
fn an_explicit_model_pin_is_part_of_the_reviewed_project() {
    let digest = format!("sha256:{}", "1".repeat(64));
    let legacy = json!({"id":"script","file":"x.rhai","digest":digest});
    let script: ProjectScript = serde_json::from_value(legacy.clone()).unwrap();
    assert_eq!(serde_json::to_value(script).unwrap(), legacy);
    let mut bound = legacy;
    bound["mapping"] = json!({"file":"x.mapping.yaml","digest":digest});
    let script: ProjectScript = serde_json::from_value(bound.clone()).unwrap();
    assert_eq!(serde_json::to_value(script).unwrap(), bound);
    bound["mapping"].as_object_mut().unwrap().remove("digest");
    assert!(serde_json::from_value::<ProjectScript>(bound).is_err());
}

#[test]
fn authoring_checks_the_same_mapping_bytes_and_table_types_as_the_runtime() {
    use registry_adapter_core::{generate, verify_mapping_source, AdapterMapping, CodeMap};
    let mapping:AdapterMapping=serde_json::from_value(json!({
        "apiVersion":"id.registrystack.org/formats/adapter/mapping/v1alpha1","kind":"AdapterMapping",
        "mapping":{"id":"a","target":"evidence","targetSchema":"result.json","script":"facts.rhai","entrypoint":"facts"},
        "assignments":[{"from":"value","target":"value","codeMap":"codes"}]
    })).unwrap();
    let schema = json!({"type":"object","properties":{"value":{"type":"boolean"}},"additionalProperties":false});
    let digest = registry_platform_config::sha256_uri(&serde_json::to_vec(&mapping).unwrap());
    let script = generate(&mapping, &schema, "facts.mapping.yaml", &digest).unwrap();
    let codes = |value| -> CodeMap {
        serde_json::from_value(json!({"id":"codes","entries":{"active":value}})).unwrap()
    };
    let check = |bytes: &[u8], tables: &[CodeMap]| {
        verify_mapping_source(&mapping, &schema, "facts.mapping.yaml", bytes, tables)
    };
    assert!(check(script.as_bytes(), &[codes(json!(true))]).is_ok());
    assert!(check(script.as_bytes(), &[codes(json!("true"))]).is_err());
    assert!(check(script.as_bytes(), &[]).is_err());
    assert!(check(b"", &[codes(json!(true))]).is_err());
}
