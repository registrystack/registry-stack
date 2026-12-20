// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "validation")]

use registry_adapter_transform::{generate, verify_mapping_source, AdapterMapping, CodeMap};
use serde_json::{json, Value};

fn model() -> AdapterMapping {
    serde_json::from_value(json!({
        "apiVersion":"id.registrystack.org/formats/adapter/mapping/v1alpha1","kind":"AdapterMapping",
        "mapping":{"id":"a","target":"evidence","targetSchema":"result.json","script":"facts.rhai","entrypoint":"facts"},
        "assignments":[{"from":"role","target":"role","codeMap":"roles"}]
    })).unwrap()
}

fn schema(role: Value) -> Value {
    json!({"$id":"https://fiction.example/report/v1/schema.json",
           "type":"object","properties":{"role":role},"additionalProperties":false})
}

fn script(mapping: &AdapterMapping, schema: &Value) -> String {
    let digest = registry_platform_config::sha256_uri(&serde_json::to_vec(mapping).unwrap());
    generate(mapping, schema, "facts.mapping.yaml", &digest).unwrap()
}

#[test]
fn authoring_checks_the_same_mapping_bytes_and_table_types_as_the_runtime() {
    let mapping = model();
    let schema = schema(json!({"type":"boolean"}));
    let script = script(&mapping, &schema);
    let codes = |value| -> CodeMap {
        serde_json::from_value(json!({"id":"roles","entries":{"active":value}})).unwrap()
    };
    let check = |bytes: &[u8], tables: &[CodeMap]| {
        verify_mapping_source(&mapping, &schema, "facts.mapping.yaml", bytes, tables)
    };
    assert!(check(script.as_bytes(), &[codes(json!(true))]).is_ok());
    assert!(check(script.as_bytes(), &[codes(json!("true"))]).is_err());
    assert!(check(script.as_bytes(), &[]).is_err());
    assert!(check(b"", &[codes(json!(true))]).is_err());
}

#[test]
fn a_table_must_not_overlook_constraints_outside_the_named_field() {
    let mapping = model();
    let mut schema = schema(json!({"type":"string"}));
    schema["patternProperties"] = json!({"^role$":{"maxLength":1}});
    let tables = [serde_json::from_value(json!({
        "id":"roles","entries":{"student":"P","teacher":"TEACHER"}
    }))
    .unwrap()];
    let generated = script(&mapping, &schema);
    assert!(verify_mapping_source(
        &mapping,
        &schema,
        "facts.mapping.yaml",
        generated.as_bytes(),
        &tables
    )
    .is_err());
}

#[test]
fn check_every_table_result_against_its_target_before_reading_a_record() {
    let mapping = model();
    for (target, student, teacher) in [
        (
            json!({"type":"string","maxLength":1}),
            json!("P"),
            json!("TEACHER"),
        ),
        (
            json!({"type":"string","pattern":"^[A-Z]$"}),
            json!("P"),
            json!("t"),
        ),
        (
            json!({"type":"string","format":"date"}),
            json!("2024-02-29"),
            json!("2023-02-29"),
        ),
        (json!({"type":"integer","minimum":1}), json!(1), json!(0)),
        (json!({"type":"number","multipleOf":2}), json!(4), json!(3)),
    ] {
        let schema = schema(target);
        let script = script(&mapping, &schema);
        let check = |tables: &[CodeMap]| {
            verify_mapping_source(
                &mapping,
                &schema,
                "facts.mapping.yaml",
                script.as_bytes(),
                tables,
            )
        };
        let roles = |second: &Value| {
            serde_json::from_value(json!({
                "id":"roles","entries":{"student":student,"teacher":second}
            }))
            .unwrap()
        };
        check(&[roles(&student)]).unwrap();
        let tables = [roles(&teacher)];
        let errors = check(&tables).unwrap_err();
        assert_eq!(errors[0].code, "adapter.mapping.invalid-plan");
        assert_eq!(errors[0].path, "/assignments/0/codeMap");
        assert!(!format!("{errors:?}").contains("TEACHER"));
        #[cfg(feature = "runtime")]
        assert_eq!(
            registry_adapter_transform::TransformPlan::compile(&mapping, &schema, &tables)
                .unwrap_err()[0]
                .path,
            errors[0].path
        );
    }
}
