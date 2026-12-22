// SPDX-License-Identifier: Apache-2.0
//! An action input may carry the same native pattern a Record field can.

use registry_breg::compiler::{compile_project_with_assets, CompileProfile};
use registry_breg::contract::{parse_project_yaml, ModuleAssetSource};
use registry_breg::diagnostics::CompileFailure;
use registry_breg::CompiledRegistry;

const POSTAL_INPUT: &str = "      - id: postal-code
        apiName: postalCode
        typeRef: postal-code
        required: true
        classification: internal
";
const PATTERN: &str = "^[0-9]{5}$";

fn with_pattern(pattern: &str) -> String {
    POSTAL_INPUT.replace(
        "        required: true\n",
        &format!("        pattern: '{pattern}'\n        required: true\n"),
    )
}

fn inline_with_pattern(field_type: &str, pattern: &str) -> String {
    with_pattern(pattern).replace(
        "        typeRef: postal-code\n",
        &format!("        type: {field_type}\n"),
    )
}

/// Every `pattern` served on a property called `name`, at any depth.
fn served_patterns<'a>(value: &'a serde_json::Value, name: &str, found: &mut Vec<&'a str>) {
    match value {
        serde_json::Value::Object(object) => {
            if let Some(property) = object.get("properties").and_then(|p| p.get(name)) {
                let branches = property.get("anyOf").and_then(|b| b.as_array());
                for schema in std::iter::once(property).chain(branches.into_iter().flatten()) {
                    found.extend(schema.get("pattern").and_then(|p| p.as_str()));
                }
            }
            for child in object.values() {
                served_patterns(child, name, found);
            }
        }
        serde_json::Value::Array(items) => {
            for child in items {
                served_patterns(child, name, found);
            }
        }
        _ => {}
    }
}

/// The served JSON Schema and OpenAPI documents, by artifact path.
fn served_documents(
    registry: &registry_breg::CompiledRegistry,
) -> Vec<(String, serde_json::Value)> {
    registry
        .artifacts()
        .entries()
        .values()
        .filter(|a| {
            a.path.ends_with(".json") && (a.path.contains("schema") || a.path.contains("openapi"))
        })
        .map(|a| {
            (
                a.path.clone(),
                serde_json::from_slice(&a.bytes).expect("served documents are JSON"),
            )
        })
        .collect()
}

/// The facility example with `replacement` in place of the postal-code input of
/// both of its Actions; the Record field of the same name is left as authored.
fn compile_with_postal_input(replacement: &str) -> Result<CompiledRegistry, CompileFailure> {
    let yaml = include_str!("../../../products/breg/examples/facility/registry.yaml");
    let (records, actions) = yaml.split_once("\nactions:\n").unwrap();
    assert_eq!(actions.matches(POSTAL_INPUT).count(), 2);
    let yaml = format!(
        "{records}\nactions:\n{}",
        actions.replace(POSTAL_INPUT, replacement)
    );
    compile_project_with_assets(
        &parse_project_yaml(yaml.as_bytes()).unwrap(),
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "plans/correct-address.rhai".into(),
            bytes: include_bytes!(
                "../../../products/breg/examples/facility/plans/correct-address.rhai"
            )
            .to_vec(),
        }],
        CompileProfile::Authoring,
    )
}

fn codes(failure: &CompileFailure) -> Vec<&str> {
    failure
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect()
}

#[test]
fn a_pattern_beside_a_type_reference_is_kept_on_the_compiled_input() {
    let registry = compile_with_postal_input(&with_pattern(PATTERN)).unwrap();
    for action in ["register-facility", "correct-address"] {
        let action = registry
            .actions()
            .actions
            .iter()
            .find(|candidate| candidate.id == action)
            .unwrap();
        let input = action
            .inputs
            .iter()
            .find(|input| input.id == "postal-code")
            .unwrap();
        assert_eq!(input.pattern.as_deref(), Some(PATTERN), "{}", action.id);
        let other = action
            .inputs
            .iter()
            .find(|input| input.id == "city")
            .unwrap();
        assert_eq!(other.pattern, None);
    }
}

#[test]
fn an_inline_string_input_may_declare_a_pattern() {
    let input = inline_with_pattern("string", PATTERN).replace(
        "        type: string\n",
        "        type: string\n        minimumLength: 1\n        maximumLength: 24\n",
    );
    let registry = compile_with_postal_input(&input).unwrap();
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|candidate| candidate.id == "register-facility")
        .unwrap();
    assert_eq!(
        action
            .inputs
            .iter()
            .find(|input| input.id == "postal-code")
            .unwrap()
            .pattern
            .as_deref(),
        Some(PATTERN)
    );
}

#[test]
fn an_input_pattern_is_served_only_when_it_is_portable() {
    let registry = compile_with_postal_input(&with_pattern(PATTERN)).unwrap();
    let documents = served_documents(&registry);
    for path in [
        "generated/action-schemas/correct-address.invoke.input.schema.json",
        "generated/openapi.json",
    ] {
        let (_, document) = documents.iter().find(|(found, _)| found == path).unwrap();
        let mut found = Vec::new();
        served_patterns(document, "postalCode", &mut found);
        assert!(
            found.contains(&PATTERN),
            "{path} must serve the portable pattern"
        );
    }

    let registry = compile_with_postal_input(&with_pattern("^[[:digit:]]{5}$")).unwrap();
    let documents = served_documents(&registry);
    for (path, document) in &documents {
        assert!(
            !document.to_string().contains("[[:digit:]]"),
            "{path} must not carry a PostgreSQL-only expression"
        );
    }
    let (_, schema) = documents
        .iter()
        .find(|(path, _)| {
            path == "generated/action-schemas/correct-address.invoke.input.schema.json"
        })
        .unwrap();
    assert!(schema["properties"]["input"]["x-registry-serverChecked"]
        .as_array()
        .is_some_and(|rules| rules.contains(&"postal-code.pattern".into())));
}

#[test]
fn a_pattern_on_a_non_string_input_is_refused() {
    let failure = compile_with_postal_input(&inline_with_pattern("boolean", PATTERN)).unwrap_err();
    assert!(
        codes(&failure).contains(&"breg.action.input-pattern-type-unsupported"),
        "{:?}",
        codes(&failure)
    );
}

#[test]
fn an_oversized_pattern_is_refused_without_echoing_it() {
    let oversized = "x".repeat(4097);
    let failure = compile_with_postal_input(&with_pattern(&oversized)).unwrap_err();
    assert!(
        codes(&failure).contains(&"breg.action.input-pattern-bounds-invalid"),
        "{:?}",
        codes(&failure)
    );
    assert!(!format!("{failure:?}").contains(&oversized));
}

#[test]
fn syntax_is_left_to_postgresql_as_it_is_for_a_record_pattern() {
    assert!(compile_with_postal_input(&with_pattern("[")).is_ok());
}

#[test]
fn a_reusable_value_type_cannot_carry_a_pattern() {
    let yaml = include_str!("../../../products/breg/examples/facility/registry.yaml");
    let declared =
        "  postal-code:\n    type: string\n    minimumLength: 1\n    maximumLength: 24\n";
    assert_eq!(yaml.matches(declared).count(), 1);
    let yaml = yaml.replace(
        declared,
        &format!("  postal-code:\n    type: string\n    minimumLength: 1\n    maximumLength: 24\n    pattern: '{PATTERN}'\n"),
    );
    let refused = match parse_project_yaml(yaml.as_bytes()) {
        Err(_) => true,
        Ok(source) => compile_project_with_assets(
            &source,
            &[],
            &[ModuleAssetSource {
                module: None,
                path: "plans/correct-address.rhai".into(),
                bytes: include_bytes!(
                    "../../../products/breg/examples/facility/plans/correct-address.rhai"
                )
                .to_vec(),
            }],
            CompileProfile::Authoring,
        )
        .is_err(),
    };
    assert!(refused, "a shared type must not carry a native pattern");
}

/// A pattern decides which input Submit accepts, so it belongs to the
/// Action's identity. An Action without one keeps the revision it had.
#[test]
fn an_input_pattern_moves_only_the_revision_of_the_action_that_declares_it() {
    let revision = |registry: &CompiledRegistry, id: &str| {
        registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == id)
            .unwrap()
            .definition_revision
            .clone()
    };
    let plain = compile_with_postal_input(POSTAL_INPUT).unwrap();
    let patterned = compile_with_postal_input(&with_pattern(PATTERN)).unwrap();
    let tighter = compile_with_postal_input(&with_pattern("^[1-9][0-9]{4}$")).unwrap();
    for action in ["register-facility", "correct-address"] {
        assert_ne!(revision(&plain, action), revision(&patterned, action));
        assert_ne!(revision(&patterned, action), revision(&tighter, action));
    }
    assert_eq!(
        revision(&plain, "deactivate-facility"),
        revision(&patterned, "deactivate-facility")
    );
}
