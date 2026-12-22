// SPDX-License-Identifier: Apache-2.0

use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::{parse_project_json, DerivedFieldSource, FieldSource};
use registry_breg::generated_ddl::field_pattern_constraint_name;
use serde_json::json;

fn project(pattern: Option<&str>) -> registry_breg::contract::RegistryProject {
    let mut value = json!({"datasets":{"records": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
        "project":{"id":"native-patterns","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://patterns.example.test"},
        "manifestProjection":{
            "accessProfile":"reader","classificationCeiling":"internal",
            "catalog":{"baseUrl":"https://patterns.example.test","title":"Native patterns","publisher":{"id":"authority","name":"Authority"}},
            "authorities":[{"id":"authority","name":"Authority"}],
            "publicServices":[{"id":"service","title":"Registry","competentAuthority":"authority"}],
            "datasets":[{"id":"records","title":"Records"}],
            "dataServices":[{"id":"api","title":"API","endpointUrl":"https://patterns.example.test/v1","servesDatasets":["records"]}]
        },
        "recordTypes":{"entry": {"primaryDataset":"records","route":"entries","mutationMode":"mutable","classification":"internal",
            "fields":[{"id":"identifier","type":"string","maximumLength":100,"classification":"internal"}]}},
        "accessProfiles":{"reader": {"default":true,"principalClaim":"sub","requiredScopes":"unrestricted","permissions":{"records":[{"recordType":"entry","operations":["get","list"],"readableFields":["identifier"],"rowBoundaries":"unrestricted"}]}}}
    });
    if let Some(pattern) = pattern {
        value["recordTypes"]["entry"]["fields"][0]["pattern"] = json!(pattern);
    }
    parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()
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

#[test]
fn native_pattern_is_persisted_bounded_and_served_only_when_portable() {
    let pattern = r"^[0-9]{13}$";
    let registry =
        compile_project(&project(Some(pattern)), &[], CompileProfile::Authoring).unwrap();
    let entity = &registry.entities()["entry"];
    assert_eq!(
        entity.fields["identifier"].pattern.as_deref(),
        Some(pattern)
    );
    let statement = registry
        .ddl()
        .statements
        .iter()
        .find(|s| s.id == "entity.entry.field.identifier.pattern")
        .unwrap();
    assert!(statement
        .sql
        .starts_with("SELECT '' ~ E'^[0-9]{13}$'; ALTER TABLE"));
    assert!(statement
        .sql
        .contains(&field_pattern_constraint_name("entry", "identifier")));
    assert!(!statement.sql.contains("NOT VALID"));
    for path in [
        "generated/schemas/entry.schema.json",
        "generated/openapi.json",
    ] {
        let documents = served_documents(&registry);
        let (_, document) = documents.iter().find(|(found, _)| found == path).unwrap();
        let mut found = Vec::new();
        served_patterns(document, "identifier", &mut found);
        assert!(!found.is_empty(), "{path} must serve the portable pattern");
        assert!(
            found.iter().all(|served| *served == pattern),
            "{path}: {found:?}"
        );
    }

    let postgres_only = r"^[[:digit:]]{13}$";
    let registry = compile_project(
        &project(Some(postgres_only)),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap();
    let documents = served_documents(&registry);
    for (path, document) in &documents {
        assert!(
            !document.to_string().contains("[[:digit:]]"),
            "{path} must not carry a PostgreSQL-only expression"
        );
    }
    let (_, schema) = documents
        .iter()
        .find(|(path, _)| path == "generated/schemas/entry.schema.json")
        .unwrap();
    assert_eq!(
        schema["x-registry-serverChecked"],
        json!(["identifier.pattern"])
    );
    // Compilation is deliberately structural: only PostgreSQL validates ARE syntax.
    assert!(compile_project(&project(Some("[")), &[], CompileProfile::Authoring).is_ok());
    assert!(compile_project(&project(Some("")), &[], CompileProfile::Authoring).is_ok());
    {
        let invalid = "x".repeat(4097);
        let error =
            compile_project(&project(Some(&invalid)), &[], CompileProfile::Authoring).unwrap_err();
        assert!(error
            .diagnostics()
            .iter()
            .any(|d| d.code == "breg.field.pattern-bounds-invalid"));
        assert!(!format!("{error:?}").contains(&invalid));
    }
    let mut source = serde_json::to_value(project(None)).unwrap();
    source["recordTypes"]["entry"]["fields"][0]["pattern"] = json!("a\0b");
    let failure = parse_project_json(&serde_json::to_vec(&source).unwrap())
        .expect_err("control characters are refused by the authored source reader");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "yaml.control-character"));
    assert!(!format!("{failure:?}").contains("a\0b"));
}

#[test]
fn patterns_are_rejected_on_derived_and_non_string_fields_and_safely_quoted() {
    for kind in ["boolean", "int64", "uuid", "date"] {
        assert!(serde_json::from_value::<FieldSource>(
            json!({"id":"value","type":kind,"classification":"internal","pattern":"x"})
        )
        .is_err());
    }
    assert!(serde_json::from_value::<DerivedFieldSource>(json!({"id":"value","type":"string","maximumLength":20,"classification":"internal","pattern":"x"})).is_err());
    let pattern = "a'\\b";
    let registry =
        compile_project(&project(Some(pattern)), &[], CompileProfile::Authoring).unwrap();
    let sql = &registry
        .ddl()
        .statements
        .iter()
        .find(|s| s.id == "entity.entry.field.identifier.pattern")
        .unwrap()
        .sql;
    assert!(sql.contains("E'a''\\\\b'"));
    assert!(field_pattern_constraint_name("entry", "identifier").len() <= 63);
}

#[cfg(feature = "runtime")]
#[test]
fn native_pattern_evolution_has_stable_identity_and_explicit_reviewed_changes() {
    use registry_breg::package::{
        change_set_to_applicable_migration_plan, compiled_registry_change_set,
        CompiledRegistryChangeClass as Class, CompiledRegistryChangeCode as Code,
    };
    let compile = |p| compile_project(&project(p), &[], CompileProfile::Authoring).unwrap();
    let base = compile(None);
    let added = compile(Some("[0-9]"));
    let changed = compile(Some("^[0-9]{13}$"));
    let prior = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let changes = compiled_registry_change_set(&base, &added, prior);
    assert!(changes
        .changes
        .iter()
        .any(|c| c.code == Code::FieldPatternAdded && c.class == Class::CompatibleAdditive));
    let plan = change_set_to_applicable_migration_plan(&changes).unwrap();
    assert!(plan
        .statements
        .iter()
        .any(|s| s.id == "entity.entry.field.identifier.pattern"));
    assert_eq!(
        added.physical_names().entities["entry"].constraints["pattern:identifier"],
        changed.physical_names().entities["entry"].constraints["pattern:identifier"]
    );
    for (from, to, code) in [
        (&added, &changed, Code::FieldPatternChanged),
        (&changed, &base, Code::FieldPatternRemoved),
    ] {
        let changes = compiled_registry_change_set(from, to, prior);
        assert!(changes
            .changes
            .iter()
            .any(|c| c.code == code && c.class == Class::DestructiveOrIrreversible));
        assert!(change_set_to_applicable_migration_plan(&changes).is_err());
    }
    assert!(compiled_registry_change_set(&added, &added, prior)
        .changes
        .is_empty());
}
