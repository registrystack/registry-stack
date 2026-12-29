// SPDX-License-Identifier: Apache-2.0
//! Generated JSON Schema for Base Registry Engine authoring documents.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::compiler::{AUTHORING_API_VERSION, AUTHORING_KIND};
use crate::contract::{RegistryModule, RegistryProject, MODULE_API_VERSION, MODULE_KIND};
#[cfg(feature = "runtime")]
use crate::runtime_config::runtime_config_schema;

const SCHEMA_DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

pub const REGISTRY_PROJECT_SCHEMA_FILE: &str = "registry-project.schema.json";
pub const REGISTRY_PROJECT_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/breg/project/project.v1.schema.json";
pub const REGISTRY_MODULE_SCHEMA_FILE: &str = "registry-module.schema.json";
pub const REGISTRY_MODULE_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/breg/module/module.v1.schema.json";
#[cfg(feature = "runtime")]
pub const RUNTIME_CONFIG_SCHEMA_FILE: &str = "runtime.schema.json";
#[cfg(feature = "runtime")]
pub const RUNTIME_CONFIG_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/breg/runtime/runtime.v1.schema.json";

/// Every authoring schema under its committed artifact filename.
pub fn documents() -> Result<BTreeMap<&'static str, String>, serde_json::Error> {
    let entries = [
        (
            REGISTRY_PROJECT_SCHEMA_FILE,
            "Base Registry Engine authored project",
            REGISTRY_PROJECT_SCHEMA_ID,
            project_schema()?,
        ),
        (
            REGISTRY_MODULE_SCHEMA_FILE,
            "Base Registry Engine authored module",
            REGISTRY_MODULE_SCHEMA_ID,
            module_schema()?,
        ),
    ];
    entries
        .into_iter()
        .map(|(file, title, identifier, derived)| {
            Ok((file, render(published(derived, title, identifier))?))
        })
        .collect()
}

/// Every runtime schema under its committed artifact filename.
#[cfg(feature = "runtime")]
pub fn runtime_documents() -> Result<BTreeMap<&'static str, String>, serde_json::Error> {
    let entries = [(
        RUNTIME_CONFIG_SCHEMA_FILE,
        "Base Registry Engine runtime configuration",
        RUNTIME_CONFIG_SCHEMA_ID,
        runtime_config_schema()?,
    )];
    entries
        .into_iter()
        .map(|(file, title, identifier, derived)| {
            Ok((file, render(published(derived, title, identifier))?))
        })
        .collect()
}

fn project_schema() -> Result<Value, serde_json::Error> {
    let mut derived = serde_json::to_value(schemars::schema_for!(RegistryProject))?;
    local_value_type_use_schemas(&mut derived);
    for (property, expected) in [
        ("apiVersion", AUTHORING_API_VERSION),
        ("kind", AUTHORING_KIND),
    ] {
        if let Some(member) = derived
            .pointer_mut(&format!("/properties/{property}"))
            .and_then(Value::as_object_mut)
        {
            member.insert("const".to_owned(), Value::String(expected.to_owned()));
        }
    }
    Ok(derived)
}

/// Local scalar constraints are resolved before typed decoding. Describe that
/// authored alternative beside the inline field types the compiler normalizes.
fn local_value_type_use_schemas(schema: &mut Value) {
    let Some(definitions) = schema.get_mut("$defs").and_then(Value::as_object_mut) else {
        return;
    };
    for (name, definition) in definitions.iter_mut() {
        if name.ends_with("FieldSourceSchema") {
            if let Some(properties) = definition
                .get_mut("properties")
                .and_then(Value::as_object_mut)
            {
                for (member, text) in [
                    (
                        "label",
                        "The name people see for this field. It changes no rule.",
                    ),
                    (
                        "description",
                        "What the field holds, for people who read or fill it in.",
                    ),
                ] {
                    properties.insert(
                        member.to_owned(),
                        serde_json::json!({"description":text,"$ref":"#/$defs/DisplayText"}),
                    );
                }
                properties.insert(
                    "titleField".to_owned(),
                    serde_json::json!({"type":"string"}),
                );
                if name == "ReferenceFieldSourceSchema" {
                    properties.insert("relationship".to_owned(), relationship_schema());
                }
            }
        }
    }
    let named_field = serde_json::json!({
        "type":"object", "additionalProperties":false,
        "required":["id","typeRef","classification"],
        "properties":{
            "id":{"$ref":"#/$defs/LocalId"},
            "apiName":{"type":"string"},
            "typeRef":{
                "description":"Use the type declared under this name in `valueTypes`, instead of writing `type` and its options here.",
                "$ref":"#/$defs/LocalId"
            },
            "required":{"type":"boolean","default":false},
            "classification":{"$ref":"#/$defs/Classification"},
            "label":{"$ref":"#/$defs/DisplayText"},
            "description":{"$ref":"#/$defs/DisplayText"},
            "titleField":{"type":"string"}
        }
    });
    if let Some(branches) = definitions
        .get_mut("FieldSource")
        .and_then(|field| field.get_mut("anyOf"))
        .and_then(Value::as_array_mut)
    {
        let mut persisted = named_field.clone();
        let properties = persisted["properties"]
            .as_object_mut()
            .expect("named field properties");
        properties.insert("pattern".to_owned(), serde_json::json!({"type":"string"}));
        properties.insert(
            "encrypted".to_owned(),
            serde_json::json!({"type":"boolean","default":false}),
        );
        properties.insert(
            "lookup".to_owned(),
            serde_json::json!({"$ref":"#/$defs/FieldLookupSource"}),
        );
        properties.insert(
            "validTimeRole".to_owned(),
            serde_json::json!({"$ref":"#/$defs/ValidTimeRole"}),
        );
        properties.insert("relationship".to_owned(), relationship_schema());
        branches.push(persisted);
    }
    if let Some(input) = definitions.get_mut("ActionInputSource") {
        let inline = input.take();
        let mut named_input = named_field.clone();
        named_input["properties"]
            .as_object_mut()
            .expect("named field properties")
            .insert("pattern".to_owned(), serde_json::json!({"type":"string"}));
        *input = serde_json::json!({"anyOf":[inline,named_input]});
    }
    share_member_texts(definitions);
}

fn relationship_schema() -> Value {
    serde_json::json!({
        "description":"How the reference reads from the other Record.",
        "type":"object","additionalProperties":false,
        "properties":{"inverseName":{
            "description":"What the referenced Record calls this relationship in the published metadata.",
            "type":"string","pattern":"^[a-z][A-Za-z0-9]*$"
        }}
    })
}

/// Give each field form, and each form that uses `typeRef`, the texts of the
/// members it repeats. An option of a value type is explained on
/// `FieldTypeSource`, a member every field has on `StringFieldSourceSchema`,
/// and a member every input has on `ActionInputSource`.
fn share_member_texts(definitions: &mut Map<String, Value>) {
    fn fill(form: &mut Value, texts: &Value) {
        let Some(members) = form.get_mut("properties").and_then(Value::as_object_mut) else {
            return;
        };
        for (name, member) in members {
            let text = &texts["properties"][name.as_str()]["description"];
            if text.is_string() && member.get("description").is_none() {
                member["description"] = text.clone();
            }
        }
    }

    let field = definitions["StringFieldSourceSchema"].clone();
    let input = definitions["ActionInputSource"]["anyOf"][0].clone();
    let value_types = input["oneOf"].as_array().cloned().unwrap_or_default();
    for (name, form) in definitions.iter_mut() {
        if !name.ends_with("FieldSourceSchema") {
            continue;
        }
        if let Some(value_type) = value_types.iter().find(|value_type| {
            value_type["properties"]["type"]["const"] == form["properties"]["type"]["enum"][0]
        }) {
            form["description"] = value_type["description"].clone();
            fill(form, value_type);
        }
        fill(form, &field);
    }
    if let Some(Value::Array(forms)) = definitions["FieldSource"].get_mut("anyOf") {
        for form in forms.iter_mut().filter(|form| form.get("$ref").is_none()) {
            fill(form, &field);
        }
    }
    fill(&mut definitions["ActionInputSource"]["anyOf"][1], &input);
}

/// The module schema with the header every `module.yaml` opens with. The
/// header is checked by the reader and is not a member of the module the
/// compiler reads, so the derived schema gains it here.
fn module_schema() -> Result<Value, serde_json::Error> {
    let mut derived = serde_json::to_value(schemars::schema_for!(RegistryModule))?;
    local_value_type_use_schemas(&mut derived);
    let Some(object) = derived.as_object_mut() else {
        return Ok(derived);
    };
    for (property, expected, text) in [
        (
            "apiVersion",
            MODULE_API_VERSION,
            "Names the format of this file. Only the value shown is accepted.",
        ),
        (
            "kind",
            MODULE_KIND,
            "Marks this file as a module. Only the value shown is accepted.",
        ),
    ] {
        if let Some(properties) = object.get_mut("properties").and_then(Value::as_object_mut) {
            properties.insert(
                property.to_owned(),
                serde_json::json!({"description": text, "type": "string", "const": expected}),
            );
        }
        if let Some(required) = object.get_mut("required").and_then(Value::as_array_mut) {
            required.push(Value::String(property.to_owned()));
        }
    }
    Ok(derived)
}

fn published(mut derived: Value, title: &str, identifier: &str) -> Value {
    refuse_null(&mut derived, "");
    let mut object = match derived {
        Value::Object(object) => object,
        other => {
            let mut object = Map::new();
            object.insert("$comment".to_owned(), other);
            object
        }
    };
    object.insert(
        "$schema".to_owned(),
        Value::String(SCHEMA_DIALECT.to_owned()),
    );
    object.insert("$id".to_owned(), Value::String(identifier.to_owned()));
    object.insert("title".to_owned(), Value::String(title.to_owned()));
    Value::Object(object)
}

/// The reader refuses `null` in every member (CFG-EMPTY-1), so an optional
/// member is written by leaving it out and an unset record value is stated
/// with `isNull`. This drops the `null` schemars adds to an `Option` and the
/// `default: null` it declares for one. Instance values under `default`,
/// `const`, `enum`, and `examples` are left as written. `pointer` is the
/// schema node's JSON pointer; a caller passes `""` for a document root.
pub fn refuse_null(schema: &mut Value, pointer: &str) {
    match schema {
        Value::Object(object) => {
            if object.get("default") == Some(&Value::Null) {
                object.remove("default");
            }
            if let Some(Value::Array(kinds)) = object.get_mut("type") {
                kinds.retain(|kind| kind != "null");
                if let [only] = kinds.as_slice() {
                    let only = only.clone();
                    object.insert("type".to_owned(), only);
                }
            }
            for keyword in ["anyOf", "oneOf"] {
                let Some(Value::Array(branches)) = object.get_mut(keyword) else {
                    continue;
                };
                branches.retain(|branch| branch.get("type") != Some(&Value::from("null")));
                if let [Value::Object(only)] = branches.as_slice() {
                    let only = only.clone();
                    object.remove(keyword);
                    object.extend(only);
                }
            }
            for (key, member) in object.iter_mut() {
                if matches!(key.as_str(), "default" | "const" | "enum" | "examples") {
                    continue;
                }
                refuse_null(member, &format!("{pointer}/{key}"));
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                refuse_null(item, &format!("{pointer}/{index}"));
            }
        }
        _ => {}
    }
}

fn render(value: Value) -> Result<String, serde_json::Error> {
    let mut rendered = serde_json::to_string_pretty(&value)?;
    rendered.push('\n');
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
    )]
    use std::{fs, path::Path};

    use jsonschema::{Draft, JSONSchema};
    use serde_json::Value;

    use super::{
        documents, AUTHORING_API_VERSION, AUTHORING_KIND, MODULE_API_VERSION, MODULE_KIND,
        REGISTRY_MODULE_SCHEMA_FILE, REGISTRY_MODULE_SCHEMA_ID, REGISTRY_PROJECT_SCHEMA_FILE,
        REGISTRY_PROJECT_SCHEMA_ID,
    };
    #[cfg(feature = "runtime")]
    use super::{runtime_documents, RUNTIME_CONFIG_SCHEMA_FILE, RUNTIME_CONFIG_SCHEMA_ID};
    #[cfg(feature = "runtime")]
    use crate::runtime_config::{
        parse_runtime_config, RUNTIME_CONFIG_API_VERSION, RUNTIME_CONFIG_KIND,
    };

    const ACCEPTANCE_PROJECTS: &[&str] = &[
        "asset-site-placement",
        "business",
        "inspection",
        "facility",
        "business-establishments",
    ];

    fn schema_document() -> String {
        documents()
            .expect("the Base Registry Engine authoring schema generates")
            .remove(REGISTRY_PROJECT_SCHEMA_FILE)
            .expect("the RegistryProject schema is generated")
    }

    fn compile(document: &str) -> JSONSchema {
        let value: Value = serde_json::from_str(document).expect("a generated schema is JSON");
        JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .compile(&value)
            .expect("a generated schema compiles as 2020-12")
    }

    #[cfg(feature = "runtime")]
    fn runtime_schema_document() -> String {
        runtime_documents()
            .expect("the Base Registry Engine runtime schema generates")
            .remove(RUNTIME_CONFIG_SCHEMA_FILE)
            .expect("the RuntimeConfig schema is generated")
    }

    #[cfg(feature = "runtime")]
    fn runtime_instance() -> Value {
        serde_json::json!({
            "apiVersion": RUNTIME_CONFIG_API_VERSION,
            "kind": RUNTIME_CONFIG_KIND,
            "listener": {
                "bind": "127.0.0.1:8080",
                "tlsTermination": "loopback-plaintext"
            },
            "identity": {
                "environment": "production",
                "instanceId": "registry-primary",
                "databaseId": "registry-db"
            },
            "secretProviders": {
                "environment": {},
                "file": {
                    "root": "/var/lib/breg/secrets"
                }
            },
            "database": {
                "runtimeUrlRef": "secret:env/BREG_DATABASE_URL",
                "migrationUrlRef": "secret:env/BREG_MIGRATION_DATABASE_URL",
                "pool": {
                    "maximumConnections": 4
                },
                "roles": {
                    "migration": "registry_migration",
                    "runtime": "registry_runtime"
                }
            },
            "package": {
                "root": "/var/lib/breg/package"
            },
            "authentication": {
                "oidc": {
                    "issuers": {
                        "primary": {
                            "issuer": "https://issuer.example",
                            "audience": "urn:breg:test",
                            "allowedAlgorithm": "EdDSA",
                            "accessTokenType": "JWT",
                            "scopeClaim": "scope",
                            "scopeSeparator": " ",
                            "allowedClients": "unrestricted",
                            "maximumTokenLifetimeSeconds": 300,
                            "leewayMilliseconds": 60000
                        }
                    }
                },
                "authorityClaims": {
                    "principal": "registry_principal"
                }
            },
            "audit": {
                "hashKeyRef": "secret:file/audit-key",
                "path": "/var/lib/breg/audit/audit.jsonl",
                "retentionDays": 90
            },
            "cursor": {
                "secretRef": "secret:file/cursor-key"
            }
        })
    }

    #[cfg(feature = "runtime")]
    fn valid_event_destination() -> Value {
        serde_json::json!({
            "origin": "https://hook.example",
            "path": "/events",
            "networkProfile": "production-https",
            "dnsFamily": "dual-stack-strict",
            "allowedPrivateCidrs": [],
            "hmacSha256KeyRef": "secret:file/hook-hmac",
            "classificationCeiling": "public",
            "deliveryCeilings": {
                "attemptTimeoutMilliseconds": 1000,
                "maximumAttempts": 1
            }
        })
    }

    #[cfg(feature = "runtime")]
    fn assert_schema_rejects_parser_refused_runtime(
        schema: &JSONSchema,
        label: &str,
        mutate: impl FnOnce(&mut Value),
    ) {
        let mut instance = runtime_instance();
        mutate(&mut instance);
        let raw = serde_json::to_string(&instance).expect("the mutated runtime is JSON");
        assert!(
            parse_runtime_config(
                &raw,
                registry_platform_config::DeclaredPosture {
                    posture: registry_platform_config::Posture::Production,
                    source: registry_platform_config::PostureSource::Default
                }
            )
            .is_err(),
            "{label}: parser accepted the representative invalid runtime"
        );
        assert!(
            !schema.is_valid(&instance),
            "{label}: schema accepted a runtime the parser rejects"
        );
    }

    fn acceptance_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/breg/acceptance")
    }

    fn fixture(project: &str) -> Value {
        let path = acceptance_root().join(project).join("registry.yaml");
        serde_norway::from_str(&fs::read_to_string(path).expect("the fixture exists"))
            .expect("the fixture is well-formed YAML")
    }

    fn every_document() -> Vec<(&'static str, Value)> {
        let rendered = documents().expect("the authoring schemas generate");
        #[cfg(feature = "runtime")]
        let rendered = rendered
            .into_iter()
            .chain(runtime_documents().expect("the runtime schema generates"))
            .collect::<Vec<_>>();
        rendered
            .into_iter()
            .map(|(file, document)| {
                let value = serde_json::from_str(&document).expect("a generated schema is JSON");
                (file, value)
            })
            .collect()
    }

    /// Collects the pointer of every place a schema admits `null`.
    fn null_admissions(node: &Value, pointer: &str, found: &mut Vec<String>) {
        match node {
            Value::Object(object) => {
                if object.get("default") == Some(&Value::Null) {
                    found.push(format!("{pointer}/default"));
                }
                match object.get("type") {
                    Some(Value::String(kind)) if kind == "null" => found.push(pointer.to_owned()),
                    Some(Value::Array(kinds)) if kinds.iter().any(|kind| kind == "null") => {
                        found.push(format!("{pointer}/type"));
                    }
                    _ => {}
                }
                for keyword in ["enum", "const"] {
                    let admitted = match object.get(keyword) {
                        Some(Value::Array(values)) if keyword == "enum" => {
                            values.contains(&Value::Null)
                        }
                        Some(Value::Null) => true,
                        _ => false,
                    };
                    if admitted {
                        found.push(format!("{pointer}/{keyword}"));
                    }
                }
                for (key, member) in object {
                    if matches!(key.as_str(), "default" | "const" | "enum" | "examples") {
                        continue;
                    }
                    null_admissions(member, &format!("{pointer}/{key}"), found);
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    null_admissions(item, &format!("{pointer}/{index}"), found);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn generated_schemas_admit_null_nowhere() {
        for (file, document) in every_document() {
            let mut found = Vec::new();
            null_admissions(&document, "", &mut found);
            assert!(found.is_empty(), "{file} admits null at {found:#?}");
        }
        let project: Value = serde_json::from_str(&schema_document()).expect("the schema is JSON");
        let literal =
            &project["$defs"]["Predicate"]["oneOf"][3]["properties"]["equals"]["oneOf"][0]["oneOf"];
        let scalar_types: Vec<&str> = literal
            .as_array()
            .expect("comparison scalar literal union is an array")
            .iter()
            .filter_map(|branch| branch["type"].as_str())
            .collect();
        assert_eq!(
            scalar_types,
            vec!["boolean", "integer", "string"],
            "a comparison literal is a boolean, an integer, or text"
        );
    }

    #[test]
    fn registry_project_schema_states_its_envelope_values() {
        let project: Value = serde_json::from_str(&schema_document()).expect("the schema is JSON");
        assert_eq!(
            project["properties"]["apiVersion"]["const"],
            crate::compiler::AUTHORING_API_VERSION
        );
        assert_eq!(project["properties"]["kind"]["const"], "BRegProject");
        let schema = compile(&schema_document());
        let mut instance = fixture("business");
        assert!(schema.is_valid(&instance));
        instance["kind"] = Value::String("BRegModule".to_owned());
        assert!(!schema.is_valid(&instance));
    }

    /// Collects every `schema` member: each holds an adopter's JSON Schema.
    fn embedded_schema_members<'a>(
        node: &'a Value,
        pointer: &str,
        found: &mut Vec<(String, &'a Value)>,
    ) {
        match node {
            Value::Object(object) => {
                if let Some(Value::Object(properties)) = object.get("properties") {
                    if let Some(member) = properties.get("schema") {
                        found.push((format!("{pointer}/properties/schema"), member));
                    }
                }
                for (key, member) in object {
                    embedded_schema_members(member, &format!("{pointer}/{key}"), found);
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    embedded_schema_members(item, &format!("{pointer}/{index}"), found);
                }
            }
            _ => {}
        }
    }

    fn tagged_variant_index(document: &Value, pointer: &str, tag: &str) -> Option<usize> {
        document
            .pointer(pointer)
            .and_then(Value::as_array)
            .and_then(|branches| {
                branches.iter().position(|branch| {
                    branch
                        .pointer("/properties/type/const")
                        .and_then(Value::as_str)
                        == Some(tag)
                })
            })
    }

    #[test]
    fn embedded_structured_schemas_carry_the_foreign_marker() {
        for file in [REGISTRY_PROJECT_SCHEMA_FILE, REGISTRY_MODULE_SCHEMA_FILE] {
            let document: Value =
                serde_json::from_str(&documents().expect("the authoring schemas generate")[file])
                    .expect("the schema is JSON");
            let mut found = Vec::new();
            embedded_schema_members(&document, "", &mut found);

            let mut expected =
                vec!["/$defs/StructuredFieldSourceSchema/properties/schema".to_owned()];
            for pointer in [
                "/$defs/ActionInputSource/anyOf/0/oneOf",
                "/$defs/DerivedFieldSource/oneOf",
            ] {
                let index = tagged_variant_index(&document, pointer, "structured")
                    .unwrap_or_else(|| panic!("{file}{pointer}: structured branch is missing"));
                expected.push(format!("{pointer}/{index}/properties/schema"));
            }
            expected.sort();

            let mut actual = found
                .iter()
                .map(|(pointer, _)| pointer.clone())
                .collect::<Vec<_>>();
            actual.sort();
            assert_eq!(
                actual, expected,
                "{file}: embedded schemas belong exactly to direct fields, Action inputs, and derived fields"
            );
            assert_eq!(
                tagged_variant_index(
                    &document,
                    "/$defs/ReusableValueTypeSource/oneOf",
                    "structured"
                ),
                None,
                "{file}: reusable value types remain scalar-only"
            );
            for (pointer, member) in &found {
                assert_eq!(
                    member.get("x-registry-foreign"),
                    Some(&Value::String("json-schema-2020-12".to_owned())),
                    "{file}{pointer}"
                );
            }
        }
    }

    #[test]
    fn authoring_documents_cover_projects_and_modules() {
        let documents = documents().expect("the Base Registry Engine authoring schema generates");
        assert_eq!(
            documents.keys().copied().collect::<Vec<_>>(),
            vec![REGISTRY_MODULE_SCHEMA_FILE, REGISTRY_PROJECT_SCHEMA_FILE],
        );
    }

    #[test]
    fn authoring_schemas_require_v1_and_refuse_derived_execution() {
        let derived = serde_json::json!({"id":"summary","sql":"summary.sql","key":"id"});
        let record_types = serde_json::json!({"record":{
            "primaryDataset":"registry", "route":"records", "mutationMode":"mutable", "derived":[derived]
        }});
        let documents = documents().expect("authoring schemas generate");
        for (file, mut source) in [
            (
                REGISTRY_PROJECT_SCHEMA_FILE,
                serde_json::json!({
                    "apiVersion": AUTHORING_API_VERSION, "kind": AUTHORING_KIND,
                    "project": {"id":"registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://example.test"},
                    "recordTypes": record_types,
                }),
            ),
            (
                REGISTRY_MODULE_SCHEMA_FILE,
                serde_json::json!({
                    "apiVersion": MODULE_API_VERSION, "kind": MODULE_KIND, "id":"records", "version":"1",
                    "recordTypes": record_types,
                }),
            ),
        ] {
            let schema = compile(&documents[file]);
            assert!(
                schema.is_valid(&source),
                "{file}: valid derived declaration"
            );
            let mut previous = source.clone();
            previous["apiVersion"] =
                serde_json::json!(format!("{}alpha1", source["apiVersion"].as_str().unwrap()));
            assert!(!schema.is_valid(&previous), "{file}: v1alpha1 is retired");
            source["recordTypes"]["record"]["derived"][0]["execution"] = serde_json::json!("live");
            assert!(!schema.is_valid(&source), "{file}: execution is retired");
        }
    }

    #[test]
    fn module_schema_states_its_envelope_values() {
        let document = documents()
            .expect("authoring schemas generate")
            .remove(REGISTRY_MODULE_SCHEMA_FILE)
            .expect("the module schema is generated");
        let module: Value = serde_json::from_str(&document).expect("the schema is JSON");
        assert_eq!(
            module["properties"]["apiVersion"]["const"],
            MODULE_API_VERSION
        );
        assert_eq!(module["properties"]["kind"]["const"], MODULE_KIND);
        let schema = compile(&document);
        let mut instance = serde_json::json!({
            "apiVersion": MODULE_API_VERSION, "kind": MODULE_KIND,
            "id": "records", "version": "1"
        });
        assert!(schema.is_valid(&instance));
        instance["kind"] = Value::String("BRegProject".to_owned());
        assert!(!schema.is_valid(&instance));
        for member in ["apiVersion", "kind"] {
            let mut headless = serde_json::json!({
                "apiVersion": MODULE_API_VERSION, "kind": MODULE_KIND,
                "id": "records", "version": "1"
            });
            headless
                .as_object_mut()
                .expect("the module is an object")
                .remove(member);
            assert!(!schema.is_valid(&headless), "{member}");
        }
    }

    #[test]
    fn module_schema_accepts_shipped_modules_and_rejects_unknown_fields() {
        let document = documents()
            .expect("authoring schemas generate")
            .remove(REGISTRY_MODULE_SCHEMA_FILE)
            .expect("the module schema is generated");
        let value: Value = serde_json::from_str(&document).expect("the schema is JSON");
        assert_eq!(value["$id"], REGISTRY_MODULE_SCHEMA_ID);
        let schema = compile(&document);
        for project in ACCEPTANCE_PROJECTS {
            for entry in fs::read_dir(acceptance_root().join(project).join("modules"))
                .expect("the acceptance project has modules")
            {
                let entry = entry.expect("the module entry exists");
                if !entry.file_type().expect("the entry has a type").is_dir() {
                    continue;
                }
                let path = entry.path().join("module.yaml");
                let raw = fs::read(&path).expect("the module can be read");
                crate::contract::parse_module_yaml(&raw).expect("the parser accepts the module");
                let mut instance: Value =
                    serde_norway::from_slice(&raw).expect("the module is YAML");
                assert!(schema.is_valid(&instance), "module {}", path.display());
                instance["unexpected"] = Value::Bool(true);
                assert!(!schema.is_valid(&instance));
            }
        }
        let mut extension = serde_json::json!({
            "apiVersion": MODULE_API_VERSION, "kind": MODULE_KIND,
            "id": "notifications", "version": "1.0.0",
            "extendRecordTypes": {"record": { "hooks": [{
                "phase": "after",
                "id": "record-labelled-v1", "trigger": "patched", "projection": ["label"],
                "when": {"changed": ["label"]},
                "handler": {"type":"url","destinationId": "receiver"}
            }]}}
        });
        assert!(schema.is_valid(&extension));
        extension["extendRecordTypes"]["record"]["hooks"][0]["handler"]["url"] =
            Value::String("https://example.com/events".into());
        assert!(!schema.is_valid(&extension));

        let mut module_with_entity = serde_json::json!({
            "apiVersion": MODULE_API_VERSION, "kind": MODULE_KIND,
            "id": "records", "version": "1",
            "recordTypes": {"record": { "primaryDataset": "records",
                "route": "records", "mutationMode": "create-only"
            }}
        });
        assert!(schema.is_valid(&module_with_entity));
        module_with_entity["recordTypes"]["record"]
            .as_object_mut()
            .expect("entity is an object")
            .remove("primaryDataset");
        assert!(
            !schema.is_valid(&module_with_entity),
            "module entities structurally require primaryDataset"
        );
    }

    #[test]
    fn registry_project_schema_declares_the_published_dialect_identifier_and_title() {
        let document = schema_document();
        let value: Value = serde_json::from_str(&document).expect("the schema is JSON");
        assert_eq!(
            value.get("$schema").and_then(Value::as_str),
            Some("https://json-schema.org/draft/2020-12/schema"),
        );
        assert_eq!(
            value.get("$id").and_then(Value::as_str),
            Some(REGISTRY_PROJECT_SCHEMA_ID),
        );
        assert_eq!(
            value.get("title").and_then(Value::as_str),
            Some("Base Registry Engine authored project"),
        );
        assert_eq!(value.get("additionalProperties"), Some(&Value::Bool(false)));
    }

    #[test]
    fn registry_project_schema_reproduces_byte_for_byte() {
        assert_eq!(
            documents().expect("the Base Registry Engine authoring schema generates"),
            documents().expect("the Base Registry Engine authoring schema generates again"),
        );
    }

    #[test]
    fn registry_project_schema_is_pretty_json_with_one_trailing_newline() {
        let document = schema_document();
        assert!(document.ends_with('\n') && !document.ends_with("\n\n"));
        let value: Value = serde_json::from_str(&document).expect("the schema is JSON");
        let mut rendered =
            serde_json::to_string_pretty(&value).expect("a parsed schema renders again");
        rendered.push('\n');
        assert_eq!(document, rendered);
    }

    #[test]
    fn schema_accepts_the_current_registry_yaml_fixtures() {
        let document = schema_document();
        let schema = compile(&document);
        for project in ACCEPTANCE_PROJECTS {
            assert!(
                schema.is_valid(&fixture(project)),
                "{project}/registry.yaml"
            );
        }
    }

    #[test]
    fn schema_rejects_unknown_top_level_keys() {
        let document = schema_document();
        let schema = compile(&document);
        let mut instance = fixture("asset-site-placement");
        instance["unexpected"] = Value::Bool(true);

        assert!(!schema.is_valid(&instance));
    }

    #[test]
    fn project_schema_structurally_requires_canonical_iri_and_entity_dataset() {
        let document = schema_document();
        let value: Value = serde_json::from_str(&document).expect("the schema is JSON");
        for (definition, field) in [
            (
                &value["$defs"]["RegistryIdentitySource"],
                "canonicalBaseIri",
            ),
            (
                &value["properties"]["recordTypes"]["additionalProperties"],
                "primaryDataset",
            ),
        ] {
            let required = definition["required"]
                .as_array()
                .expect("definition has required members");
            assert!(required.iter().any(|member| member == field));
            assert_eq!(definition["properties"][field]["type"], "string");
        }

        let schema = compile(&document);
        let mut missing_iri = fixture("asset-site-placement");
        missing_iri["project"]
            .as_object_mut()
            .expect("project is an object")
            .remove("canonicalBaseIri");
        assert!(!schema.is_valid(&missing_iri));

        let mut missing_dataset = fixture("asset-site-placement");
        missing_dataset["recordTypes"]["asset-item"]
            .as_object_mut()
            .expect("entity is an object")
            .remove("primaryDataset");
        assert!(!schema.is_valid(&missing_dataset));
    }

    #[test]
    fn schema_rejects_the_legacy_top_level_access_profile_vocabulary() {
        let document = schema_document();
        let schema = compile(&document);
        let mut old_purposes = fixture("asset-site-placement");
        let required_purposes = old_purposes["accessProfiles"]["asset-operator"]
            .as_object_mut()
            .expect("access profile is an object")
            .remove("requiredPurposes")
            .expect("fixture uses canonical requiredPurposes");
        old_purposes["accessProfiles"]["asset-operator"]["purposes"] = required_purposes;
        assert!(!schema.is_valid(&old_purposes));

        let mut old_actions = fixture("asset-site-placement");
        let operations = old_actions["accessProfiles"]["asset-operator"]["permissions"]["records"]
            [0]
        .as_object_mut()
        .expect("access permission is an object")
        .remove("operations")
        .expect("fixture uses canonical operations");
        old_actions["accessProfiles"]["asset-operator"]["permissions"]["records"][0]["actions"] =
            operations;
        assert!(!schema.is_valid(&old_actions));
    }

    #[test]
    fn schema_rejects_entity_local_project_access_profiles() {
        let document = schema_document();
        let schema = compile(&document);
        let mut instance = fixture("business");
        instance["recordTypes"]["legal-entity"]["accessProfiles"] = serde_json::json!({
            "entity-local-reader": {
                "principalClaim": "sub",
                "requiredScopes": ["registry.read"],
                "operations": ["get"],
                "readableFields": ["legal-name"]
            }
        });

        assert!(!schema.is_valid(&instance));
    }

    #[test]
    fn schema_requires_a_principal_claim_on_every_access_profile() {
        let document = schema_document();
        let schema = compile(&document);
        let written = fixture("business");
        assert!(written["accessProfiles"]["public-register"]["principalClaim"].is_string());
        assert!(schema.is_valid(&written));

        let mut unnamed = written;
        unnamed["accessProfiles"]["public-register"]
            .as_object_mut()
            .expect("access profile is an object")
            .remove("principalClaim");
        assert!(!schema.is_valid(&unnamed));
    }

    #[test]
    fn schema_states_a_dataset_permission_as_dataset_and_operations_only() {
        let document = schema_document();
        let schema = compile(&document);
        let facility = fixture("facility");
        let reader = "statistics-reader";
        assert!(
            facility["accessProfiles"][reader]["permissions"]["datasets"][0]["dataset"].is_string()
        );
        assert!(schema.is_valid(&facility));

        for (member, written) in [
            ("operations", serde_json::json!([])),
            ("operations", serde_json::json!(["list"])),
            ("operations", serde_json::json!(["read-releases", "list"])),
            ("rowBoundaries", serde_json::json!("unrestricted")),
            ("recordType", serde_json::json!("permit")),
        ] {
            let mut instance = facility.clone();
            instance["accessProfiles"][reader]["permissions"]["datasets"][0][member] =
                written.clone();
            assert!(
                !schema.is_valid(&instance),
                "a dataset permission with {member}: {written}"
            );
        }

        let mut entity_permission = facility.clone();
        entity_permission["accessProfiles"]["facility-operator"]["permissions"]["records"][0]
            ["operations"] = serde_json::json!(["list", "read-live"]);
        assert!(
            !schema.is_valid(&entity_permission),
            "an entity permission with a dataset operation"
        );

        for (member, written) in [
            ("live", serde_json::json!(["facility-operator"])),
            (
                "releases",
                serde_json::json!({"publisher": "statistics-publisher", "readers": ["statistics-reader"]}),
            ),
        ] {
            let mut instance = facility.clone();
            instance["statisticalDatasets"]["monthly-discharge-reports"][member] = written;
            assert!(
                !schema.is_valid(&instance),
                "a dataset that still writes {member}"
            );
        }
    }

    #[test]
    fn schema_states_permissions_as_one_list_per_kind() {
        let document = schema_document();
        let schema = compile(&document);
        let facility = fixture("facility");
        let parsed: Value = serde_json::from_str(&document).expect("the schema is JSON");
        assert!(parsed["$defs"].get("AccessPermissionSource").is_none());
        for (group, item) in [
            ("records", "EntityPermissionSource"),
            ("actions", "ActionPermissionSource"),
            ("datasets", "DatasetPermissionSource"),
        ] {
            assert_eq!(
                parsed["$defs"]["PermissionsSource"]["properties"][group]["items"],
                serde_json::json!({"$ref": format!("#/$defs/{item}")}),
                "{group} lists one kind of permission"
            );
        }

        let permissions = &facility["accessProfiles"]["facility-operator"]["permissions"];
        let entity = permissions["records"][0].clone();
        let dataset = permissions["datasets"][0].clone();

        let mut one_list = facility.clone();
        one_list["accessProfiles"]["facility-operator"]["permissions"] =
            serde_json::json!([entity.clone(), dataset.clone()]);
        assert!(
            !schema.is_valid(&one_list),
            "permissions written as one list"
        );

        for (group, misplaced) in [
            ("actions", &entity),
            ("datasets", &entity),
            ("records", &dataset),
            ("actions", &dataset),
        ] {
            let mut instance = facility.clone();
            instance["accessProfiles"]["facility-operator"]["permissions"][group] =
                serde_json::json!([misplaced.clone()]);
            assert!(
                !schema.is_valid(&instance),
                "a permission of another kind under {group}"
            );
        }

        let mut unknown_group = facility.clone();
        unknown_group["accessProfiles"]["facility-operator"]["permissions"]["entities"] =
            serde_json::json!([]);
        assert!(!schema.is_valid(&unknown_group), "an unknown group");

        let mut none = facility;
        none["accessProfiles"]["facility-operator"]["permissions"] = serde_json::json!({});
        assert!(schema.is_valid(&none), "a profile that grants nothing");
    }

    #[test]
    fn schema_accepts_geojson_and_bbox_authoring_and_rejects_duplicate_bbox_geometry() {
        let document = schema_document();
        let schema = compile(&document);
        let mut instance = fixture("asset-site-placement");
        instance["recordTypes"]["asset-item"]["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id":"location",
                "type":"crs84-point",
                "precision":6,
                "classification":"internal"
            }));
        instance["recordTypes"]["asset-item"]["geojson"] =
            serde_json::json!({"geometryField":"location"});
        instance["accessProfiles"]["asset-operator"]["permissions"]["records"][0]["readableFields"]
            .as_array_mut()
            .unwrap()
            .push(Value::String("location".to_owned()));
        instance["accessProfiles"]["asset-operator"]["permissions"]["records"][0]
            ["spatialQueries"] = serde_json::json!({
            "bbox":{
                "maximumLongitudeSpanDegrees":0.25,
                "maximumLatitudeSpanDegrees":1.5
            }
        });
        assert!(schema.is_valid(&instance));

        instance["accessProfiles"]["asset-operator"]["permissions"]["records"][0]
            ["spatialQueries"]["bbox"]["geometryField"] = Value::String("location".to_owned());
        assert!(!schema.is_valid(&instance));
    }

    #[test]
    fn schema_rejects_field_options_that_do_not_belong_to_the_field_type() {
        let document = schema_document();
        let schema = compile(&document);
        let mut instance = fixture("asset-site-placement");
        instance["recordTypes"]["asset-item"]["fields"][0]["precision"] = Value::from(2_u64);

        assert!(!schema.is_valid(&instance));
    }

    #[test]
    fn schema_rejects_missing_type_options_required_by_the_field_type() {
        let document = schema_document();
        let schema = compile(&document);
        let mut instance = fixture("asset-site-placement");
        instance["recordTypes"]["asset-item"]["fields"][0]
            .as_object_mut()
            .expect("the field is an object")
            .remove("maximumLength");

        assert!(!schema.is_valid(&instance));
    }

    #[test]
    fn schema_rejects_unknown_field_kinds() {
        let document = schema_document();
        let schema = compile(&document);
        let mut instance = fixture("asset-site-placement");
        instance["recordTypes"]["asset-item"]["fields"][0]["type"] =
            Value::String("bytes".to_owned());

        assert!(!schema.is_valid(&instance));
    }

    #[test]
    fn schema_accepts_the_minimal_tagged_event_and_webhook_shape() {
        let schema = compile(&schema_document());
        let mut instance = fixture("asset-site-placement");
        instance["recordTypes"]["asset-item"]["hooks"] = serde_json::json!([{
            "phase": "after",
            "id": "asset-created-v1",
            "trigger": "created",
            "projection": ["asset-code", "label"],
            "when": {
                "after": {"field": "asset-class", "equals": "equipment"}
            },
            "handler": {"type":"url","destinationId": "asset-operations"}
        }]);

        assert!(schema.is_valid(&instance));
    }

    #[test]
    fn schema_rejects_per_event_delivery_policy() {
        let schema = compile(&schema_document());
        let mut instance = fixture("asset-site-placement");
        instance["recordTypes"]["asset-item"]["hooks"] = serde_json::json!([{
            "phase": "after",
            "id": "asset-created-v1",
            "trigger": "created",
            "projection": ["asset-code"],
            "handler": {
                "type": "url",
                "destinationId": "asset-operations",
                "authenticationProfile": "hmac-sha256-v1"
            }
        }]);

        assert!(!schema.is_valid(&instance));
    }

    #[test]
    fn every_field_form_repeats_the_shared_member_texts() {
        let schema: Value = serde_json::from_str(&schema_document()).expect("the schema is JSON");
        let definitions = schema["$defs"].as_object().expect("definitions");
        for (name, form) in definitions {
            if !name.ends_with("FieldSourceSchema") {
                continue;
            }
            assert!(form["description"].is_string(), "{name} has no text");
            for (member, value) in form["properties"].as_object().expect("members") {
                // `id` is explained by its type, `type` by the form, and nothing
                // reads a field's `titleField`.
                if !["id", "type", "titleField"].contains(&member.as_str()) {
                    assert!(value["description"].is_string(), "{name}.{member}");
                }
            }
        }
    }

    #[test]
    fn committed_authoring_schema_matches_generated_bytes() {
        let committed = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/generated/authoring")
            .join(REGISTRY_PROJECT_SCHEMA_FILE);
        assert_eq!(
            fs::read_to_string(committed).expect("the committed schema exists"),
            schema_document(),
        );
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn runtime_schema_declares_the_published_dialect_identifier_and_title() {
        let document = runtime_schema_document();
        let value: Value = serde_json::from_str(&document).expect("the schema is JSON");
        assert_eq!(
            value.get("$schema").and_then(Value::as_str),
            Some("https://json-schema.org/draft/2020-12/schema"),
        );
        assert_eq!(
            value.get("$id").and_then(Value::as_str),
            Some(RUNTIME_CONFIG_SCHEMA_ID),
        );
        assert_eq!(
            value.get("title").and_then(Value::as_str),
            Some("Base Registry Engine runtime configuration"),
        );
        assert_eq!(value.get("additionalProperties"), Some(&Value::Bool(false)));
        assert_eq!(
            value
                .pointer("/properties/apiVersion/const")
                .and_then(Value::as_str),
            Some(RUNTIME_CONFIG_API_VERSION),
        );
        assert_eq!(
            value
                .pointer("/properties/kind/const")
                .and_then(Value::as_str),
            Some(RUNTIME_CONFIG_KIND),
        );
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn runtime_schema_publishes_only_safe_operational_defaults() {
        let document = runtime_schema_document();
        let value: Value = serde_json::from_str(&document).expect("the schema is JSON");
        for (pointer, expected) in [
            (
                "/$defs/RawPoolBounds/properties/waitTimeoutMilliseconds/default",
                Value::from(1_000_u64),
            ),
            (
                "/$defs/RawPoolBounds/properties/createTimeoutMilliseconds/default",
                Value::from(2_000_u64),
            ),
            (
                "/$defs/RawPoolBounds/properties/recycleTimeoutMilliseconds/default",
                Value::from(2_000_u64),
            ),
            (
                "/$defs/RawOidcVerifierConfig/properties/jwksCache/default/attemptTimeoutMilliseconds",
                Value::from(5_000_u64),
            ),
            (
                "/$defs/RawJwksCacheConfig/properties/cacheTtlSeconds/default",
                Value::from(600_u64),
            ),
            (
                "/$defs/RawJwksCacheConfig/properties/negativeCacheTtlSeconds/default",
                Value::from(60_u64),
            ),
            (
                "/$defs/RawJwksCacheConfig/properties/refreshCooldownSeconds/default",
                Value::from(30_u64),
            ),
            (
                "/$defs/RawJwksCacheConfig/properties/maximumDocumentBytes/default",
                Value::from(65_536_u64),
            ),
            (
                "/$defs/RawJwksCacheConfig/properties/attemptTimeoutMilliseconds/default",
                Value::from(5_000_u64),
            ),
            (
                "/$defs/RawJwksCacheConfig/properties/outageToleranceSeconds/default",
                Value::from(900_u64),
            ),
            (
                "/$defs/RawCursorConfig/properties/maximumAgeSeconds/default",
                Value::from(300_u64),
            ),
            (
                "/properties/retention/default/hookPayloadRetentionDays",
                Value::from(7_u64),
            ),
            (
                "/properties/retention/default/receiptRetentionDays",
                Value::from(7_u64),
            ),
            (
                "/properties/operationalTimeouts/default/httpRequestMilliseconds",
                Value::from(10_000_u64),
            ),
            (
                "/$defs/RawOperationalTimeouts/properties/httpRequestMilliseconds/default",
                Value::from(10_000_u64),
            ),
            (
                "/$defs/RawOperationalTimeouts/properties/shutdownGraceMilliseconds/default",
                Value::from(30_000_u64),
            ),
            (
                "/$defs/RawOperationalTimeouts/properties/recordLockMilliseconds/default",
                Value::from(5_000_u64),
            ),
            (
                "/$defs/RawOperationalTimeouts/properties/migrationLockMilliseconds/default",
                Value::from(30_000_u64),
            ),
            (
                "/$defs/RawOperationalTimeouts/properties/migrationStatementMilliseconds/default",
                Value::from(60_000_u64),
            ),
        ] {
            assert_eq!(value.pointer(pointer), Some(&expected), "{pointer}");
        }
        for pointer in [
            "/properties/destinations/default",
            "/$defs/RawDestinationsConfig/properties/hooks/default",
            "/$defs/RawAuthorityClaimsConfig/properties/purpose/default",
            "/$defs/RawRegistryDatabase/properties/password/default",
            "/$defs/RawRegistryDatabase/properties/plaintext/default",
            "/$defs/RawRegistryDatabase/properties/url/default",
            "/$defs/RawEventDestinationConfig/properties/tls/default",
            "/$defs/RawEventDestinationTlsConfig/properties/caBundleRef/default",
            "/$defs/RawEventDestinationTlsConfig/properties/clientIdentityRef/default",
            "/$defs/RawOidcVerifierConfig/properties/allowedClients/default",
            "/$defs/RawOidcVerifierConfig/properties/revokedKeyIds/default",
            "/$defs/RawOidcVerifierConfig/properties/jwksSource/default",
            "/$defs/RawOidcVerifierConfig/properties/assertionIssuers/default",
        ] {
            assert_eq!(value.pointer(pointer), None, "{pointer}");
        }
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn runtime_schema_accepts_defaulted_runtime_and_rejects_inline_database_material() {
        let schema = compile(&runtime_schema_document());
        assert!(
            schema.is_valid(&runtime_instance()),
            "minimal runtime with safe defaults validates"
        );

        for (field, value) in [
            (
                "url",
                Value::String("postgres://inline.example/db".to_owned()),
            ),
            ("password", Value::String("inline-password".to_owned())),
            ("plaintext", Value::Bool(true)),
        ] {
            let mut instance = runtime_instance();
            instance["database"][field] = value;
            assert!(!schema.is_valid(&instance), "{field}");
        }

        let mut wrong_kind = runtime_instance();
        wrong_kind["kind"] = Value::String("RegistryProject".to_owned());
        assert!(!schema.is_valid(&wrong_kind));

        let value: Value =
            serde_json::from_str(&runtime_schema_document()).expect("the schema is JSON");
        assert!(value.pointer("/$defs/RawEventDestinationConfig").is_some());
        assert!(value
            .pointer("/$defs/RawEventDestinationConfigSchema")
            .is_none());
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn runtime_schema_rejects_representative_parser_refused_values() {
        let schema = compile(&runtime_schema_document());
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "payload retention above runtime maximum",
            |instance| {
                instance["retention"] = serde_json::json!({"hookPayloadRetentionDays": 31});
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "receipt horizon above runtime maximum",
            |instance| {
                instance["retention"] = serde_json::json!({"receiptRetentionDays": 366});
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "unknown package member",
            |instance| {
                instance["package"]["trustAnchorPath"] =
                    Value::from("/etc/breg/package-trust-anchor.json");
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "instance id outside the event source grammar",
            |instance| {
                instance["identity"]["instanceId"] = Value::from("Registry Primary");
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "pool size above runtime maximum",
            |instance| {
                instance["database"]["pool"]["maximumConnections"] = Value::from(129_u64);
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "pool wait timeout above runtime maximum",
            |instance| {
                instance["database"]["pool"]["waitTimeoutMilliseconds"] = Value::from(60_001_u64);
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "SQL role identifier grammar",
            |instance| {
                instance["database"]["roles"]["runtime"] = Value::String("RegistryRuntime".into());
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "database secret reference grammar",
            |instance| {
                instance["database"]["runtimeUrlRef"] =
                    Value::String("secret:env/not_uppercase".into());
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "OIDC maximum token lifetime",
            |instance| {
                instance["authentication"]["oidc"]["issuers"]["primary"]
                    ["maximumTokenLifetimeSeconds"] = Value::from(7_201_u64);
            },
        );
        assert_schema_rejects_parser_refused_runtime(&schema, "OIDC leeway", |instance| {
            instance["authentication"]["oidc"]["issuers"]["primary"]["leewayMilliseconds"] =
                Value::from(300_001_u64);
        });
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "OIDC scope claim grammar",
            |instance| {
                instance["authentication"]["oidc"]["issuers"]["primary"]["scopeClaim"] =
                    Value::String("bad claim".into());
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "OIDC scope separator grammar",
            |instance| {
                instance["authentication"]["oidc"]["issuers"]["primary"]["scopeSeparator"] =
                    Value::String("a".into());
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "OIDC client decision omitted",
            |instance| {
                instance["authentication"]["oidc"]["issuers"]["primary"]
                    .as_object_mut()
                    .expect("the issuer entry is a mapping")
                    .remove("allowedClients");
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "OIDC client list empty",
            |instance| {
                instance["authentication"]["oidc"]["issuers"]["primary"]["allowedClients"] =
                    serde_json::json!([]);
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "OIDC client decision spelled as another word",
            |instance| {
                instance["authentication"]["oidc"]["issuers"]["primary"]["allowedClients"] =
                    Value::String("any".into());
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "OIDC client list uniqueness",
            |instance| {
                instance["authentication"]["oidc"]["issuers"]["primary"]["allowedClients"] =
                    serde_json::json!(["client-a", "client-a"]);
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "OIDC denied key list that names no key",
            |instance| {
                instance["authentication"]["oidc"]["issuers"]["primary"]["revokedKeyIds"] =
                    serde_json::json!([]);
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "OIDC assertion issuer client listed with no issuer",
            |instance| {
                instance["authentication"]["oidc"]["issuers"]["primary"]["assertionIssuers"] = serde_json::json!({
                    "registry-client": [],
                    "other-client": ["https://issuer.example"]
                });
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "OIDC assertion issuer list uniqueness",
            |instance| {
                instance["authentication"]["oidc"]["issuers"]["primary"]["assertionIssuers"] = serde_json::json!({
                    "registry-client": ["https://issuer.example", "https://issuer.example"]
                });
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "OIDC assertion issuer client key length",
            |instance| {
                let mut clients = serde_json::Map::new();
                clients.insert(
                    "c".repeat(513),
                    serde_json::json!(["https://issuer.example"]),
                );
                instance["authentication"]["oidc"]["issuers"]["primary"]["assertionIssuers"] =
                    Value::Object(clients);
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "authority claim excludes registered JWT claims",
            |instance| {
                instance["authentication"]["authorityClaims"]["principal"] =
                    Value::String("iss".into());
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "JWKS cache document size",
            |instance| {
                instance["authentication"]["oidc"]["issuers"]["primary"]["jwksCache"] =
                    serde_json::json!({"maximumDocumentBytes": 1_048_577});
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "JWKS negative cache lower bound",
            |instance| {
                instance["authentication"]["oidc"]["issuers"]["primary"]["jwksCache"] =
                    serde_json::json!({"negativeCacheTtlSeconds": 0});
            },
        );
        assert_schema_rejects_parser_refused_runtime(&schema, "cursor maximum age", |instance| {
            instance["cursor"]["maximumAgeSeconds"] = Value::from(86_401_u64);
        });
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "operational timeout upper bound",
            |instance| {
                instance["operationalTimeouts"] =
                    serde_json::json!({"migrationStatementMilliseconds": 3_600_001});
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "event destination identifier grammar",
            |instance| {
                instance["destinations"]["hooks"] =
                    serde_json::json!({"AssetOps": valid_event_destination()});
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "event destination signing secret reference grammar",
            |instance| {
                let mut destination = valid_event_destination();
                destination["hmacSha256KeyRef"] = Value::String("secret:file/".into());
                instance["destinations"]["hooks"] = serde_json::json!({"asset_ops": destination});
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "event destination attempt timeout lower bound",
            |instance| {
                let mut destination = valid_event_destination();
                destination["deliveryCeilings"]["attemptTimeoutMilliseconds"] = Value::from(99_u64);
                instance["destinations"]["hooks"] = serde_json::json!({"asset_ops": destination});
            },
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "event destination maximum attempts upper bound",
            |instance| {
                let mut destination = valid_event_destination();
                destination["deliveryCeilings"]["maximumAttempts"] = Value::from(101_u64);
                instance["destinations"]["hooks"] = serde_json::json!({"asset_ops": destination});
            },
        );
        let mut destination = valid_event_destination();
        destination["deliveryCeilings"]
            .as_object_mut()
            .expect("the ceilings are an object")
            .remove("maximumAttempts");
        let mut instance = runtime_instance();
        instance["destinations"]["hooks"] = serde_json::json!({"asset_ops": destination});
        assert!(
            schema.is_valid(&instance),
            "a destination may omit its attempt limit"
        );
        assert_schema_rejects_parser_refused_runtime(
            &schema,
            "event destination TLS requires at least one string ref",
            |instance| {
                let mut destination = valid_event_destination();
                destination["tls"] = serde_json::json!({});
                instance["destinations"]["hooks"] = serde_json::json!({"asset_ops": destination});
            },
        );
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn runtime_schema_requires_exactly_one_evidence_credential() {
        let schema = compile(&runtime_schema_document());
        let private_key_jwt = serde_json::json!({
            "tokenEndpoint": "https://issuer.example/token",
            "clientId": "action-client",
            "privateKeyRef": "secret:file/action-key",
            "assertionAudience": "https://issuer.example"
        });
        // RFC 10070 section 4: the client assertion names the issuer
        // identifier as its audience, so a private-key JWT binding states it.
        let mut without_audience = private_key_jwt.clone();
        without_audience
            .as_object_mut()
            .unwrap()
            .remove("assertionAudience");
        for (token, jwt, expected) in [
            (None, Some(without_audience), false),
            (None, None, false),
            (Some(Value::Null), Some(Value::Null), false),
            (Some(serde_json::json!("secret:file/token")), None, true),
            (None, Some(private_key_jwt.clone()), true),
            // `null` is never a value (CFG-EMPTY-1): an absent credential
            // is written by leaving its member out.
            (
                Some(serde_json::json!("secret:file/token")),
                Some(Value::Null),
                false,
            ),
            (Some(Value::Null), Some(private_key_jwt.clone()), false),
            (
                Some(serde_json::json!("secret:file/token")),
                Some(private_key_jwt),
                false,
            ),
        ] {
            let mut provider = serde_json::json!({
                "baseUrl": "https://evidence.example",
                "trustBindingId": "reviewed",
                "trustedJwksRef": "secret:file/evidence-jwks"
            });
            if let Some(token) = token {
                provider["tokenRef"] = token;
            }
            if let Some(jwt) = jwt {
                provider["privateKeyJwt"] = jwt;
            }
            let mut instance = runtime_instance();
            instance["evidenceProviders"] = serde_json::json!({"reviewed": provider});
            assert_eq!(schema.is_valid(&instance), expected, "{provider}");
        }
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn runtime_schema_reproduces_byte_for_byte() {
        assert_eq!(
            runtime_documents().expect("the Base Registry Engine runtime schema generates"),
            runtime_documents().expect("the Base Registry Engine runtime schema generates again"),
        );
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn runtime_schema_is_pretty_json_with_one_trailing_newline() {
        let document = runtime_schema_document();
        assert!(document.ends_with('\n') && !document.ends_with("\n\n"));
        let value: Value = serde_json::from_str(&document).expect("the schema is JSON");
        let mut rendered =
            serde_json::to_string_pretty(&value).expect("a parsed schema renders again");
        rendered.push('\n');
        assert_eq!(document, rendered);
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn committed_runtime_schema_matches_generated_bytes() {
        let committed = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/generated/runtime")
            .join(RUNTIME_CONFIG_SCHEMA_FILE);
        assert_eq!(
            fs::read_to_string(committed).expect("the committed runtime schema exists"),
            runtime_schema_document(),
        );
    }
}
