// SPDX-License-Identifier: Apache-2.0

//! Generated JSON Schema for the Evidence code list format.
//!
//! The schema is derived from the reader types in [`crate::codelist`], never
//! written by hand. Regenerate the committed document with:
//!
//! ```bash
//! cargo run -p registry-evidence --features schema --example codelist-schema -- \
//!   --output products/evidence/generated/codelist
//! ```
//!
//! The derived schema states the rules `read_codelist` enforces beyond the
//! types: the envelope, and from 1 to 4096 items in each list or mapping.
//! That a mapping output appears in `allowedOutputs` is a cross-member rule
//! the reader alone checks.

use std::collections::BTreeMap;

use registry_platform_yaml::ExternalId;
use schemars::generate::SchemaSettings;
use serde_json::{json, Value};

use crate::codelist::{
    CodelistDocument, CODELIST_MAXIMUM_ITEMS, EVIDENCE_CODELIST_API_VERSION, EVIDENCE_CODELIST_KIND,
};
use crate::fixture::{EVIDENCE_FIXTURE_API_VERSION, EVIDENCE_FIXTURE_KIND};

/// The committed code list schema file name.
pub const CODELIST_SCHEMA_FILE: &str = "codelist.schema.json";

/// The code list schema `$id` (CFG-SCHEMA-3).
pub const CODELIST_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/evidence/codelist/codelist.v1.schema.json";

/// Every code list schema document, by file name.
pub fn codelist_documents() -> Result<BTreeMap<&'static str, String>, serde_json::Error> {
    let mut generator = SchemaSettings::draft2020_12().into_generator();
    // A mapping key is a source code another system issues (CFG-ID-2), so the
    // schema names the shared definition beside the code spelling it reads.
    generator.subschema_for::<ExternalId>();
    let mut derived = serde_json::to_value(generator.into_root_schema_for::<CodelistDocument>())?;
    install_codelist_rules(&mut derived);
    let mut object = match derived {
        Value::Object(object) => object,
        _ => unreachable!("schemars derives a schema object for CodelistDocument"),
    };
    object.insert(
        "$schema".to_owned(),
        Value::String("https://json-schema.org/draft/2020-12/schema".to_owned()),
    );
    object.insert(
        "$id".to_owned(),
        Value::String(CODELIST_SCHEMA_ID.to_owned()),
    );
    object.insert(
        "title".to_owned(),
        Value::String("Evidence code list".to_owned()),
    );
    let mut rendered = serde_json::to_string_pretty(&Value::Object(object))?;
    rendered.push('\n');
    Ok([(CODELIST_SCHEMA_FILE, rendered)].into())
}

/// The committed fixture schema file name.
pub const FIXTURE_SCHEMA_FILE: &str = "fixture.schema.json";

/// The fixture schema `$id` (CFG-SCHEMA-3).
pub const FIXTURE_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/evidence/fixture/fixture.v1alpha1.schema.json";

/// The fixture schema derives the two existing evaluator control-key shells.
/// Synthetic source/response and value trees retain their own JSON vocabulary.
pub fn fixture_documents() -> Result<BTreeMap<&'static str, String>, serde_json::Error> {
    let mut generator = SchemaSettings::draft2020_12().into_generator();
    let reference = generator.subschema_for::<crate::fixture::shape::ReferenceFixture>();
    let coequal = generator.subschema_for::<crate::fixture::shape::CoequalFixture>();
    let mut schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": FIXTURE_SCHEMA_ID,
        "title": "Evidence fixture set",
        "type": "object",
        "required": ["apiVersion", "kind"],
        "properties": {
            "apiVersion": {"const":EVIDENCE_FIXTURE_API_VERSION},
            "kind": {"const":EVIDENCE_FIXTURE_KIND}
        },
        "if": {"properties":{"coequalAcceptanceDefinition":{"const":true}},"required":["coequalAcceptanceDefinition"]},
        "then": coequal,
        "else": reference,
        "unevaluatedProperties": false,
        "$defs": generator.take_definitions(true)
    });
    for name in ["ReferenceFixture", "CoequalFixture"] {
        let shape = &mut schema["$defs"][name];
        shape["properties"]["apiVersion"] = json!({"const":EVIDENCE_FIXTURE_API_VERSION});
        shape["properties"]["kind"] = json!({"const":EVIDENCE_FIXTURE_KIND});
        let required = shape["required"]
            .as_array_mut()
            .expect("a fixture shell has required members");
        required.push(json!("apiVersion"));
        required.push(json!("kind"));
    }
    // Publish the shared list envelope for schema navigation; the selected
    // fixture shape supplies its closed typed case items.
    let mut cases = schema["$defs"]["ReferenceFixture"]["properties"]["cases"].clone();
    cases
        .as_object_mut()
        .expect("the case list has an object schema")
        .remove("items");
    schema["properties"]["cases"] = cases;
    refuse_null_controls(&mut schema);
    let mut rendered = serde_json::to_string_pretty(&schema)?;
    rendered.push('\n');
    Ok([(FIXTURE_SCHEMA_FILE, rendered)].into())
}

/// Optional fixture controls are omitted, never written as null. Opaque JSON
/// payloads retain null and all other foreign values exactly as authored.
fn refuse_null_controls(schema: &mut Value) {
    match schema {
        Value::Object(object) => {
            if object.contains_key("x-registry-foreign") {
                return;
            }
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
                if !matches!(key.as_str(), "default" | "const" | "enum" | "examples") {
                    refuse_null_controls(member);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                refuse_null_controls(item);
            }
        }
        _ => {}
    }
}

/// State the envelope and size rules `read_codelist` enforces, in each form.
fn install_codelist_rules(schema: &mut Value) {
    let maximum = CODELIST_MAXIMUM_ITEMS;
    // The envelope is stated once at the root, where a tool that reads only
    // the root finds it, and again in each form, which is closed.
    let root = schema
        .as_object_mut()
        .expect("the code list schema is an object");
    root.insert("type".to_owned(), json!("object"));
    root.insert(
        "properties".to_owned(),
        json!({
            "apiVersion": {"const": EVIDENCE_CODELIST_API_VERSION},
            "kind": {"const": EVIDENCE_CODELIST_KIND},
        }),
    );
    root.insert("required".to_owned(), json!(["apiVersion", "kind"]));
    root.insert("unevaluatedProperties".to_owned(), json!(false));
    let forms = schema["oneOf"]
        .as_array_mut()
        .expect("the code list schema declares its forms");
    for form in forms {
        let required = form["required"]
            .as_array_mut()
            .expect("each code list form requires its members");
        required.insert(0, json!("kind"));
        required.insert(0, json!("apiVersion"));
        let properties = form["properties"]
            .as_object_mut()
            .expect("each code list form has properties");
        properties.insert(
            "apiVersion".to_owned(),
            json!({"const": EVIDENCE_CODELIST_API_VERSION}),
        );
        properties.insert("kind".to_owned(), json!({"const": EVIDENCE_CODELIST_KIND}));
        for list in ["codes", "allowedOutputs"] {
            if let Some(member) = properties.get_mut(list).and_then(Value::as_object_mut) {
                member.insert("minItems".to_owned(), json!(1));
                member.insert("maxItems".to_owned(), json!(maximum));
            }
        }
        if let Some(entries) = properties.get_mut("entries").and_then(Value::as_object_mut) {
            entries.insert("minProperties".to_owned(), json!(1));
            entries.insert("maxProperties".to_owned(), json!(maximum));
            entries.insert(
                "propertyNames".to_owned(),
                json!({"allOf": [{"$ref": "#/$defs/ExternalId"}, {"$ref": "#/$defs/Code"}]}),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
    )]
    use super::*;

    fn schema() -> Value {
        serde_json::from_str(&codelist_documents().unwrap()[CODELIST_SCHEMA_FILE]).unwrap()
    }

    #[test]
    fn codelist_schema_is_deterministic_and_identified() {
        assert_eq!(codelist_documents().unwrap(), codelist_documents().unwrap());
        let document = schema();
        assert_eq!(document["$id"], CODELIST_SCHEMA_ID);
        assert_eq!(
            document["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(
            document["properties"]["apiVersion"]["const"],
            EVIDENCE_CODELIST_API_VERSION
        );
        assert_eq!(
            document["properties"]["kind"]["const"],
            EVIDENCE_CODELIST_KIND
        );
        assert_eq!(document["required"], json!(["apiVersion", "kind"]));
        assert_eq!(document["unevaluatedProperties"], false);
        for form in document["oneOf"].as_array().expect("two forms") {
            assert_eq!(form["additionalProperties"], false);
        }
    }

    #[test]
    fn the_schema_accepts_what_the_reader_accepts_and_refuses_what_it_refuses() {
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .should_validate_formats(true)
            .compile(&schema())
            .expect("the code list schema compiles");
        const E: &str = "apiVersion: id.registrystack.org/formats/evidence/codelist/v1\nkind: EvidenceCodelist\n";
        let prefix = "urn:example:codelist:";
        let boundary = format!("{prefix}{}", "é".repeat(512 - prefix.chars().count()));
        assert!(boundary.len() > 512, "the boundary exceeds 512 UTF-8 bytes");
        let identified =
            |scalar: &str| format!("{E}uri: {scalar}\nversion: '1'\ntype: code-list\ncodes: [A]\n");
        let versioned = |version: &str| {
            let quoted = serde_json::to_string(version)
                .expect("version quotes as YAML text")
                .replace('\u{7f}', "\\u007f")
                .replace('\u{85}', "\\u0085");
            format!("{E}uri: urn:example:codelist:status\nversion: {quoted}\ntype: code-list\ncodes: [A]\n")
        };
        let cases: [(String, &str); 28] = [
            ("apiVersion: id.registrystack.org/formats/evidence/codelist/v1alpha1\nkind: EvidenceCodelist\nuri: urn:example:codelist:status\nversion: '1'\ntype: code-list\ncodes: [ACTIVE]\n".to_owned(), "refused"),
            (versioned(&"é".repeat(128)), "accepted"),
            (versioned(&"é".repeat(129)), "refused"),
            (versioned("v\0x"), "refused"),
            (versioned("v\tx"), "refused"),
            (versioned("v\nx"), "refused"),
            (versioned("v\rx"), "refused"),
            (versioned("v\u{7f}x"), "refused"),
            (versioned("v\u{85}x"), "refused"),
            (identified(&boundary), "accepted"),
            (identified(&format!("{boundary}é")), "refused"),
            (identified("'urn:example:codelist:status '"), "refused"),
            (identified("' urn:example:codelist:status'"), "refused"),
            (identified("urn:example:codelist:sta tus"), "refused"),
            (identified("\"urn:example:codelist:sta\\ttus\""), "refused"),
            (identified("\"urn:example:codelist:status\\n\""), "refused"),
            (format!("{E}uri: urn:example:codelist:status\nversion: '1'\ntype: code-list\ncodes: [ACTIVE, SUSPENDED]\n"), "accepted"),
            (
                format!("{E}uri: urn:example:codelist:map\nversion: '2026-01'\ntype: mapping\nentries:\n  R-101: NORTH\nallowedOutputs: [NORTH]\n"),
                "accepted",
            ),
            ("uri: urn:example:codelist:status\nversion: '1'\ntype: code-list\ncodes: [A]\n".to_owned(), "refused"),
            (format!("{E}uri: urn:example:codelist:status\nversion: '1'\ncodes: [A]\n"), "refused"),
            (format!("{E}id: urn:example:codelist:status\nversion: '1'\ntype: code-list\ncodes: [A]\n"), "refused"),
            (format!("{E}uri: urn:example:codelist:status\nversion: '1'\ntype: code-list\n"), "refused"),
            (
                format!("{E}uri: urn:example:codelist:status\nversion: '1'\ntype: code-list\ncodes: [A]\nentries: {{B: C}}\nallowedOutputs: [C]\n"),
                "refused",
            ),
            (format!("{E}uri: urn:example:codelist:map\nversion: '1'\ntype: mapping\nentries: {{B: C}}\n"), "refused"),
            (format!("{E}uri: urn:example:codelist:map\nversion: '1'\ntype: mapping\nentries: {{B: C}}\nallowed_outputs: [C]\n"), "refused"),
            (
                format!("{E}uri: urn:example:codelist:map\nversion: '1'\ntype: mapping\nentries: {{'-B': C}}\nallowedOutputs: [C]\n"),
                "refused",
            ),
            (format!("{E}uri: urn:example:codelist:status\nversion: '1'\ntype: code-list\ncodes: [A, A]\n"), "refused"),
            (format!("{E}uri: urn:example:codelist:status\nversion: '1'\ntype: code-list\ncodes: [-A]\nsurprise: true\n"), "refused"),
        ];
        for (text, expected) in &cases {
            let (text, expected) = (text.as_str(), *expected);
            let reader = crate::codelist::read_codelist("codelists/case.yaml", text.as_bytes());
            let instance: Value =
                serde_json::to_value(serde_norway::from_str::<serde_norway::Value>(text).unwrap())
                    .unwrap();
            let schema_accepts = validator.is_valid(&instance);
            assert_eq!(reader.is_ok(), expected == "accepted", "reader: {text}");
            assert_eq!(schema_accepts, expected == "accepted", "schema: {text}");
        }
    }

    fn fixture_validator() -> jsonschema::JSONSchema {
        let document: Value =
            serde_json::from_str(&fixture_documents().unwrap()[FIXTURE_SCHEMA_FILE]).unwrap();
        jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&document)
            .expect("the fixture schema compiles")
    }

    #[test]
    fn fixture_request_count_matches_the_offline_acquisition_budget() {
        let maximum =
            registry_adapter_engine::evidence::EvidenceLimits::default().maximum_data_operations();
        let document: Value =
            serde_json::from_str(&fixture_documents().unwrap()[FIXTURE_SCHEMA_FILE]).unwrap();
        assert_eq!(
            document["$defs"]["ReferenceExpected"]["properties"]["sourceRequestCount"]["maximum"]
                .as_u64(),
            Some(maximum),
            "an expected count cannot exceed the offline runner's acquisition budget"
        );
        let validator = fixture_validator();
        for (count, accepted) in [(0, true), (3, true), (maximum, true), (maximum + 1, false)] {
            let value = serde_json::json!({
                "apiVersion": "id.registrystack.org/formats/evidence/fixture/v1alpha1",
                "kind": "EvidenceFixture",
                "syntheticOnly": true,
                "common": {},
                "privacyExpectation": {},
                "cases": [{"id": "positive", "expected": {"sourceRequestCount": count}}]
            });
            let bytes = serde_json::to_vec(&value).unwrap();
            let actual = crate::fixture::read_fixture(
                "fixtures/case.json",
                &bytes,
                true,
                crate::config::AssuranceProfile::Local,
            );
            assert_eq!(actual.is_ok(), accepted, "reader count {count}");
            assert_eq!(validator.is_valid(&value), accepted, "schema count {count}");
        }
    }

    #[test]
    fn the_fixture_schema_accepts_what_the_reader_accepts_and_refuses_what_it_refuses() {
        let validator = fixture_validator();
        let header = "apiVersion: id.registrystack.org/formats/evidence/fixture/v1alpha1\nkind: EvidenceFixture\n";
        let complete: String = [
            "positive",
            "negative-false",
            "boundary-on",
            "missing-fact",
            "no-match",
            "ambiguous",
            "source-failure",
            "anti-reconstruction",
        ]
        .iter()
        .map(|id| format!("  - {{id: {id}}}\n"))
        .collect();
        let too_many: String = (0..257)
            .map(|n| format!("  - {{id: case-{n}}}\n"))
            .collect();
        // The blocks the offline runner reads; each grammar refuses a fixture
        // without its own.
        let blocks = "common: {}\nprivacyExpectation: {}\n";
        let privacy = "privacyExpectation: {}\n";
        let cases: Vec<(String, bool)> = vec![
            (format!("{header}syntheticOnly: true\n{blocks}cases:\n{complete}"), true),
            (format!("{header}syntheticOnly: true\n{blocks}cases:\n  - {{id: positive}}\n"), true),
            (format!("{header}syntheticOnly: true\n{privacy}common: {{observedAt: x}}\ncases:\n{complete}"), true),
            (format!("{header}syntheticOnly: true\n{privacy}common: null\ncases:\n{complete}"), false),
            (format!("{header}syntheticOnly: true\n{privacy}common: {{observedAt: null}}\ncases:\n{complete}"), false),
            (format!("{header}syntheticOnly: true\n{privacy}common: {{selectors: null}}\ncases:\n{complete}"), true),
            (format!("{header}syntheticOnly: true\n{privacy}cases:\n{complete}"), false),
            (format!("{header}syntheticOnly: true\ncommon: {{}}\ncases:\n{complete}"), false),
            (format!("{header}syntheticOnly: true\ncommon: {{}}\nprivacyExpectation: null\ncases:\n{complete}"), false),
            (format!("{header}syntheticOnly: true\ncoequalAcceptanceDefinition: true\n{privacy}cases:\n  - {{id: positive, observedAt: null}}\n"), false),
            (format!("{header}syntheticOnly: true\ncoequalAcceptanceDefinition: true\n{privacy}cases:\n  - {{id: positive, source: null, expectedValue: null}}\n"), true),
            (format!("{header}syntheticOnly: true\ncoequalAcceptanceDefinition: true\ncases:\n  - {{id: positive, source: null, expectedValue: null}}\n"), false),
            (format!("{header}syntheticOnly: true\ncoequalAcceptanceDefinition: true\n{privacy}cases:\n  - {{id: positive, expectedFacts: {{source_key: null}}}}\n"), true),
            (format!("{header}syntheticOnly: true\n{blocks}cases:\n  - {{id: positive, expected: {{sourceRequestCount: 2}}}}\n"), true),
            (format!("{header}syntheticOnly: true\n{blocks}cases:\n  - {{id: positive, expected: {{sourceRequestCount: 3}}}}\n"), true),
            (format!("{header}syntheticOnly: true\n{blocks}cases:\n  - {{id: positive, expected: {{sourceRequestCount: three}}}}\n"), false),
            ("{\"apiVersion\":\"id.registrystack.org/formats/evidence/fixture/v1alpha1\",\"kind\":\"EvidenceFixture\",\"syntheticOnly\":true,\"common\":{},\"privacyExpectation\":{},\"cases\":[{\"id\":\"positive\",\"expected\":{\"sourceRequestCount\":18446744073709551616}}]}".to_owned(), false),
            (format!("{header}{blocks}cases:\n{complete}"), false),
            (format!("{header}syntheticOnly: true\n{blocks}"), false),
            (format!("{header}syntheticOnly: true\n{blocks}cases: []\n"), false),
            (format!("{header}syntheticOnly: true\n{blocks}cases:\n{too_many}"), false),
            (format!("{header}syntheticOnly: true\n{blocks}cases:\n  - {{id: Positive}}\n"), false),
            (format!("{header}syntheticOnly: true\n{blocks}cases:\n  - {{note: no id}}\n"), false),
            (
                format!("{header}syntheticOnly: true\n{blocks}cases:\n{complete}  - {{id: extra, declaredUnresolved: false}}\n"),
                false,
            ),
            (format!("syntheticOnly: true\n{blocks}cases:\n{complete}"), false),
        ];
        for (text, expected) in cases {
            let reader = crate::fixture::read_fixture(
                "fixtures/case.yaml",
                text.as_bytes(),
                true,
                crate::config::AssuranceProfile::Local,
            );
            let instance: Value = if text.starts_with('{') {
                serde_json::from_str(&text).unwrap()
            } else {
                serde_json::to_value(serde_norway::from_str::<serde_norway::Value>(&text).unwrap())
                    .unwrap()
            };
            assert_eq!(reader.is_ok(), expected, "reader: {text}");
            assert_eq!(validator.is_valid(&instance), expected, "schema: {text}");
        }
    }

    #[test]
    fn coequal_expected_facts_schema_tracks_the_reader() {
        let validator = fixture_validator();
        let text = "apiVersion: id.registrystack.org/formats/evidence/fixture/v1alpha1\n\
                    kind: EvidenceFixture\n\
                    syntheticOnly: true\n\
                    coequalAcceptanceDefinition: true\n\
                    privacyExpectation: {}\n\
                    cases:\n\
                    \x20 - id: positive\n\
                    \x20   expectedFacts: {source_key: null, nested_fact: {foreign_key: [1, true]}}\n";
        crate::fixture::read_fixture(
            "fixtures/case.yaml",
            text.as_bytes(),
            false,
            crate::config::AssuranceProfile::Local,
        )
        .expect("the fixture reader accepts source-owned fact keys and nulls");
        let instance: Value =
            serde_json::to_value(serde_norway::from_str::<serde_norway::Value>(text).unwrap())
                .unwrap();
        assert!(validator.is_valid(&instance));
    }

    #[test]
    fn committed_fixture_schema_matches_generated_bytes() {
        let committed = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/generated/fixture")
            .join(FIXTURE_SCHEMA_FILE);
        assert_eq!(
            std::fs::read_to_string(committed).unwrap(),
            fixture_documents().unwrap()[FIXTURE_SCHEMA_FILE]
        );
    }

    #[test]
    fn committed_codelist_schema_matches_generated_bytes() {
        let generated = codelist_documents().unwrap();
        let committed = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/generated/codelist")
            .join(CODELIST_SCHEMA_FILE);
        assert_eq!(
            std::fs::read_to_string(committed).unwrap(),
            generated[CODELIST_SCHEMA_FILE]
        );
    }
}
