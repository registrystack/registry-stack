// SPDX-License-Identifier: Apache-2.0
//! Generated JSON Schemas for BReg tooling contracts.
//!
//! Each schema publishes the version and kind a reader checks along with the
//! members it accepts. The committed copies under `products/breg/generated/tools`
//! come from the `tool-schema` example and are checked by
//! `products/breg/scripts/check-tool-schemas.sh`.

use std::collections::BTreeMap;

use registry_breg::{fixtures, migration_plan};
use registry_platform_config::identity_facts::{MAXIMUM_CLAIMS, MAXIMUM_PROFILES};
use registry_platform_yaml::{ApiVersion, EnvelopeRule, FormatSpec, VersionStatus};
use schemars::generate::SchemaSettings;
use serde_json::{json, Map, Value};

use crate::{
    examples, init_from_model, test_lifecycle, ProfileArg, RankedProjectFinding,
    CTL_REPORT_API_VERSION, CTL_REPORT_KIND,
};

const SCHEMA_DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";
const SCHEMA_ID_BASE: &str = "https://id.registrystack.org/schemas/";
const CTL_REPORT_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: CTL_REPORT_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(CTL_REPORT_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

/// One published tool schema.
struct Tool {
    /// The format's name in the format registry, after its namespace.
    namespace: &'static str,
    format: &'static str,
    title: &'static str,
    spec: FormatSpec<'static>,
    members: fn() -> schemars::Schema,
}

fn tools() -> [Tool; 7] {
    [
        Tool {
            namespace: "breg",
            format: "journeys",
            title: "Base Registry Engine acceptance journeys",
            spec: fixtures::JOURNEYS_FORMAT,
            members: fixtures::journeys_schema,
        },
        Tool {
            namespace: "breg",
            format: "schema-test-credentials",
            title: "Base Registry Engine schema test credentials",
            spec: test_lifecycle::CREDENTIALS_FORMAT,
            members: test_lifecycle::credentials_schema,
        },
        Tool {
            namespace: "breg",
            format: "model-selection",
            title: "Base Registry Engine model selection",
            spec: init_from_model::SELECTION_FORMAT,
            members: init_from_model::selection_schema,
        },
        Tool {
            namespace: "breg",
            format: "example-scenarios",
            title: "Base Registry Engine example scenarios",
            spec: examples::EXAMPLE_SCENARIOS_FORMAT,
            members: examples::catalogue_schema,
        },
        Tool {
            namespace: "breg",
            format: "backup-binding",
            title: "Base Registry Engine external backup binding",
            spec: migration_plan::BACKUP_BINDING_FORMAT,
            members: migration_plan::backup_binding_schema,
        },
        Tool {
            namespace: "breg",
            format: "migration-descriptor",
            title: "Base Registry Engine reviewed migration descriptor",
            spec: migration_plan::MIGRATION_DESCRIPTOR_FORMAT,
            members: migration_plan::migration_descriptor_schema,
        },
        Tool {
            namespace: "breg",
            format: "ctl-report",
            title: "Completed BReg identity facts command report",
            spec: CTL_REPORT_FORMAT,
            members: completed_identity_facts_report_schema,
        },
    ]
}

fn completed_identity_facts_report_schema() -> schemars::Schema {
    let mut generator = SchemaSettings::draft2020_12()
        .for_serialize()
        .into_generator();
    let profile = generator.subschema_for::<ProfileArg>();
    let diagnostic = generator.subschema_for::<RankedProjectFinding<'static>>();
    let definitions = generator.take_definitions(true);
    let mut schema = json!({
        "type": "object",
        "additionalProperties": false,
        "description": "The completed report from bregctl generate identity-facts. Validation describes the report structure; its artifact metadata does not establish the path or contents of a file.",
        "required": ["ok", "command", "status", "version", "profile", "revision", "posture", "diagnostics", "artifacts", "explanation"],
        "properties": {
            "ok": {"type": "boolean", "const": true},
            "command": {"type": "string", "const": "generate"},
            "status": {"type": "string", "const": registry_cli_report::Status::Complete.as_str()},
            "version": {"type": "string", "minLength": 1},
            "profile": profile,
            "revision": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$", "minLength": 71, "maxLength": 71},
            "posture": {
                "type": "object", "additionalProperties": false,
                "required": ["value", "source"],
                "properties": {
                    "value": {"type": "string", "enum": ["production", "development"]},
                    "source": {"type": "string", "enum": ["default", "environment", "flag"]}
                }
            },
            "diagnostics": {"type": "array", "items": diagnostic},
            "artifacts": {
                "type": "array", "minItems": 1, "maxItems": 1,
                "items": {
                    "type": "object", "additionalProperties": false,
                    "required": ["path", "mediaType", "byteLength", "sha256"],
                    "properties": {
                        "path": {"type": "string", "minLength": 1},
                        "mediaType": {"type": "string", "const": "application/yaml"},
                        "byteLength": {"type": "integer", "minimum": 1, "maximum": registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES},
                        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$", "minLength": 64, "maxLength": 64}
                    }
                }
            },
            "explanation": {
                "type": "object", "additionalProperties": false,
                "required": ["identityFacts"],
                "properties": {
                    "identityFacts": {
                        "type": "object", "additionalProperties": false,
                        "required": ["accessProfiles", "claims"],
                        "properties": {
                            "accessProfiles": {"type": "integer", "minimum": 0, "maximum": MAXIMUM_PROFILES},
                            "claims": {"type": "integer", "minimum": 0, "maximum": MAXIMUM_CLAIMS}
                        }
                    }
                }
            },
            "nextSteps": {"type": "array", "minItems": 1, "items": {"type": "string"}}
        },
        "$defs": definitions
    });
    close_diagnostic_objects(&mut schema["$defs"]);
    // Positioned findings point into a bounded source or runtime document.
    // Coordinates start at one and may point just past its last character.
    let maximum_coordinate = registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES + 1;
    for definition in ["Source", "Related"] {
        let properties = &mut schema["$defs"][definition]["properties"];
        for name in ["line", "column"] {
            let coordinate = properties
                .get_mut(name)
                .expect("diagnostic source defines this coordinate");
            coordinate["minimum"] = json!(1);
            coordinate["maximum"] = json!(maximum_coordinate);
        }
    }
    schemars::Schema::try_from(schema).expect("the report schema is an object")
}

/// Saved reports require exact members even for the shared diagnostic types.
fn close_diagnostic_objects(schema: &mut Value) {
    match schema {
        Value::Object(object) => {
            if object.contains_key("properties") {
                object.insert("additionalProperties".to_owned(), Value::Bool(false));
            }
            for value in object.values_mut() {
                close_diagnostic_objects(value);
            }
        }
        Value::Array(values) => values.iter_mut().for_each(close_diagnostic_objects),
        _ => {}
    }
}

/// Every tool schema under its committed file name,
/// `<format>.<version>.schema.json`.
pub fn documents() -> Result<BTreeMap<String, String>, serde_json::Error> {
    tools()
        .into_iter()
        .map(|tool| {
            let api_version = current_api_version(&tool.spec);
            let version = api_version.rsplit('/').next().unwrap_or(api_version);
            let file = format!("{}.{version}.schema.json", tool.format);
            let identifier = format!("{SCHEMA_ID_BASE}{}/{}/{file}", tool.namespace, tool.format);
            let mut derived = serde_json::to_value((tool.members)())?;
            registry_breg::schema::refuse_null(&mut derived, "");
            let published = published(
                with_header(derived, api_version, tool.spec.kind),
                tool.title,
                &identifier,
            );
            let mut rendered = serde_json::to_string_pretty(&published)?;
            rendered.push('\n');
            Ok((file, rendered))
        })
        .collect()
}

fn current_api_version(spec: &FormatSpec<'static>) -> &'static str {
    match spec.envelope {
        EnvelopeRule::ApiVersionKind { api_versions, .. } => api_versions
            .iter()
            .find(|version| version.status == VersionStatus::Current)
            .map(|version| version.name)
            .expect("a published tool format names its current apiVersion"),
        EnvelopeRule::Exempt { .. } => {
            unreachable!("a published tool format carries the apiVersion and kind header")
        }
    }
}

/// Require the envelope in the published schema. The member definition covers
/// the body that remains after the reader checks the version and kind.
fn with_header(mut derived: Value, api_version: &str, kind: &str) -> Value {
    let Value::Object(object) = &mut derived else {
        unreachable!("a reader type derives an object schema")
    };
    let properties = object
        .entry("properties")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(properties) = properties {
        properties.insert(
            "apiVersion".to_owned(),
            json!({
                "description": "The format and version this file is written in.",
                "type": "string",
                "const": api_version,
            }),
        );
        properties.insert(
            "kind".to_owned(),
            json!({
                "description": "The kind of document this file is.",
                "type": "string",
                "const": kind,
            }),
        );
    }
    let mut required = vec![Value::from("apiVersion"), Value::from("kind")];
    if let Some(Value::Array(members)) = object.remove("required") {
        required.extend(members);
    }
    object.insert("required".to_owned(), Value::Array(required));
    derived
}

fn published(derived: Value, title: &str, identifier: &str) -> Value {
    let Value::Object(mut object) = derived else {
        unreachable!("a reader type derives an object schema")
    };
    object.insert(
        "$schema".to_owned(),
        Value::String(SCHEMA_DIALECT.to_owned()),
    );
    object.insert("$id".to_owned(), Value::String(identifier.to_owned()));
    object.insert("title".to_owned(), Value::String(title.to_owned()));
    Value::Object(object)
}
