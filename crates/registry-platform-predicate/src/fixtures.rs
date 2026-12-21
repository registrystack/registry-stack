// SPDX-License-Identifier: Apache-2.0
//! Shared conformance fixture format and loader (#3522 D11).
//!
//! Consuming products (such as BReg's PostgreSQL conformance test) load the
//! same YAML fixture files so Rust, SQL (`WHERE`, selected boolean, `CHECK`),
//! and JSON Schema agree on every case.

use crate::ast::{parse_json_value, PredicateExpr};
use crate::typecheck::{InputSpec, NeutralType, SiteProfile, SubjectCatalog, SubjectSpec};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// One conformance fixture document.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FixtureFile {
    pub api_version: String,
    pub kind: String,
    pub cases: Vec<FixtureCase>,
}

/// One conformance test case.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FixtureCase {
    pub id: String,
    pub fields: BTreeMap<String, String>,
    #[serde(default)]
    pub inputs_schema: BTreeMap<String, FixtureInputSchema>,
    #[serde(default)]
    pub predicate: Option<Value>,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub today: Option<String>,
    #[serde(default)]
    pub inputs: Option<BTreeMap<String, registry_platform_yaml::DataLiteral>>,
    #[serde(default)]
    pub site: Option<String>,
    #[serde(default)]
    pub required_when: Option<FixtureFieldRule>,
    #[serde(default)]
    pub allowed_when: Option<FixtureFieldRule>,
    #[serde(default)]
    pub rows: Vec<FixtureRowExpectation>,
    #[serde(default)]
    pub refused: Option<String>,
    #[serde(default)]
    pub json_schema_check: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FixtureInputSchema {
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default = "default_true")]
    pub required: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FixtureFieldRule {
    pub field: String,
    pub when: Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FixtureRowExpectation {
    pub row: BTreeMap<String, registry_platform_yaml::DataLiteral>,
    pub expect: bool,
}

pub fn data_literals_to_json_map(
    map: &BTreeMap<String, registry_platform_yaml::DataLiteral>,
) -> Map<String, Value> {
    map.iter()
        .map(|(k, v)| {
            let json = match v {
                registry_platform_yaml::DataLiteral::Null => Value::Null,
                registry_platform_yaml::DataLiteral::Boolean(b) => Value::Bool(*b),
                registry_platform_yaml::DataLiteral::Number(n) => Value::Number(n.clone()),
                registry_platform_yaml::DataLiteral::String(s) => Value::String(s.clone()),
            };
            (k.clone(), json)
        })
        .collect()
}

impl FixtureCase {
    pub fn neutral_type(name: &str) -> NeutralType {
        match name {
            "boolean" => NeutralType::Boolean,
            "string" => NeutralType::String,
            "text" => NeutralType::Text,
            "vocabulary-code" => NeutralType::VocabularyCode,
            "int64" => NeutralType::Int64,
            "decimal" => NeutralType::Decimal,
            "date" => NeutralType::Date,
            "timestamp" => NeutralType::Timestamp,
            "uuid" => NeutralType::Uuid,
            "reference" => NeutralType::Reference,
            "structured" => NeutralType::Structured,
            "geometry" => NeutralType::Geometry,
            other => panic!("unknown fixture field type: {other}"),
        }
    }

    pub fn catalog(&self) -> SubjectCatalog {
        let mut catalog = SubjectCatalog::default();
        for (name, ty) in &self.fields {
            catalog
                .fields
                .insert(name.clone(), SubjectSpec::simple(Self::neutral_type(ty)));
        }
        for (name, spec) in &self.inputs_schema {
            catalog.inputs.insert(
                name.clone(),
                InputSpec {
                    ty: Self::neutral_type(&spec.ty),
                    required: spec.required,
                },
            );
        }
        catalog
    }

    pub fn profile(&self) -> SiteProfile {
        match self.site.as_deref().unwrap_or("guard") {
            "guard" => SiteProfile::guard("guard"),
            "literal" => SiteProfile::literal_fields("literal"),
            "filter" => SiteProfile::query_filter("filter"),
            "action-input" => SiteProfile::action_input_rule("action-input"),
            "evidence" => SiteProfile::evidence_output("evidence"),
            other => panic!("unknown fixture site: {other}"),
        }
    }

    pub fn parsed_predicate(&self) -> Result<Option<PredicateExpr>, String> {
        let Some(value) = &self.predicate else {
            return Ok(None);
        };
        parse_json_value(value, "predicate")
            .map(Some)
            .map_err(|d| d.code.to_owned())
    }

    pub fn parsed_today(&self) -> Option<chrono::NaiveDate> {
        self.today
            .as_deref()
            .map(|s| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").expect("valid fixture today"))
    }
}

/// Embedded core conformance fixture YAML shipped with the crate.
pub const CORE_FIXTURE_YAML: &str = include_str!("../fixtures/conformance.yaml");

/// Load the embedded conformance fixture suite via `registry-platform-yaml`.
pub fn load_core_fixtures() -> FixtureFile {
    use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader};

    const FORMAT: FormatSpec = FormatSpec {
        kind: "PlatformPredicateFixtures",
        envelope: EnvelopeRule::ApiVersionKind {
            api_versions: &[ApiVersion::current(
                "id.registrystack.org/formats/platform/predicate-fixtures/v1",
            )],
            retired_api_versions: &[],
        },
        removed_keys: &[],
    };
    Reader::new("fixtures/conformance.yaml")
        .decode::<FixtureFile>(CORE_FIXTURE_YAML.as_bytes(), &Expect::one(&FORMAT))
        .expect("core predicate fixtures decode cleanly")
        .value
}
