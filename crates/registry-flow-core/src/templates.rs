// SPDX-License-Identifier: Apache-2.0
//! Compare what a step sends to a template with what the template accepts.
//! The owners export their templates as files. No product is linked or called.
use crate::{fields::EXACT, Activity, Diagnostic, Errors, Field, Fields, Plan, Type};
use registry_platform_yaml::{
    ApiVersion, Diagnostic as Finding, EnvelopeRule, FormatSpec, UniqueList,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const DOCUMENTS_FORMAT: FormatSpec = FormatSpec {
    kind: "DocumentGenerationTemplateContracts",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/document-generation/template-contracts/v1",
        )],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};
pub const MESSAGES_FORMAT: FormatSpec = FormatSpec {
    kind: "NotificationsTemplateContracts",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/notifications/template-contracts/v1",
        )],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TemplateContracts {
    templates: Vec<Template>,
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Template {
    id: String,
    version: String,
    locales: UniqueList<String>,
    /// JSON Schema of the values. A template can declare none.
    #[serde(default)]
    data_schema: Option<Value>,
}

/// The templates of one or more owner exports.
#[derive(Default)]
pub struct Templates {
    /// Which of the two activities an export covers.
    covered: Vec<Activity>,
    found: BTreeMap<(&'static str, String, String), Template>,
}

/// Name every step that the owner exports did and did not cover.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    pub compared: BTreeSet<String>,
    pub not_compared: BTreeSet<String>,
}

fn kind(activity: Activity) -> Option<&'static str> {
    match activity {
        Activity::RenderDocument => Some("document"),
        Activity::SendMessage => Some("message"),
        _ => None,
    }
}

impl Templates {
    /// Add one bounded strict JSON export. Its kind names the product.
    pub fn add(&mut self, file: &str, bytes: &[u8]) -> Result<(), Errors> {
        // The envelope reader refuses any other kind with its position.
        let named = serde_json::from_slice::<Value>(bytes).unwrap_or_default();
        let (format, activity) = if named["kind"] == DOCUMENTS_FORMAT.kind {
            (&DOCUMENTS_FORMAT, Activity::RenderDocument)
        } else {
            (&MESSAGES_FORMAT, Activity::SendMessage)
        };
        let export = crate::native::decode::<TemplateContracts>("templates.json", bytes, format)?;
        if !self.covered.contains(&activity) {
            self.covered.push(activity);
        }
        let product = kind(activity).unwrap_or_default();
        for template in export.value.templates {
            let key = (product, template.id.clone(), template.version.clone());
            if self
                .found
                .insert(key, template.clone())
                .is_some_and(|other| other != template)
            {
                return Err(vec![Diagnostic::from(Finding::error(
                    "flow.template.ambiguous",
                    "/templates",
                    format!(
                        "Two exports describe {} version {} differently.",
                        template.id, template.version
                    ),
                    "Pass only the export of the project that this service uses.",
                ))
                .at(file)]);
            }
        }
        Ok(())
    }

    /// Compare each document and message step in the checked contracts.
    pub fn compare(&self, plan: &Plan) -> (Coverage, Errors) {
        let mut coverage = Coverage {
            compared: BTreeSet::new(),
            not_compared: BTreeSet::new(),
        };
        let mut findings = Errors::new();
        for (alias, contract) in &plan.contracts {
            let file = format!("contracts/providers/{}.json", contract.provider);
            for (name, choices) in &contract.operations {
                for (i, op) in choices.iter().enumerate() {
                    let Some(product) = kind(op.activity) else {
                        continue;
                    };
                    let label = format!("{alias}.{name}");
                    let setting = |key: &str| op.settings.get(key).cloned().unwrap_or_default();
                    let id = if product == "document" {
                        "documentType"
                    } else {
                        "template"
                    };
                    let key = (product, setting(id), setting("version"));
                    let mut found = Vec::new();
                    let schema = match self.found.get(&key) {
                        None if !self.covered.contains(&op.activity) => None,
                        None => {
                            found.push(Finding::error(
                                "flow.template.unknown",
                                format!("/settings/{id}"),
                                format!("The export has no template {} version {}.", key.1, key.2),
                                "Select a template and version of the owner project, or export that project again.",
                            ));
                            None
                        }
                        Some(template) => {
                            let locale = setting("locale");
                            if !locale.is_empty()
                                && !template.locales.is_empty()
                                && !template.locales.contains(&locale)
                            {
                                found.push(Finding::error(
                                    "flow.template.unknown",
                                    "/settings/locale",
                                    format!("The template has no locale {locale}."),
                                    "Select a locale of the template, or add it to the owner project.",
                                ));
                            }
                            template.data_schema.as_ref()
                        }
                    };
                    if let Some(schema) = schema {
                        // The host adds these to the envelope of the request.
                        let envelope = if product == "document" {
                            "issuedAt"
                        } else {
                            "application"
                        };
                        let mut sent = op.inputs.clone();
                        sent.remove(envelope);
                        names(&sent, schema, "/inputs", true, &mut found);
                        values(&sent, schema, "/inputs", &mut found);
                        coverage.compared.insert(label);
                    } else {
                        coverage.not_compared.insert(label);
                    }
                    findings.extend(found.into_iter().map(|mut finding| {
                        finding.path = format!("/operations/{name}/{i}{}", finding.path);
                        Diagnostic::from(finding).at(&file)
                    }));
                }
            }
        }
        coverage
            .compared
            .retain(|label| !coverage.not_compared.contains(label));
        (coverage, findings)
    }
}

/// An installation can map a value of the step to another name of the
/// template, and it maps every value exactly once. Refuse only what no such
/// map can repair, and point out what depends on one.
fn names(sent: &Fields, schema: &Value, at: &str, mapped: bool, found: &mut Vec<Finding>) {
    let empty = serde_json::Map::new();
    let known = schema["properties"].as_object().unwrap_or(&empty);
    let closed = schema["additionalProperties"] == false;
    let missing: Vec<&str> = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|name| !sent.contains_key(*name))
        .collect();
    let extra: Vec<&str> = sent
        .keys()
        .map(String::as_str)
        .filter(|name| !known.contains_key(*name))
        .collect();
    let free = known
        .keys()
        .filter(|name| !sent.contains_key(*name))
        .count();
    let refused = found.len();
    if missing.len() > if mapped { extra.len() } else { 0 } {
        found.push(Finding::error(
            "flow.template.mismatch",
            at,
            format!("The template requires {}, which the step does not send.", missing.join(", ")),
            "Add the value to the contract and map it in the process, or make it optional in the template.",
        ));
    }
    if closed && extra.len() > if mapped { free } else { 0 } {
        found.push(Finding::error(
            "flow.template.mismatch",
            at,
            format!(
                "The step sends {}, which the template does not accept.",
                extra.join(", ")
            ),
            "Remove the value from the contract and the process, or add it to the template.",
        ));
    }
    if found.len() == refused && (!missing.is_empty() || closed && !extra.is_empty()) {
        found.push(Finding::warning(
            "flow.template.renamed",
            at,
            format!(
                "The step sends {}. The template expects {}.",
                if extra.is_empty() { "no other value".into() } else { extra.join(", ") },
                if missing.is_empty() { "other optional names".into() } else { missing.join(", ") },
            ),
            "Use the same names on both sides. Otherwise the installation has to map one to the other.",
        ));
    }
}

/// Compare the values with equal names. Patterns and formats stay with the
/// template's owner.
fn values(sent: &Fields, schema: &Value, at: &str, found: &mut Vec<Finding>) {
    let required = |name: &str| {
        schema["required"]
            .as_array()
            .is_some_and(|all| all.iter().any(|v| v == name))
    };
    for (name, field) in sent {
        let Some(accepted) = schema["properties"].get(name) else {
            continue;
        };
        let at = format!("{at}/{name}");
        let issue = if field.optional && required(name) {
            Some("The template requires this value, but the step can leave it out.".to_owned())
        } else {
            mismatch(field, accepted)
        };
        if let Some(issue) = issue {
            found.push(Finding::error(
                "flow.template.mismatch",
                at,
                issue,
                "Give the template and the contract the same type and limits.",
            ));
        } else if let Some(items) = &field.items {
            let row = &accepted["items"];
            if row.is_object() {
                names(items, row, &format!("{at}/items"), false, found);
                values(items, row, &format!("{at}/items"), found);
            }
        }
    }
}

/// The first way in which a legal value of the step breaks the schema.
fn mismatch(field: &Field, schema: &Value) -> Option<String> {
    let sent = match field.kind {
        Type::Integer if field.minimum_text.is_none() => "integer",
        Type::Boolean => "boolean",
        Type::Collection => "array",
        _ => "string",
    };
    let accepts = |v: &Value| v == sent || sent == "integer" && v == "number";
    let typed = match &schema["type"] {
        Value::Null => true,
        Value::Array(all) => all.iter().any(accepts),
        one => accepts(one),
    };
    if !typed {
        return Some(format!(
            "The step sends the JSON type {sent}, which the template does not accept."
        ));
    }
    let limit = |name: &str| schema[name].as_i64();
    // Lengths and ranges of everything the contract lets through.
    let (low, high, least, most) = match field.kind {
        Type::Integer if sent == "integer" => {
            let (low, high) = field.bounds().unwrap_or((-EXACT, EXACT));
            (low, high, "minimum", "maximum")
        }
        Type::String => (
            i64::from(field.minimum_chars()),
            field.maximum_chars().map_or(i64::MAX, i64::from),
            "minLength",
            "maxLength",
        ),
        Type::Code => {
            let lengths = || field.codes.iter().map(|c| c.as_str().len() as i64);
            (
                lengths().min().unwrap_or(0),
                lengths().max().unwrap_or(0),
                "minLength",
                "maxLength",
            )
        }
        Type::Date => (10, 10, "minLength", "maxLength"),
        Type::Collection => (
            0,
            field.maximum_items.map_or(i64::MAX, |n| i64::from(n.get())),
            "minItems",
            "maxItems",
        ),
        _ => (0, 0, "", ""),
    };
    if limit(least).is_some_and(|n| low < n) {
        return Some(format!(
            "The template needs at least {} ({least}), and the step can send {low}.",
            schema[least]
        ));
    }
    if limit(most).is_some_and(|n| high > n) {
        return Some(format!(
            "The template takes at most {} ({most}), and the step can send {high}.",
            schema[most]
        ));
    }
    if let Some(choices) = schema["enum"].as_array() {
        let legal = match field.kind {
            Type::Code => field
                .codes
                .iter()
                .all(|code| choices.contains(&json!(code.as_str()))),
            Type::Boolean => [json!(true), json!(false)]
                .iter()
                .all(|v| choices.contains(v)),
            _ => false,
        };
        if !legal {
            return Some(
                "The template accepts a fixed list, and the step can send another value.".into(),
            );
        }
    }
    None
}
