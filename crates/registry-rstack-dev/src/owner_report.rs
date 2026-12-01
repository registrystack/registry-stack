// SPDX-License-Identifier: Apache-2.0

//! Structural read-back of bounded saved JSON reports.

use jsonschema::{
    error::ErrorIterator,
    paths::{JSONPointer, JsonPointerNode, PathChunk},
    Draft, JSONSchema, Keyword, ValidationError,
};
use registry_platform_yaml::{
    ApiVersion, Diagnostic, EnvelopeRule, Expect, FormatSpec, Reader, Report, Source,
    MAXIMUM_DOCUMENT_BYTES,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::OnceLock,
};

const CASEWORK: &str = include_str!("../../../products/casework/contracts/cli/report.schema.json");
const CASEWORK_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "CaseworkReport",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/casework/report/v1alpha2",
        )],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Format {
    CaseworkReport,
}

#[derive(Debug)]
pub(crate) struct Invalid {
    path: String,
    message: &'static str,
    position: Option<(usize, usize)>,
    schema_unavailable: bool,
}

impl Invalid {
    fn at(path: impl Into<String>, message: &'static str) -> Self {
        Self {
            path: path.into(),
            message,
            position: None,
            schema_unavailable: false,
        }
    }
}

fn parse(bytes: &[u8]) -> Result<Value, Invalid> {
    if bytes.len() > MAXIMUM_DOCUMENT_BYTES {
        return Err(Invalid::at("", "Owner report exceeds the 1 MiB limit"));
    }
    registry_platform_canonical_json::parse_json_preserving_integers(bytes).map_err(|error| {
        Invalid {
            path: String::new(),
            message: "Expected one valid JSON document with unique member names",
            position: (error.line() > 0).then_some((error.line(), error.column())),
            schema_unavailable: false,
        }
    })
}

fn decode(bytes: &[u8], format: Format) -> Result<Value, Invalid> {
    let report = parse(bytes)?;
    let expected = match format {
        Format::CaseworkReport => &CASEWORK_FORMAT,
    };
    // The JSON parser enforces the declared syntax. The shared reader checks
    // the envelope and document limits. Its diagnostics can name user input,
    // so only positions and known envelope fields reach this command's report.
    Reader::new("owner report")
        .read(bytes, &Expect::one(expected))
        .map_err(|report| {
            let mut invalid = Invalid::at(
                "",
                "Expected a valid CaseworkReport v1alpha2 envelope and document",
            );
            if let Some(first) = report.diagnostics().first() {
                if matches!(first.path.as_str(), "/kind" | "/apiVersion") {
                    invalid.path.clone_from(&first.path);
                }
                invalid.position = first
                    .source
                    .as_ref()
                    .and_then(|source| source.line.zip(source.column));
            }
            invalid
        })?;
    validate(&report, format)?;
    Ok(report)
}

fn validate(report: &Value, format: Format) -> Result<(), Invalid> {
    match format {
        Format::CaseworkReport => validate_casework(report),
    }
}

struct CaseworkSchemas {
    family: Schema,
    branches: BTreeMap<String, Schema>,
}

fn validate_casework(report: &Value) -> Result<(), Invalid> {
    static SCHEMAS: OnceLock<Option<CaseworkSchemas>> = OnceLock::new();
    let schemas = SCHEMAS.get_or_init(|| {
        let mut schema: Value = serde_json::from_str(CASEWORK).ok()?;
        let mut branches = BTreeMap::new();
        for branch in schema["oneOf"].as_array()? {
            // The generated family consists of closed branches with distinct command constants.
            if branch["additionalProperties"] != false {
                return None;
            }
            let command = branch.pointer("/properties/command/const")?.as_str()?;
            let mut branch = branch.clone();
            branch["$defs"] = schema["$defs"].clone();
            if branches
                .insert(command.to_owned(), compile(branch)?)
                .is_some()
            {
                return None;
            }
        }
        // Every selected command branch already rejects undeclared fields.
        // jsonschema 0.18 misattributes evaluated properties across the root
        // applicators, so compile the family without the redundant closure.
        if schema.as_object_mut()?.remove("unevaluatedProperties") != Some(json!(false)) {
            return None;
        }
        Some(CaseworkSchemas {
            family: compile(schema)?,
            branches,
        })
    });
    let schemas = schemas.as_ref().ok_or_else(schema_unavailable)?;
    let branch = report["command"]
        .as_str()
        .and_then(|command| schemas.branches.get(command))
        .ok_or_else(|| {
            Invalid::at(
                "/command",
                "Expected a command from the Casework report contract",
            )
        })?;
    // Validate the selected branch first to retain its field-level diagnostics.
    // The family also imposes shared completion and refusal rules at the root.
    branch.validate(report, "")?;
    schemas.family.validate(report, "")
}

fn schema_unavailable() -> Invalid {
    Invalid {
        schema_unavailable: true,
        ..Invalid::at("", "The embedded owner report schema could not be loaded")
    }
}

const MAX_DIAGNOSTIC_NODES: usize = 256;
const MAX_DIAGNOSTIC_TEXT_BYTES: usize = 16 * 1024;

struct Schema {
    validator: JSONSchema,
    document: Value,
}

impl Schema {
    fn validate(&self, value: &Value, prefix: &str) -> Result<(), Invalid> {
        if self.validator.is_valid(value) {
            return Ok(());
        }
        let fallback = || Invalid::at(prefix, "Owner report violates the selected schema");
        // The detailed validator eagerly collects child errors for array items.
        // Bound the tree and text it can inspect before requesting even one error.
        let mut nodes = MAX_DIAGNOSTIC_NODES;
        let mut text_bytes = MAX_DIAGNOSTIC_TEXT_BYTES;
        if !fits_diagnostic_budget(value, &mut nodes, &mut text_bytes) {
            return Err(fallback());
        }
        let Some(error) = self
            .validator
            .validate(value)
            .err()
            .and_then(|mut errors| errors.next())
        else {
            return Err(fallback());
        };
        let message = match error.kind {
            jsonschema::error::ValidationErrorKind::Custom { .. } => {
                "Expected a native JSON integer within the field's bounds"
            }
            _ => "Owner report violates the selected schema at this location",
        };
        Err(Invalid::at(
            self.diagnostic_path(prefix, &error.instance_path),
            message,
        ))
    }

    fn diagnostic_path(&self, prefix: &str, instance_path: &JSONPointer) -> String {
        let mut path = prefix.to_owned();
        let mut schema = &self.document;
        for part in instance_path {
            let Some(resolved) = self.resolve_path_schema(schema) else {
                break;
            };
            // Only literal properties and array items establish a safe path.
            // Dynamic map members and ambiguous schema positions end the path.
            match part {
                PathChunk::Property(name) => {
                    let Some(child) = resolved["properties"].get(name.as_ref()) else {
                        break;
                    };
                    schema = child;
                    path.push('/');
                    path.push_str(&name.replace('~', "~0").replace('/', "~1"));
                }
                PathChunk::Index(index) => {
                    let Some(child) = resolved["prefixItems"]
                        .get(*index)
                        .or_else(|| resolved.get("items"))
                    else {
                        break;
                    };
                    schema = child;
                    path.push('/');
                    path.push_str(&index.to_string());
                }
                PathChunk::Keyword(_) => break,
            }
        }
        path
    }

    fn resolve_path_schema<'a>(&'a self, mut schema: &'a Value) -> Option<&'a Value> {
        for _ in 0..16 {
            let Some(reference) = schema.get("$ref") else {
                return Some(schema);
            };
            let pointer = reference.as_str()?.strip_prefix('#')?;
            schema = self.document.pointer(pointer)?;
        }
        None
    }
}

fn fits_diagnostic_budget(value: &Value, nodes: &mut usize, text_bytes: &mut usize) -> bool {
    let Some(remaining) = nodes.checked_sub(1) else {
        return false;
    };
    *nodes = remaining;
    match value {
        Value::Array(items) => items
            .iter()
            .all(|item| fits_diagnostic_budget(item, nodes, text_bytes)),
        Value::Object(fields) => fields.iter().all(|(key, value)| {
            spend_text_budget(key, text_bytes) && fits_diagnostic_budget(value, nodes, text_bytes)
        }),
        Value::String(text) => spend_text_budget(text, text_bytes),
        _ => true,
    }
}

fn spend_text_budget(text: &str, budget: &mut usize) -> bool {
    let Some(remaining) = budget.checked_sub(text.len()) else {
        return false;
    };
    *budget = remaining;
    true
}

const EXACT_INTEGER: &str = "x-rstack-report-integer";

fn compile(mut document: Value) -> Option<Schema> {
    annotate(&mut document);
    let validator = JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .with_keyword(EXACT_INTEGER, exact_integer)
        .compile(&document)
        .ok()?;
    Some(Schema {
        validator,
        document,
    })
}

// Add integer-token checks to compiler input only. The standard validator still
// applies the generated schema and resolves references and union arms normally.
fn annotate(schema: &mut Value) {
    if schema["type"] == "integer"
        || schema["type"]
            .as_array()
            .is_some_and(|types| types.iter().any(|ty| ty == "integer"))
    {
        schema[EXACT_INTEGER] = json!(true);
    }
    for key in [
        "properties",
        "$defs",
        "patternProperties",
        "dependentSchemas",
    ] {
        if let Some(children) = schema.get_mut(key).and_then(Value::as_object_mut) {
            for child in children.values_mut() {
                annotate(child);
            }
        }
    }
    for key in ["oneOf", "anyOf", "allOf", "prefixItems"] {
        if let Some(children) = schema.get_mut(key).and_then(Value::as_array_mut) {
            for child in children {
                annotate(child);
            }
        }
    }
    for key in [
        "items",
        "additionalProperties",
        "if",
        "then",
        "else",
        "not",
        "contains",
    ] {
        if let Some(child) = schema.get_mut(key) {
            annotate(child);
        }
    }
}

fn integer(value: &Value) -> Option<i128> {
    value
        .as_u64()
        .map(i128::from)
        .or_else(|| value.as_i64().map(i128::from))
}

struct ExactInteger {
    path: JSONPointer,
    minimum: i128,
    maximum: i128,
    nullable: bool,
}

fn exact_integer<'a>(
    parent: &'a serde_json::Map<String, Value>,
    _: &'a Value,
    path: JSONPointer,
) -> Result<Box<dyn Keyword>, ValidationError<'a>> {
    let minimum = parent
        .get("minimum")
        .and_then(integer)
        .unwrap_or(i128::from(i64::MIN));
    let mut maximum = parent
        .get("maximum")
        .and_then(integer)
        .unwrap_or(i128::from(u64::MAX));
    if parent.get("format").and_then(Value::as_str) == Some("uint") {
        maximum = maximum.min(usize::MAX as i128);
    }
    let nullable = parent
        .get("type")
        .and_then(Value::as_array)
        .is_some_and(|types| types.iter().any(|ty| ty == "null"));
    Ok(Box::new(ExactInteger {
        path,
        minimum,
        maximum,
        nullable,
    }))
}

impl Keyword for ExactInteger {
    fn is_valid(&self, value: &Value) -> bool {
        (self.nullable && value.is_null())
            || integer(value).is_some_and(|n| (self.minimum..=self.maximum).contains(&n))
    }

    fn validate<'a>(&self, value: &'a Value, path: &JsonPointerNode) -> ErrorIterator<'a> {
        if self.is_valid(value) {
            Box::new(std::iter::empty())
        } else {
            Box::new(std::iter::once(ValidationError::custom(
                self.path.clone(),
                path.clone().into(),
                value,
                "Expected a bounded native integer",
            )))
        }
    }
}

pub(crate) fn check_file(path: &Path, format: Format) -> (Report, u8) {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(path);
    let bytes = file.and_then(|file| {
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("expected a regular file"));
        }
        let mut bytes = Vec::new();
        file.take(MAXIMUM_DOCUMENT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    });
    let (invalid, exit, code, remedy) = match bytes {
        Ok(bytes) => match decode(&bytes, format) {
            Ok(_) => return (Report::new(Vec::new()), 0),
            Err(error) if error.schema_unavailable => (
                error,
                crate::OPERATIONAL_FAILURE_EXIT,
                "rstack.dev.owner-report-schema-unavailable",
                "Use an rstack development host with a valid embedded owner report schema.",
            ),
            Err(error) => (
                error,
                crate::DOMAIN_REFUSAL_EXIT,
                "rstack.dev.owner-report-invalid",
                "Select the matching owner report format and capture a fresh report as JSON.",
            ),
        },
        Err(_) => (
            Invalid::at("", "Cannot read the owner report as a regular file"),
            crate::OPERATIONAL_FAILURE_EXIT,
            "rstack.dev.owner-report-unreadable",
            "Pass a readable regular JSON file to --owner-report.",
        ),
    };
    let mut diagnostic = Diagnostic::error(code, invalid.path, invalid.message, remedy);
    diagnostic.source = Some(Source {
        file: path.display().to_string(),
        line: invalid.position.map(|(line, _)| line),
        column: invalid
            .position
            .and_then(|(_, column)| (column > 0).then_some(column)),
    });
    (Report::new(vec![diagnostic]), exit)
}

#[cfg(test)]
#[path = "owner_report_tests.rs"]
mod tests;
