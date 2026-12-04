// SPDX-License-Identifier: Apache-2.0

//! Structural read-back of bounded saved JSON reports.

use jsonschema::{
    error::{ErrorIterator, ValidationErrorKind},
    paths::{JSONPointer, JsonPointerNode, PathChunk},
    Draft, JSONSchema, Keyword, ValidationError,
};
use registry_platform_yaml::{
    escape_pointer_segment, ApiVersion, Diagnostic, Document, EnvelopeRule, Expect, FormatSpec,
    Reader, Report, RetiredApiVersion, Severity, Source, MAXIMUM_DOCUMENT_BYTES,
};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::OnceLock,
};

const CASEWORK: &str = include_str!("../../../products/casework/contracts/cli/report.schema.json");
const BREG_IDENTITY_FACTS: &str =
    include_str!("../../../products/breg/generated/tools/ctl-report.v1alpha1.schema.json");
pub(super) const CASEWORK_REPORT_API_VERSION: &str =
    "id.registrystack.org/formats/casework/report/v1";
const CASEWORK_REPORT_REMEDY: &str =
    "Capture a fresh caseworkctl JSON report with apiVersion id.registrystack.org/formats/casework/report/v1.";
const CASEWORK_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "CaseworkReport",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(CASEWORK_REPORT_API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: "id.registrystack.org/formats/casework/report/v1alpha2",
            replacement: CASEWORK_REPORT_REMEDY,
        }],
    },
    removed_keys: &[],
};
const BREG_REPORT_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "BRegCtlReport",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
        )],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Format {
    CaseworkReport,
    BregIdentityFactsReport,
}

impl Format {
    fn spec(self) -> &'static FormatSpec<'static> {
        match self {
            Self::CaseworkReport => &CASEWORK_FORMAT,
            Self::BregIdentityFactsReport => &BREG_REPORT_FORMAT,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Invalid {
    path: String,
    code: &'static str,
    message: Cow<'static, str>,
    position: Option<(usize, usize)>,
    schema_unavailable: bool,
}

impl Invalid {
    fn at(path: impl Into<String>, message: &'static str) -> Self {
        Self {
            path: path.into(),
            code: "rstack.dev.owner-report-invalid",
            message: Cow::Borrowed(message),
            position: None,
            schema_unavailable: false,
        }
    }

    fn into_report(self, file: &str, format: Format) -> (Report, u8) {
        let (exit, code, remedy) = if self.schema_unavailable {
            (
                crate::OPERATIONAL_FAILURE_EXIT,
                "rstack.dev.owner-report-schema-unavailable",
                "Use an rstack development host with a valid embedded owner report schema.",
            )
        } else {
            (crate::DOMAIN_REFUSAL_EXIT, self.code, FORMAT_REMEDY)
        };
        let mut diagnostic = Diagnostic::error(code, self.path, self.message, remedy);
        diagnostic.artifact = Some(format.spec().kind.to_owned());
        diagnostic.source = Some(Source {
            file: file.to_owned(),
            line: self.position.map(|(line, _)| line),
            column: self
                .position
                .and_then(|(_, column)| (column > 0).then_some(column)),
        });
        let mut report = Report::new(vec![diagnostic]);
        report.set_files_checked(1);
        (report, exit)
    }
}

fn parse(bytes: &[u8]) -> Result<Value, Invalid> {
    if bytes.len() > MAXIMUM_DOCUMENT_BYTES {
        return Err(Invalid::at("", "Owner report exceeds the 1 MiB limit"));
    }
    registry_platform_canonical_json::parse_json_preserving_integers(bytes).map_err(|error| {
        Invalid {
            position: parse_position(bytes, error.line(), error.column()),
            ..Invalid::at(
                "",
                "Expected one valid JSON document with unique member names",
            )
        }
    })
}

fn parse_position(bytes: &[u8], line: usize, byte_column: usize) -> Option<(usize, usize)> {
    let line_bytes = bytes
        .split(|byte| *byte == b'\n')
        .nth(line.checked_sub(1)?)?;
    let prefix = &line_bytes[..byte_column.saturating_sub(1).min(line_bytes.len())];
    Some((line, String::from_utf8_lossy(prefix).chars().count() + 1))
}

fn check_bytes(file: &str, bytes: &[u8], format: Format) -> (Report, u8) {
    let report = match parse(bytes) {
        Ok(report) => report,
        Err(error) => return error.into_report(file, format),
    };
    // The JSON parser enforces the declared syntax. The shared reader checks
    // the envelope and retains positions for every schema diagnostic.
    let document = match Reader::new(file).read(bytes, &Expect::one(format.spec())) {
        Ok(document) => document,
        Err(mut report) => {
            redact_structure(&mut report, format);
            return (report, crate::DOMAIN_REFUSAL_EXIT);
        }
    };
    let issues = match validate(&report, format, Some(&document)) {
        Ok(issues) => issues,
        Err(error) => return error.into_report(file, format),
    };
    let mut report = document.report_with(issues.into_iter().map(|issue| {
        let mut diagnostic = document.diagnostic_at_value(
            Severity::Error,
            issue.code,
            &issue.path,
            &issue.message,
            FORMAT_REMEDY,
        );
        if let (Some((line, column)), Some(source)) = (issue.position, &mut diagnostic.source) {
            source.line = Some(line);
            source.column = Some(column);
        }
        diagnostic
    }));
    redact_warnings(&mut report);
    let exit = u8::from(report.has_errors());
    (report, exit)
}

const FORMAT_REMEDY: &str =
    "Select the matching owner report format and capture a fresh report as JSON.";

fn redact_structure(report: &mut Report, format: Format) {
    let message = match format {
        Format::CaseworkReport => "Expected a valid CaseworkReport v1 envelope and document",
        Format::BregIdentityFactsReport => {
            "Expected a valid BRegCtlReport v1alpha1 envelope and document"
        }
    };
    for diagnostic in report.diagnostics_mut() {
        if diagnostic.code == "config.too-many-problems" {
            continue;
        }
        if !matches!(diagnostic.path.as_str(), "/kind" | "/apiVersion") {
            diagnostic.path.clear();
        }
        diagnostic.message = message.to_owned();
        diagnostic.suggested_action = if format == Format::CaseworkReport
            && diagnostic.code == "config.retired-api-version"
        {
            CASEWORK_REPORT_REMEDY.to_owned()
        } else {
            FORMAT_REMEDY.to_owned()
        };
        diagnostic.related.clear();
    }
}

fn redact_warnings(report: &mut Report) {
    for diagnostic in report.diagnostics_mut() {
        if diagnostic.severity == Severity::Warning {
            diagnostic.path.clear();
            diagnostic.message = "Owner report uses a deprecated document form".to_owned();
            diagnostic.suggested_action = FORMAT_REMEDY.to_owned();
            diagnostic.related.clear();
        }
    }
}

fn validate(
    report: &Value,
    format: Format,
    document: Option<&Document>,
) -> Result<Vec<Invalid>, Invalid> {
    match format {
        Format::CaseworkReport => validate_casework(report, document),
        Format::BregIdentityFactsReport => {
            static SCHEMA: OnceLock<Option<Schema>> = OnceLock::new();
            let schema = SCHEMA
                .get_or_init(|| compile(serde_json::from_str(BREG_IDENTITY_FACTS).ok()?))
                .as_ref()
                .ok_or_else(schema_unavailable)?;
            Ok(schema.issues(report, "", document))
        }
    }
}

struct CaseworkSchemas {
    family: Schema,
    branches: BTreeMap<String, Schema>,
}

fn validate_casework(report: &Value, document: Option<&Document>) -> Result<Vec<Invalid>, Invalid> {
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
        .and_then(|command| schemas.branches.get(command));
    let Some(branch) = branch else {
        return Ok(vec![Invalid::at(
            if report.get("command").is_some() {
                "/command"
            } else {
                ""
            },
            "Expected a command from the Casework report contract",
        )]);
    };
    // Validate the selected branch first to retain its field-level diagnostics.
    // The family also imposes shared completion and refusal rules at the root.
    let issues = branch.issues(report, "", document);
    if issues.is_empty() {
        Ok(schemas.family.issues(report, "", document))
    } else {
        Ok(issues)
    }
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
    fn issues(&self, value: &Value, prefix: &str, document: Option<&Document>) -> Vec<Invalid> {
        if self.validator.is_valid(value) {
            return Vec::new();
        }
        let fallback = || Invalid::at(prefix, "Owner report violates the selected schema");
        // Detailed validation eagerly collects child errors for array items.
        let mut nodes = MAX_DIAGNOSTIC_NODES;
        let mut text_bytes = MAX_DIAGNOSTIC_TEXT_BYTES;
        if !fits_diagnostic_budget(value, &mut nodes, &mut text_bytes) {
            return vec![fallback()];
        }
        let Err(errors) = self.validator.validate(value) else {
            return vec![fallback()];
        };
        let mut issues = Vec::new();
        let mut seen = BTreeSet::new();
        for error in errors {
            let (path, instance_schema) = self.diagnostic_path(prefix, &error.instance_path);
            let raw_parent = error.instance_path.to_string();
            if let ValidationErrorKind::AdditionalProperties { unexpected } = &error.kind {
                for key in unexpected {
                    // Use the unknown key to locate it, then report only the safe parent.
                    let raw = format!("{raw_parent}/{}", escape_pointer_segment(key));
                    let position = document
                        .and_then(|doc| doc.key_span_of(&raw))
                        .map(|span| (span.start.line, span.start.column));
                    let issue = Invalid {
                        code: "config.unknown-key",
                        position,
                        ..Invalid::at(
                            path.clone(),
                            "Owner report contains a member outside the selected schema",
                        )
                    };
                    issues.push(issue);
                }
                continue;
            }
            let mut issue = Invalid::at(
                path,
                "Owner report violates the selected schema at this location",
            );
            issue.position = document
                .and_then(|doc| doc.span_of(&raw_parent))
                .map(|span| (span.start.line, span.start.column));
            match &error.kind {
                ValidationErrorKind::Minimum { .. }
                | ValidationErrorKind::Maximum { .. }
                | ValidationErrorKind::Custom { .. } => {
                    if let Some((minimum, maximum)) =
                        self.error_integer_bounds(&error, instance_schema)
                    {
                        issue.code = if integer(&error.instance).is_some() {
                            "config.out-of-range"
                        } else {
                            "config.wrong-type"
                        };
                        issue.message =
                            format!("Expected a JSON integer from {minimum} to {maximum}").into();
                    }
                }
                ValidationErrorKind::Required { property } => {
                    issue.code = "config.missing-key";
                    if let Some(key) = property.as_str() {
                        issue.message = format!("Owner report requires the {key} member").into();
                    }
                    issue.position = document
                        .and_then(|doc| doc.key_span_of(&raw_parent))
                        .map(|span| (span.start.line, span.start.column))
                        .or(issue.position);
                }
                _ => {}
            }
            if seen.insert((
                issue.path.clone(),
                issue.position,
                issue.code,
                issue.message.clone(),
            )) {
                issues.push(issue);
            }
        }
        issues
    }

    fn error_integer_bounds(
        &self,
        error: &ValidationError<'_>,
        instance_schema: Option<&Value>,
    ) -> Option<(i128, i128)> {
        let schema_path = error.schema_path.to_string();
        // A validator can report the path through a reference rather than the
        // definition that holds the bounds. Use the instance schema when the
        // path resolves entirely through declared properties and array items.
        let reported = schema_path
            .rsplit_once('/')
            .and_then(|(parent, _)| self.document.pointer(parent));
        [reported, instance_schema]
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .find(|schema| schema.contains_key(EXACT_INTEGER))
            .map(exact_integer_bounds)
    }

    fn diagnostic_path(
        &self,
        prefix: &str,
        instance_path: &JSONPointer,
    ) -> (String, Option<&Value>) {
        let mut path = prefix.to_owned();
        let mut schema = &self.document;
        for part in instance_path {
            let Some(resolved) = self.resolve_path_schema(schema) else {
                return (path, None);
            };
            // Only literal properties and array items establish a safe path.
            // Dynamic map members and ambiguous schema positions end the path.
            match part {
                PathChunk::Property(name) => {
                    let Some(child) = resolved["properties"].get(name.as_ref()) else {
                        return (path, None);
                    };
                    schema = child;
                    path.push('/');
                    path.push_str(&escape_pointer_segment(name));
                }
                PathChunk::Index(index) => {
                    let Some(child) = resolved["prefixItems"]
                        .get(*index)
                        .or_else(|| resolved.get("items"))
                    else {
                        return (path, None);
                    };
                    schema = child;
                    path.push('/');
                    path.push_str(&index.to_string());
                }
                PathChunk::Keyword(_) => return (path, None),
            }
        }
        (path, self.resolve_path_schema(schema))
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

#[expect(
    clippy::result_large_err,
    reason = "jsonschema requires its keyword factory to return ValidationError by value"
)]
fn exact_integer<'a>(
    parent: &'a serde_json::Map<String, Value>,
    _: &'a Value,
    path: JSONPointer,
) -> Result<Box<dyn Keyword>, ValidationError<'a>> {
    let (minimum, maximum) = exact_integer_bounds(parent);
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

fn exact_integer_bounds(parent: &serde_json::Map<String, Value>) -> (i128, i128) {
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
    (minimum, maximum)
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
    let file = path.to_string_lossy();
    match bytes {
        Ok(bytes) => check_bytes(&file, &bytes, format),
        Err(_) => {
            let mut diagnostic = Diagnostic::error(
                "rstack.dev.owner-report-unreadable",
                "",
                "Cannot read the owner report as a regular file",
                "Pass a readable regular JSON file to --owner-report.",
            );
            diagnostic.source = Some(Source {
                file: file.into_owned(),
                line: None,
                column: None,
            });
            (
                Report::new(vec![diagnostic]),
                crate::OPERATIONAL_FAILURE_EXIT,
            )
        }
    }
}

#[cfg(test)]
#[path = "owner_report_tests.rs"]
mod tests;
