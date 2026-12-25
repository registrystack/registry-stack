//! The one file a review result may name, and a later case may show.
//!
//! A policy author marks one property of `resultSchema` with
//! [`RESULT_FILE_KEYWORD`]. The result then carries a reference to one exact
//! version in a document store, never the bytes. The same keyword in
//! `displaySchema` marks the property in which a producer shows a reviewer
//! the file of an earlier result. The keyword lives inside the
//! authored JSON Schema, so a schema without it reads as it always did.

use registry_review_protocol::ContentDigest;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// The JSON Schema keyword that marks the property holding the file.
pub const RESULT_FILE_KEYWORD: &str = "x-registry-file";
/// The most bytes a policy may accept in one file.
pub const MAXIMUM_RESULT_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_RESULT_FILE_MEDIA_TYPES: usize = 16;
const MAXIMUM_MEDIA_TYPE_BYTES: usize = 127;

/// One exact file version, as a result names it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewResultFile {
    pub document_id: Uuid,
    pub version_id: Uuid,
    pub digest: ContentDigest,
    pub media_type: String,
    /// The exact content size in bytes.
    pub byte_size: u64,
}

/// Where the file on a held review task stands in the document store.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewTaskFileStatus {
    /// No content arrived yet. Send the same file again.
    AwaitingContent,
    /// The content is being checked.
    Pending,
    /// Checked. The result may name it.
    Ready,
    /// The content check refused it. Attach another file.
    Rejected,
    /// The document store does not release it at the moment.
    Unavailable,
}

/// The file on a held review task: the reference a result repeats, and where
/// that exact version stands now.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewTaskFile {
    pub file: ReviewResultFile,
    pub status: ReviewTaskFileStatus,
}

/// What a policy accepts as the file of its result, or as the file its case
/// shows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResultFileRule {
    /// The property that holds the reference.
    pub field: String,
    pub media_types: Vec<String>,
    pub maximum_bytes: u64,
}

impl ResultFileRule {
    /// The marked property's pointer inside its schema.
    pub(crate) fn pointer(&self) -> String {
        format!("/properties/{}", escape(&self.field))
    }

    /// Whether the policy accepts a file of this type and size.
    #[must_use]
    pub fn accepts(&self, media_type: &str, length: u64) -> bool {
        (1..=self.maximum_bytes).contains(&length)
            && self.media_types.iter().any(|allowed| allowed == media_type)
    }

    /// The reference `values` holds in the marked property, or none when the
    /// property is absent.
    pub fn read(&self, values: &Value) -> Result<Option<ReviewResultFile>, InvalidResultFile> {
        let Some(value) = values.get(&self.field) else {
            return Ok(None);
        };
        serde_json::from_value::<ReviewResultFile>(value.clone())
            .ok()
            .filter(|file| self.accepts(&file.media_type, file.byte_size))
            .map(Some)
            .ok_or(InvalidResultFile)
    }
}

/// The marked property holds something other than an accepted reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidResultFile;

/// Why a schema's file marker is refused, at the pointer the author corrects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FileMarkerRefusal {
    pub pointer: String,
    pub message: String,
    pub action: &'static str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Marker {
    media_types: Vec<String>,
    maximum_bytes: u64,
}

const MARKER_ACTION: &str =
    "Write x-registry-file: {mediaTypes: [application/pdf], maximumBytes: 10485760}.";

/// The file rule `schema` declares, or none for a schema without the marker.
pub(crate) fn result_file_rule(
    schema: &Value,
) -> Result<Option<ResultFileRule>, FileMarkerRefusal> {
    let mut found = Vec::new();
    collect_markers(schema, "", &mut found);
    if found.is_empty() {
        return Ok(None);
    }
    let properties = schema.get("properties").and_then(Value::as_object);
    let mut rule = None;
    for pointer in found {
        let property = properties.and_then(|properties| {
            properties
                .iter()
                .find(|(name, _)| pointer == format!("/properties/{}", escape(name)))
        });
        let Some((field, declaration)) = property else {
            return Err(FileMarkerRefusal {
                pointer,
                message: format!(
                    "{RESULT_FILE_KEYWORD} is read only on a property directly under the schema's properties"
                ),
                action: "Move the file property to the top level of the schema's properties.",
            });
        };
        if rule.is_some() {
            return Err(FileMarkerRefusal {
                pointer,
                message: "a schema marks at most one file".to_owned(),
                action: "Keep one property marked as the file.",
            });
        }
        rule = Some(read_marker(field, declaration, &pointer)?);
    }
    Ok(rule)
}

/// The file rule of one of a policy's schemas, if it has one.
#[must_use]
pub fn declared_result_file(schema: Option<&Value>) -> Option<ResultFileRule> {
    schema.and_then(|schema| result_file_rule(schema).ok().flatten())
}

/// The first marker anywhere in `schema`, for a schema that may hold none.
pub(crate) fn first_file_marker(schema: &Value) -> Option<String> {
    let mut found = Vec::new();
    collect_markers(schema, "", &mut found);
    found.into_iter().next()
}

fn read_marker(
    field: &str,
    declaration: &Value,
    pointer: &str,
) -> Result<ResultFileRule, FileMarkerRefusal> {
    if let Some(other) = declaration
        .as_object()
        .into_iter()
        .flat_map(|members| members.keys())
        .find(|member| {
            !matches!(
                member.as_str(),
                RESULT_FILE_KEYWORD | "title" | "description"
            )
        })
    {
        return Err(FileMarkerRefusal {
            pointer: format!("{pointer}/{}", escape(other)),
            message: format!(
                "a property marked {RESULT_FILE_KEYWORD} has a fixed shape and takes only title and description beside it"
            ),
            action: "Remove this member.",
        });
    }
    let refused = |member: &str, message: String| FileMarkerRefusal {
        pointer: format!("{pointer}/{RESULT_FILE_KEYWORD}{member}"),
        message,
        action: MARKER_ACTION,
    };
    let marker = serde_json::from_value::<Marker>(declaration[RESULT_FILE_KEYWORD].clone())
        .map_err(|_| {
            refused(
                "",
                format!("{RESULT_FILE_KEYWORD} takes exactly mediaTypes and maximumBytes"),
            )
        })?;
    if !(1..=MAXIMUM_RESULT_FILE_BYTES).contains(&marker.maximum_bytes) {
        return Err(refused(
            "/maximumBytes",
            format!("expected 1 to {MAXIMUM_RESULT_FILE_BYTES} bytes"),
        ));
    }
    let unique = marker
        .media_types
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    if !(1..=MAXIMUM_RESULT_FILE_MEDIA_TYPES).contains(&unique)
        || unique != marker.media_types.len()
        || !marker
            .media_types
            .iter()
            .all(|value| valid_media_type(value))
    {
        return Err(refused(
            "/mediaTypes",
            format!(
                "expected 1 to {MAXIMUM_RESULT_FILE_MEDIA_TYPES} different lowercase media types without parameters"
            ),
        ));
    }
    Ok(ResultFileRule {
        field: field.to_owned(),
        media_types: marker.media_types,
        maximum_bytes: marker.maximum_bytes,
    })
}

fn valid_media_type(value: &str) -> bool {
    let token = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'-' | b'+' | b'_')
            })
    };
    value.len() <= MAXIMUM_MEDIA_TYPE_BYTES
        && value
            .split_once('/')
            .is_some_and(|(kind, subtype)| token(kind) && token(subtype))
}

/// Find the marker wherever JSON Schema reads a keyword. A property, a
/// definition or an example that merely has the same name is not a marker.
fn collect_markers(schema: &Value, pointer: &str, found: &mut Vec<String>) {
    let Some(object) = schema.as_object() else {
        return;
    };
    if object.contains_key(RESULT_FILE_KEYWORD) {
        found.push(pointer.to_owned());
    }
    for (keyword, value) in object {
        let at = format!("{pointer}/{}", escape(keyword));
        match keyword.as_str() {
            "properties" | "patternProperties" | "dependentSchemas" | "$defs" | "definitions" => {
                for (name, schema) in value.as_object().into_iter().flatten() {
                    collect_markers(schema, &format!("{at}/{}", escape(name)), found);
                }
            }
            "allOf" | "anyOf" | "oneOf" | "prefixItems" => {
                for (index, schema) in value.as_array().into_iter().flatten().enumerate() {
                    collect_markers(schema, &format!("{at}/{index}"), found);
                }
            }
            "additionalProperties"
            | "unevaluatedProperties"
            | "propertyNames"
            | "contains"
            | "items"
            | "additionalItems"
            | "unevaluatedItems"
            | "not"
            | "if"
            | "then"
            | "else"
            | "contentSchema" => collect_markers(value, &at, found),
            _ => {}
        }
    }
}

fn escape(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn schema(properties: Value) -> Value {
        json!({"type": "object", "additionalProperties": false, "properties": properties})
    }

    fn marked() -> Value {
        json!({"title": "Report", "x-registry-file": {
            "mediaTypes": ["application/pdf"], "maximumBytes": 1000
        }})
    }

    fn reference() -> Value {
        json!({
            "documentId": "6f1f7c1e-6e0c-4d6f-9b7d-0a51f0a3c001",
            "versionId": "6f1f7c1e-6e0c-4d6f-9b7d-0a51f0a3c002",
            "digest": ContentDigest::for_bytes(b"report"),
            "mediaType": "application/pdf",
            "byteSize": 6
        })
    }

    #[test]
    fn a_schema_without_the_marker_declares_no_file() {
        for unmarked in [
            schema(json!({"code": {"type": "integer"}})),
            // The word is a name or data here, not a keyword.
            schema(json!({"x-registry-file": {"type": "string"}})),
            schema(json!({"code": {"enum": [{"x-registry-file": true}]}})),
            json!({"type": "object", "additionalProperties": false}),
        ] {
            assert_eq!(result_file_rule(&unmarked), Ok(None), "{unmarked}");
            assert_eq!(first_file_marker(&unmarked), None, "{unmarked}");
        }
    }

    #[test]
    fn one_marked_top_level_property_declares_the_file() {
        let rule = result_file_rule(&schema(json!({"report": marked()})))
            .unwrap()
            .unwrap();
        assert_eq!(rule.field, "report");
        assert!(rule.accepts("application/pdf", 1000));
        for (media_type, length) in [
            ("application/pdf", 0),
            ("application/pdf", 1001),
            ("text/html", 10),
        ] {
            assert!(!rule.accepts(media_type, length));
        }
    }

    #[test]
    fn a_marker_that_would_be_ignored_or_misread_is_refused_where_it_stands() {
        let nested = json!({"type": "object", "additionalProperties": false,
            "properties": {"report": marked()}});
        let mut typed = marked();
        typed["type"] = json!("object");
        let marker = |value: Value| json!({"x-registry-file": value});
        for (refused, pointer) in [
            (
                schema(json!({"inner": nested})),
                "/properties/inner/properties/report",
            ),
            (
                schema(json!({"reports": {"type": "array", "items": marked()}})),
                "/properties/reports/items",
            ),
            (
                json!({"type": "object", "additionalProperties": false, "x-registry-file": {}}),
                "",
            ),
            (
                schema(json!({"a": marked(), "b": marked()})),
                "/properties/b",
            ),
            (schema(json!({"report": typed})), "/properties/report/type"),
            (
                schema(json!({"report": marker(json!(true))})),
                "/properties/report/x-registry-file",
            ),
            (
                schema(
                    json!({"report": marker(json!({"mediaTypes": ["application/pdf"], "maximumBytes": 0}))}),
                ),
                "/properties/report/x-registry-file/maximumBytes",
            ),
            (
                schema(json!({"report": marker(json!({"mediaTypes": [], "maximumBytes": 1}))})),
                "/properties/report/x-registry-file/mediaTypes",
            ),
            (
                schema(
                    json!({"report": marker(json!({"mediaTypes": ["text/plain; charset=utf-8"], "maximumBytes": 1}))}),
                ),
                "/properties/report/x-registry-file/mediaTypes",
            ),
        ] {
            let refusal = result_file_rule(&refused).expect_err("the marker is refused");
            assert_eq!(refusal.pointer, pointer, "{refused}");
        }
    }

    #[test]
    fn the_marked_property_reads_as_one_exact_reference_or_is_refused() {
        let rule = result_file_rule(&schema(json!({"report": marked()})))
            .unwrap()
            .unwrap();
        assert_eq!(rule.read(&json!({})), Ok(None));
        let file = rule.read(&json!({"report": reference()})).unwrap().unwrap();
        assert_eq!(file.digest, ContentDigest::for_bytes(b"report"));

        for (member, value) in [
            ("documentId", json!("../other")),
            ("versionId", Value::Null),
            ("digest", json!("sha256:abc")),
            ("mediaType", json!("text/html")),
            ("byteSize", json!(1001)),
            ("fileName", json!("report.pdf")),
        ] {
            let mut changed = reference();
            changed[member] = value;
            assert_eq!(
                rule.read(&json!({"report": changed})),
                Err(InvalidResultFile),
                "{member}"
            );
        }
        assert_eq!(
            rule.read(&json!({"report": "L-2041"})),
            Err(InvalidResultFile)
        );
    }
}
