//! Exact files a review result may name and a later case may show.
//!
//! A policy author marks a property or a bounded array item of `resultSchema` with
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
pub const MAXIMUM_RESULT_FILES: u32 = 16;
pub const MAXIMUM_RESULT_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_RESULT_FILE_MEDIA_TYPES: usize = 16;
const MAXIMUM_MEDIA_TYPE_BYTES: usize = 127;

/// Address a declared file slot on the task the caller holds. A singleton
/// field uses index zero. Omitting both headers selects only a legacy file.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ReviewFileSlot {
    pub field: registry_platform_yaml::ExternalId,
    pub index: registry_platform_yaml::BoundedU32<0, 15>,
}
pub const FILE_FIELD_HEADER: &str = "registry-review-file-field";
pub const FILE_INDEX_HEADER: &str = "registry-review-file-index";
pub const FILE_VERSION_HEADER: &str = "registry-review-file-version";

/// A single, unambiguous header value, with no comma-delimited list.
pub fn valid_slot_name(name: &str) -> bool {
    (1..=128).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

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
    /// A bounded array uses its index to distinguish file slots.
    pub maximum_items: Option<u32>,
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
        self.read_one(value).map(Some)
    }

    fn read_one(&self, value: &Value) -> Result<ReviewResultFile, InvalidResultFile> {
        let file: ReviewResultFile = serde_json::from_value(value.clone())
            .map_err(|_may_quote_file_reference| InvalidResultFile)?;
        if file.version_id.is_nil()
            || file.document_id.is_nil()
            || !self.accepts(&file.media_type, file.byte_size)
            || serde_json::to_value(&file).as_ref().ok() != Some(value)
        {
            return Err(InvalidResultFile);
        }
        Ok(file)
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

/// A named slot in settled evidence. Lists preserve their original order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamedFileReference {
    pub field: String,
    pub index: u32,
    pub file: ReviewResultFile,
}

/// Validate every declared slot. Reject aliases across fields and lists.
/// On failure return only the policy field name, never a document identifier.
pub fn read_file_references(
    rules: &[ResultFileRule],
    values: &Value,
) -> Result<Vec<NamedFileReference>, String> {
    let mut files = Vec::new();
    let mut documents = std::collections::BTreeSet::new();
    let mut versions = std::collections::BTreeSet::new();
    for rule in rules {
        let Some(value) = values.get(&rule.field) else {
            continue;
        };
        let items = match rule.maximum_items {
            Some(maximum) => value
                .as_array()
                .filter(|v| v.len() <= maximum as usize)
                .ok_or_else(|| rule.field.clone())?
                .as_slice(),
            None => std::slice::from_ref(value),
        };
        for (index, item) in items.iter().enumerate() {
            let file = rule
                .read_one(item)
                .map_err(|InvalidResultFile| rule.field.clone())?;
            if !documents.insert(file.document_id) || !versions.insert(file.version_id) {
                return Err(rule.field.clone());
            }
            files.push(NamedFileReference {
                field: rule.field.clone(),
                index: index as u32,
                file,
            });
        }
    }
    Ok(files)
}

/// The maximum possible number and total size are checked at installation,
/// including optional and repeated slots. Concurrent uploads cannot raise the
/// aggregate budget by racing a read of the other files.
pub(crate) fn result_file_rules(schema: &Value) -> Result<Vec<ResultFileRule>, FileMarkerRefusal> {
    let mut found = Vec::new();
    collect_markers(schema, "", &mut found);
    let mut rules = Vec::new();
    let mut count = 0u32;
    let mut bytes = 0u64;
    let mut names = std::collections::BTreeSet::new();
    for pointer in found {
        let refusal = || {
            FileMarkerRefusal {
            pointer:pointer.clone(),
            message:format!("{RESULT_FILE_KEYWORD} requires a named property or bounded list item, with at most {MAXIMUM_RESULT_FILES} files and {MAXIMUM_RESULT_FILE_BYTES} bytes in total"),
            action:"Declare each file at the top level and bound the combined slot count and bytes.",
        }
        };
        let (field, property) = schema["properties"]
            .as_object()
            .and_then(|props| {
                props.iter().find(|(name, _)| {
                    pointer == format!("/properties/{}", escape(name))
                        || pointer == format!("/properties/{}/items", escape(name))
                })
            })
            .ok_or_else(refusal)?;
        if !names.insert(field) {
            return Err(refusal());
        }
        let rule = if pointer == format!("/properties/{}", escape(field)) {
            read_marker(field, property, &pointer)?
        } else {
            if property["type"] != "array"
                || property.as_object().is_none_or(|o| {
                    o.keys().any(|k| {
                        !matches!(
                            k.as_str(),
                            "type" | "minItems" | "maxItems" | "items" | "title" | "description"
                        )
                    })
                })
            {
                return Err(refusal());
            }
            let maximum = property["maxItems"]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| (1..=MAXIMUM_RESULT_FILES).contains(n))
                .ok_or_else(refusal)?;
            if property["minItems"]
                .as_u64()
                .is_some_and(|n| n > u64::from(maximum))
            {
                return Err(refusal());
            }
            let mut rule = read_marker(field, &property["items"], &pointer)?;
            rule.maximum_items = Some(maximum);
            rule
        };
        let size = rule.maximum_items.unwrap_or(1);
        count += size;
        bytes += u64::from(size) * rule.maximum_bytes;
        if count > MAXIMUM_RESULT_FILES || bytes > MAXIMUM_RESULT_FILE_BYTES {
            return Err(refusal());
        }
        rules.push(rule);
    }
    if named_slots(&rules) && rules.iter().any(|r| !valid_slot_name(&r.field)) {
        return Err(FileMarkerRefusal {
            pointer: "/properties".into(),
            message: "named file fields must fit a single HTTP header".into(),
            action: "Use 1 to 128 visible ASCII characters without commas for each name.",
        });
    }
    Ok(rules)
}

/// Multi-file schemas require explicit selectors, even for one list item.
pub fn named_slots(rules: &[ResultFileRule]) -> bool {
    rules.len() > 1 || rules.iter().any(|r| r.maximum_items.is_some())
}

/// The file rules of a checked schema, in property order.
pub fn declared_result_files(schema: Option<&Value>) -> Vec<ResultFileRule> {
    schema
        .and_then(|schema| result_file_rules(schema).ok())
        .unwrap_or_default()
}

// Singular access must never silently choose the first of several slots.
fn result_file_rule(schema: &Value) -> Result<Option<ResultFileRule>, FileMarkerRefusal> {
    let mut rules = result_file_rules(schema)?;
    if named_slots(&rules) {
        return Err(FileMarkerRefusal {
            pointer: rules.last().expect("a named file").pointer(),
            message: "a file slot must be selected".into(),
            action: "Specify the field and list index.",
        });
    }
    Ok(rules.pop())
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
        maximum_items: None,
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

    #[test]
    fn bounded_ordered_files_have_exact_nonduplicated_references() {
        let pages = |n| json!({"type":"array","maxItems":n,"items":marked()});
        let slots =
            result_file_rules(&schema(json!({"report":marked(),"pages":pages(2)}))).unwrap();
        let first = reference();
        let mut second = reference();
        second["documentId"] = json!(Uuid::new_v4());
        second["versionId"] = json!(Uuid::new_v4());
        let approved = json!({"report":first,"pages":[second]});
        assert_eq!(read_file_references(&slots, &approved).unwrap().len(), 2);
        for bad in [
            json!({"report":first,"pages":[first]}),
            json!({"pages":first}),
            json!({"pages":[first,second,first]}),
            json!({"pages":[null]}),
        ] {
            assert!(read_file_references(&slots, &bad).is_err());
        }
        let mut nil = approved;
        nil["pages"][0]["versionId"] = json!(Uuid::nil());
        assert!(read_file_references(&slots, &nil).is_err());
        let mut huge = marked();
        huge["x-registry-file"]["maximumBytes"] = json!(MAXIMUM_RESULT_FILE_BYTES);
        for fields in [
            json!({"a":marked(),"pages":pages(16)}),
            json!({"a,b":marked(),"pages":pages(1)}),
            json!({"a":huge,"b":marked()}),
            json!({"pages":pages(0)}),
        ] {
            assert!(result_file_rules(&schema(fields)).is_err());
        }
    }
}
