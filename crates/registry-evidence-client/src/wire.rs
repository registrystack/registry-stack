//! Client-owned response wire models.
//!
//! Evidence runtime and verifier models remain closed because they validate
//! governed input and signed payloads. These models sit only at the HTTP client
//! boundary, where response contracts permit additive members. Callers parse
//! duplicate-safe JSON before deserializing through these tolerant shapes.

use registry_evidence_verifier::model::{
    EvidenceRequestBatchResponseType, FlattenedJws, JwksDocument,
};
use serde::{
    de::{value::StringDeserializer, DeserializeOwned, Error as _},
    Deserialize, Deserializer,
};
use serde_json::{Map, Value};

use crate::definitions::EvidenceDefinitionsDocument;

fn parse_response_object(body: &[u8]) -> Result<Value, ()> {
    let value = registry_platform_canonical_json::parse_json_strict(body).map_err(|_| ())?;
    if !value.is_object() {
        return Err(());
    }
    Ok(value)
}

pub(crate) fn decode_response_object<T: DeserializeOwned>(body: &[u8]) -> Result<T, ()> {
    serde_json::from_value(parse_response_object(body)?).map_err(|_| ())
}

pub(crate) fn decode_definitions_response(body: &[u8]) -> Result<EvidenceDefinitionsDocument, ()> {
    let value = parse_response_object(body)?;
    if !object_with(
        &value,
        &[
            ("assuranceProfile", Value::is_string),
            ("definitions", |value| array_of(value, definition_shape)),
        ],
    ) {
        return Err(());
    }
    serde_json::from_value(value).map_err(|_| ())
}

type JsonShape = fn(&Value) -> bool;

// The shared definitions DTO validates field presence and values. Check JSON
// shape here, after duplicate rejection, so governed deserialization stays
// on its own Serde path and sees each raw member.
fn object_with(value: &Value, fields: &[(&str, JsonShape)]) -> bool {
    value.as_object().is_some_and(|object| {
        fields
            .iter()
            .all(|(name, shape)| object.get(*name).is_none_or(shape))
    })
}

fn array_of(value: &Value, shape: JsonShape) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().all(shape))
}

fn definition_shape(value: &Value) -> bool {
    object_with(
        value,
        &[
            ("kind", Value::is_string),
            ("subjectBindingMode", Value::is_string),
            ("channel", Value::is_string),
            ("responseFormats", string_array),
            ("subjects", subject_array),
            ("concepts", |value| array_of(value, concept_shape)),
            ("alternatives", |value| array_of(value, alternative_shape)),
        ],
    )
}

fn alternative_shape(value: &Value) -> bool {
    object_with(
        value,
        &[
            ("channel", Value::is_string),
            ("responseFormats", string_array),
            ("subjects", subject_array),
        ],
    )
}

fn string_array(value: &Value) -> bool {
    array_of(value, Value::is_string)
}

fn subject_array(value: &Value) -> bool {
    array_of(value, |value| {
        object_with(
            value,
            &[
                ("cardinality", Value::is_string),
                ("selector", selector_shape),
            ],
        )
    })
}

fn selector_shape(value: &Value) -> bool {
    object_with(
        value,
        &[
            ("valueOrigin", Value::is_string),
            ("fields", |value| array_of(value, Value::is_object)),
        ],
    )
}

fn concept_shape(value: &Value) -> bool {
    object_with(
        value,
        &[("form", |form| {
            if form.get("type").and_then(Value::as_str) == Some("list") {
                object_with(form, &[("items", Value::is_string)])
            } else {
                form.is_object()
            }
        })],
    )
}

fn deserialize_object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let object = Map::deserialize(deserializer)?;
    T::deserialize(Value::Object(object)).map_err(D::Error::custom)
}

fn deserialize_object_list<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    Vec::<Map<String, Value>>::deserialize(deserializer)?
        .into_iter()
        .map(|object| T::deserialize(Value::Object(object)).map_err(D::Error::custom))
        .collect()
}

fn deserialize_string<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(StringDeserializer::new(String::deserialize(deserializer)?))
}

#[derive(Clone, Deserialize)]
pub(crate) struct JwksDocumentWire {
    keys: Vec<Map<String, Value>>,
}

impl From<JwksDocumentWire> for JwksDocument {
    fn from(document: JwksDocumentWire) -> Self {
        Self {
            keys: document.keys.into_iter().map(Value::Object).collect(),
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct EvidenceRequestBatchResponseWire {
    pub(crate) schema: String,
    #[serde(rename = "type", deserialize_with = "deserialize_string")]
    pub(crate) response_type: EvidenceRequestBatchResponseType,
    #[serde(deserialize_with = "deserialize_object_list")]
    pub(crate) items: Vec<EvidenceRequestBatchResponseItemWire>,
}

#[derive(Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub(crate) enum EvidenceRequestBatchResponseItemWire {
    Evidence {
        #[serde(deserialize_with = "deserialize_object")]
        evidence: FlattenedJws,
    },
    EvidenceNotAvailable {},
}
