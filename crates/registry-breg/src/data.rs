// SPDX-License-Identifier: Apache-2.0

//! Structural data import and export planning against compiled authority.
//!
//! Planning and checkpoints do no I/O. Execution emits closed requests to a
//! caller-supplied authenticated HTTP transport, so imports and exports reuse
//! the ordinary API instead of inventing a second data-access path.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::io::{BufRead, BufReader, Read};

use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use registry_platform_yaml::{
    ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader, Report, RetiredApiVersion,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::{format_description::well_known::Rfc3339, Date, Month, OffsetDateTime};
use uuid::Uuid;

use crate::contract::{
    valid_crs84_point, valid_crs84_polygon, valid_decimal_value, valid_structured_value,
    ConstraintSource, FieldTypeSource, MutationMode, Operation, UniqueWhenPredicate,
};
use crate::model::{
    CompiledEntity, CompiledQueryKind, CompiledRegistry, CompiledRoute, CompiledStoredField,
    DisclosureWithhold, HttpMethod,
};

/// The data import checkpoint apiVersion `bregctl data import` writes.
pub const IMPORT_CHECKPOINT_API_VERSION: &str =
    "id.registrystack.org/formats/breg/data-import-checkpoint/v1alpha1";
/// The data import checkpoint kind.
pub const IMPORT_CHECKPOINT_KIND: &str = "BRegDataImportCheckpoint";
/// The data export checkpoint apiVersion `bregctl data export` writes.
pub const EXPORT_CHECKPOINT_API_VERSION: &str =
    "id.registrystack.org/formats/breg/data-export-checkpoint/v1alpha1";
/// The data export checkpoint kind.
pub const EXPORT_CHECKPOINT_KIND: &str = "BRegDataExportCheckpoint";
/// The header both checkpoints carried before each had its own format.
const RETIRED_CHECKPOINT_API_VERSION: &str = "registry.registrystack.org/v1alpha1";
/// The data import checkpoint format and the header it retired.
pub const IMPORT_CHECKPOINT_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: IMPORT_CHECKPOINT_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(IMPORT_CHECKPOINT_API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: RETIRED_CHECKPOINT_API_VERSION,
            replacement: "Finish this import with the bregctl that wrote the checkpoint; this bregctl reads only the checkpoints it writes.",
        }],
    },
    removed_keys: &[],
};
/// The data export checkpoint format and the header it retired.
pub const EXPORT_CHECKPOINT_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: EXPORT_CHECKPOINT_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(EXPORT_CHECKPOINT_API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: RETIRED_CHECKPOINT_API_VERSION,
            replacement: "Finish this export with the bregctl that wrote the checkpoint, or remove the output and its checkpoint and export again.",
        }],
    },
    removed_keys: &[],
};
const CHUNK_ALGORITHM_VERSION: &str = "greedy-canonical-http-batch-v1";
const IDEMPOTENCY_DOMAIN: &str = "registry-data-import-chunk-v1";
const MAX_BINDING_BYTES: usize = 256;
const MAX_CURSOR_BYTES: usize = 16 * 1024;
/// Maximum canonical JSONL bytes accepted by one import plan.
pub const MAX_DATA_IMPORT_INPUT_BYTES: usize = 256 * 1024 * 1024;
const MAX_INPUT_ITEMS: usize = 1_000_000;
const MAX_PATCH_OPERATIONS: usize = 128;
/// Maximum response-body bytes accepted from one Registry data HTTP exchange.
pub const MAX_DATA_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum output bytes one export page appends. An export appends a page and
/// then publishes the checkpoint that records it, so a run stopped between the
/// two leaves at most this much output the checkpoint never recorded, and a
/// resume measures the tail it discards against this bound. A page is built
/// from one bounded response, so the two bounds are the same number.
pub const MAX_DATA_EXPORT_PAGE_BYTES: usize = MAX_DATA_HTTP_RESPONSE_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataHttpMethod {
    Get,
    Post,
}

/// One closed request for the ordinary Registry HTTP surface.
///
/// Authentication remains transport-owned so bearer material is never stored
/// in a data plan, checkpoint, error, or debug representation.
pub struct DataHttpRequest {
    method: DataHttpMethod,
    path_and_query: String,
    content_type: Option<&'static str>,
    idempotency_key: Option<String>,
    body: Vec<u8>,
}

impl fmt::Debug for DataHttpRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DataHttpRequest")
            .field("method", &self.method)
            .field("content_type", &self.content_type)
            .field("idempotency_key_present", &self.idempotency_key.is_some())
            .field("body_length", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl DataHttpRequest {
    pub fn method(&self) -> DataHttpMethod {
        self.method
    }

    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }

    pub fn content_type(&self) -> Option<&'static str> {
        self.content_type
    }

    pub fn idempotency_key(&self) -> Option<&str> {
        self.idempotency_key.as_deref()
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

/// Bounded response returned by the transport after normal HTTP
/// authentication and authorization have completed.
pub struct DataHttpResponse {
    status: u16,
    content_type: Option<String>,
    body: Vec<u8>,
}

impl fmt::Debug for DataHttpResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DataHttpResponse")
            .field("status", &self.status)
            .field("content_type_present", &self.content_type.is_some())
            .field("body_length", &self.body.len())
            .finish()
    }
}

impl DataHttpResponse {
    pub fn new(
        status: u16,
        content_type: Option<String>,
        body: Vec<u8>,
    ) -> Result<Self, DataError> {
        if !(100..=599).contains(&status)
            || body.len() > MAX_DATA_HTTP_RESPONSE_BYTES
            || content_type.as_deref().is_some_and(|value| {
                value.is_empty()
                    || value.len() > MAX_BINDING_BYTES
                    || !value.is_ascii()
                    || value.bytes().any(|byte| byte.is_ascii_control())
            })
        {
            return Err(DataError::InvalidResponse);
        }
        Ok(Self {
            status,
            content_type,
            body,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) enum FieldValue<'a> {
    Json(&'a Value),
    #[cfg(feature = "runtime")]
    Text(&'a str),
}

/// A scalar that fits the authority context installed by the runtime.
pub(crate) fn valid_authority_value(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

/// The single no-I/O value/type rule used by import validation, mutations,
/// and PostgreSQL claim-boundary construction.
pub(crate) fn validate_field_value(value: FieldValue<'_>, field_type: &FieldTypeSource) -> bool {
    match value {
        FieldValue::Json(value) => validate_json_field_value(value, field_type),
        #[cfg(feature = "runtime")]
        FieldValue::Text(value) => validate_text_field_value(value, field_type),
    }
}

/// Validate one operand for the partial text query operators.
///
/// Search terms use the query grammar's byte bound and the field's maximum
/// character bound. They are not complete stored values, so they may be
/// shorter than a string's `minimumLength` or name only part of a vocabulary code.
pub(crate) fn valid_text_search_term(value: &str, field_type: &FieldTypeSource) -> bool {
    if value.len() > crate::query::MAX_LITERAL_BYTES || value.chars().any(char::is_control) {
        return false;
    }
    match field_type {
        FieldTypeSource::String { max_length, .. } | FieldTypeSource::Text { max_length } => {
            value.chars().count() <= *max_length as usize
        }
        FieldTypeSource::VocabularyCode { .. } => true,
        _ => false,
    }
}

fn validate_json_field_value(value: &Value, field_type: &FieldTypeSource) -> bool {
    match field_type {
        FieldTypeSource::Boolean => value.is_boolean(),
        FieldTypeSource::Int64 => value.as_i64().is_some(),
        FieldTypeSource::Crs84Point { precision, bbox } => {
            valid_crs84_point(value, *precision, bbox.as_ref())
        }
        FieldTypeSource::Crs84Polygon {
            precision,
            bbox,
            max_positions,
        } => valid_crs84_polygon(value, *precision, bbox.as_ref(), *max_positions),
        FieldTypeSource::Structured { max_bytes, schema } => {
            valid_structured_value(value, *max_bytes, schema)
        }
        _ => value
            .as_str()
            .is_some_and(|value| validate_text_field_value(value, field_type)),
    }
}

fn validate_text_field_value(value: &str, field_type: &FieldTypeSource) -> bool {
    match field_type {
        FieldTypeSource::Boolean => matches!(value, "true" | "false"),
        FieldTypeSource::String {
            min_length,
            max_length,
        } => {
            let length = value.chars().count();
            length >= *min_length as usize && length <= *max_length as usize
        }
        FieldTypeSource::Text { max_length } => value.chars().count() <= *max_length as usize,
        FieldTypeSource::Int64 => value
            .parse::<i64>()
            .is_ok_and(|parsed| parsed.to_string() == value),
        FieldTypeSource::Decimal {
            precision,
            scale,
            minimum,
            maximum,
        } => valid_decimal_value(
            value,
            *precision,
            *scale,
            minimum.as_deref(),
            maximum.as_deref(),
        ),
        FieldTypeSource::Date => valid_iso_date(value),
        FieldTypeSource::Timestamp => OffsetDateTime::parse(value, &Rfc3339).is_ok(),
        FieldTypeSource::Uuid | FieldTypeSource::Reference { .. } => valid_uuid(value),
        FieldTypeSource::VocabularyCode { values, .. } => {
            values.iter().any(|allowed| allowed == value)
        }
        FieldTypeSource::Crs84Point { precision, bbox } => parse_json_strict(value.as_bytes())
            .is_ok_and(|parsed| valid_crs84_point(&parsed, *precision, bbox.as_ref())),
        FieldTypeSource::Crs84Polygon {
            precision,
            bbox,
            max_positions,
        } => parse_json_strict(value.as_bytes()).is_ok_and(|parsed| {
            valid_crs84_polygon(&parsed, *precision, bbox.as_ref(), *max_positions)
        }),
        FieldTypeSource::Structured { max_bytes, schema } => parse_json_strict(value.as_bytes())
            .is_ok_and(|parsed| valid_structured_value(&parsed, *max_bytes, schema)),
    }
}

fn valid_iso_date(value: &str) -> bool {
    if value.len() != 10
        || value.as_bytes().get(4) != Some(&b'-')
        || value.as_bytes().get(7) != Some(&b'-')
        || value
            .bytes()
            .enumerate()
            .any(|(index, byte)| !matches!(index, 4 | 7) && !byte.is_ascii_digit())
    {
        return false;
    }
    let Ok(year) = value[0..4].parse::<i32>() else {
        return false;
    };
    let Some(month) = value[5..7]
        .parse::<u8>()
        .ok()
        .and_then(|month| Month::try_from(month).ok())
    else {
        return false;
    };
    let Ok(day) = value[8..10].parse::<u8>() else {
        return false;
    };
    (1..=9999).contains(&year) && Date::from_calendar_date(year, month, day).is_ok()
}

/// Whether `value` is a UUID in its canonical lowercase hyphenated spelling,
/// the only spelling the registry stores or matches.
pub(crate) fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
        && Uuid::parse_str(value).is_ok_and(|identifier| identifier.to_string() == value)
}

fn valid_import_uuid(value: &str) -> bool {
    valid_uuid(value)
        && Uuid::parse_str(value).is_ok_and(|identifier| identifier.get_version_num() == 4)
}

fn valid_revision_identifier(value: &str) -> bool {
    value.parse::<u64>().is_ok_and(|revision| {
        revision > 0 && revision <= i64::MAX as u64 && revision.to_string() == value
    })
}

fn valid_strong_etag(value: &str) -> bool {
    value.len() > 7
        && value.len() <= MAX_BINDING_BYTES
        && value.starts_with("\"breg-")
        && value.ends_with('"')
        && value.as_bytes()[1..value.len() - 1]
            .iter()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x7e))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataImportOperation {
    Create,
    Patch,
}

impl DataImportOperation {
    fn compiled(self) -> Operation {
        match self {
            Self::Create => Operation::Create,
            Self::Patch => Operation::Patch,
        }
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum DataError {
    #[error("data authority binding is invalid")]
    InvalidBinding,
    #[error("data input is invalid")]
    InvalidInput,
    #[error("data item is invalid")]
    InvalidItem,
    #[error("replace recordIdentifier with recordId in the patch item")]
    RetiredRecordIdentifier,
    #[error("one data item exceeds the compiled batch byte bound")]
    ItemTooLarge,
    #[error("data checkpoint does not match the active binding")]
    CheckpointMismatch,
    #[error("the committed export row keys do not match this export format")]
    ExportRowFormatMismatch,
    /// The shared reader refused the checkpoint document; the report carries
    /// its diagnostics unchanged.
    #[error("the data checkpoint document was refused")]
    CheckpointDocument(Report),
    #[error("the Registry data transport is unavailable")]
    TransportUnavailable,
    #[error("the Registry data operation was refused")]
    OperationRefused,
    #[error("the Registry data response is invalid")]
    InvalidResponse,
}

#[derive(Clone, Eq, PartialEq)]
pub struct DataChunk {
    index: u64,
    start_item: u64,
    end_item: u64,
    next_byte_offset: u64,
    canonical_body: Vec<u8>,
    digest: String,
    prefix_digest: String,
}

impl fmt::Debug for DataChunk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DataChunk")
            .field("index", &self.index)
            .field("start_item", &self.start_item)
            .field("end_item", &self.end_item)
            .field("next_byte_offset", &self.next_byte_offset)
            .field("body_length", &self.canonical_body.len())
            .field("digest", &self.digest)
            .finish()
    }
}

impl DataChunk {
    pub fn index(&self) -> u64 {
        self.index
    }

    pub fn item_range(&self) -> std::ops::Range<u64> {
        self.start_item..self.end_item
    }

    pub fn next_byte_offset(&self) -> u64 {
        self.next_byte_offset
    }

    /// Exact canonical body for the compiled HTTP batch operation.
    pub fn canonical_body(&self) -> &[u8] {
        &self.canonical_body
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The fixture runner replays chunks with their prefix binding; no other
    /// in-crate caller needs it.
    #[cfg(all(feature = "runtime", feature = "tooling"))]
    pub(crate) fn prefix_digest(&self) -> &str {
        &self.prefix_digest
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct DataImportPlan {
    entity_id: String,
    operation: DataImportOperation,
    profile_id: String,
    input_digest: String,
    input_length: u64,
    item_count: u64,
    maximum_items: u16,
    maximum_bytes: u32,
    chunks: Vec<DataChunk>,
    route_path: String,
    /// The binding is an `import` grant: it executes only through a durable
    /// ingestion run, never through a raw batch route.
    through_import: bool,
    response_fields: BTreeMap<String, (FieldTypeSource, bool)>,
}

impl fmt::Debug for DataImportPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DataImportPlan")
            .field("operation", &self.operation)
            .field("input_length", &self.input_length)
            .field("item_count", &self.item_count)
            .field("maximum_items", &self.maximum_items)
            .field("maximum_bytes", &self.maximum_bytes)
            .field("chunk_count", &self.chunks.len())
            .finish_non_exhaustive()
    }
}

impl DataImportPlan {
    pub fn from_jsonl(
        registry: &CompiledRegistry,
        entity_id: &str,
        operation: DataImportOperation,
        profile_id: &str,
        input: &[u8],
    ) -> Result<Self, DataError> {
        let (entity, maximum_items, maximum_bytes, route) =
            resolve_import_binding(registry, entity_id, operation, profile_id)?;
        if input.is_empty() || input.len() > MAX_DATA_IMPORT_INPUT_BYTES {
            return Err(DataError::InvalidInput);
        }
        let mut parsed = Vec::new();
        let mut offset = 0usize;
        for raw_line in input.split_inclusive(|byte| *byte == b'\n') {
            offset = offset
                .checked_add(raw_line.len())
                .ok_or(DataError::InvalidInput)?;
            let line = raw_line.strip_suffix(b"\n").unwrap_or(raw_line);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() || parsed.len() >= MAX_INPUT_ITEMS {
                return Err(DataError::InvalidInput);
            }
            let value = parse_json_strict(line).map_err(|_| DataError::InvalidItem)?;
            let canonical_item = validate_item(entity, operation, profile_id, value)?;
            parsed.push((canonical_item, offset));
        }
        if parsed.is_empty() {
            return Err(DataError::InvalidInput);
        }
        let chunks = plan_chunks(input, &parsed, maximum_items, maximum_bytes)?;
        Ok(Self {
            entity_id: entity_id.to_owned(),
            operation,
            profile_id: profile_id.to_owned(),
            input_digest: sha256_hex(input),
            input_length: input.len() as u64,
            item_count: parsed.len() as u64,
            maximum_items,
            maximum_bytes,
            chunks,
            route_path: route.path.clone(),
            through_import: route.operation == Operation::Import,
            response_fields: entity.access_profiles[profile_id]
                .readable_fields
                .iter()
                .filter_map(|field_id| {
                    let stored = stored_field_by_id(entity, field_id)?;
                    let field = entity.fields.get(field_id)?;
                    Some((
                        stored.logical.api_name.clone(),
                        (field.field_type.clone(), field.required),
                    ))
                })
                .collect(),
        })
    }

    pub fn entity_id(&self) -> &str {
        &self.entity_id
    }

    pub fn operation(&self) -> DataImportOperation {
        self.operation
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub fn input_digest(&self) -> &str {
        &self.input_digest
    }

    pub fn input_length(&self) -> u64 {
        self.input_length
    }

    pub fn item_count(&self) -> u64 {
        self.item_count
    }

    pub fn maximum_items(&self) -> u16 {
        self.maximum_items
    }

    pub fn maximum_bytes(&self) -> u32 {
        self.maximum_bytes
    }

    pub fn chunks(&self) -> &[DataChunk] {
        &self.chunks
    }

    /// Whether the binding is an `import` grant, which a caller submits only
    /// through a durable ingestion run.
    pub fn through_import(&self) -> bool {
        self.through_import
    }
}

/// Whether the selected profile admits one item operation of a batch import,
/// exactly as an admitted import binding requires it: the profile grants the
/// operation, an access entry matches it, an item route serves the profile,
/// and a patch stays confined to mutable entities. An `import` grant admits
/// create alone, needs no item route, and is admitted only for an
/// authenticated profile. The durable run creation shares this decision so
/// its announced operation is executable to the end of every chunk.
pub(crate) fn ingestion_item_operation_admitted(
    registry: &CompiledRegistry,
    entity: &CompiledEntity,
    profile_id: &str,
    operation: DataImportOperation,
) -> bool {
    let Some(profile) = entity.access_profiles.get(profile_id) else {
        return false;
    };
    let compiled = operation.compiled();
    let access_matches = |candidate: Operation| {
        registry.access().entries.iter().any(|entry| {
            entry.entity_id == entity.id
                && entry.operation == candidate
                && entry.profile_ids.contains(profile_id)
        })
    };
    let item_route_matches = registry.routes().routes.iter().any(|route| {
        route.entity_id == entity.id
            && route.operation == compiled
            && route.access_profiles.iter().any(|id| id == profile_id)
            && matches!(
                (compiled, route.method),
                (Operation::Create, HttpMethod::Post) | (Operation::Patch, HttpMethod::Patch)
            )
    });
    if profile.operations.contains(&Operation::Import) {
        return compiled == Operation::Create && access_matches(Operation::Import);
    }
    profile.operations.contains(&Operation::Batch)
        && profile.operations.contains(&compiled)
        && access_matches(Operation::Batch)
        && access_matches(compiled)
        && item_route_matches
        && (compiled != Operation::Patch || entity.mutation_mode == MutationMode::Mutable)
}

pub(crate) fn resolve_import_binding<'a>(
    registry: &'a CompiledRegistry,
    entity_id: &str,
    operation: DataImportOperation,
    profile_id: &str,
) -> Result<(&'a CompiledEntity, u16, u32, &'a CompiledRoute), DataError> {
    if !valid_binding(entity_id) || !valid_binding(profile_id) {
        return Err(DataError::InvalidBinding);
    }
    let entity = registry
        .entities()
        .get(entity_id)
        .ok_or(DataError::InvalidBinding)?;
    let batch = entity.batch.as_ref().ok_or(DataError::InvalidBinding)?;
    let route = ingestion_route(registry, entity_id, profile_id);
    if !ingestion_item_operation_admitted(registry, entity, profile_id, operation)
        || batch.maximum_items == 0
        || batch.maximum_bytes == 0
    {
        return Err(DataError::InvalidBinding);
    }
    let route = route.ok_or(DataError::InvalidBinding)?;
    Ok((entity, batch.maximum_items, batch.maximum_bytes, route))
}

fn validate_item(
    entity: &CompiledEntity,
    operation: DataImportOperation,
    profile_id: &str,
    value: Value,
) -> Result<Value, DataError> {
    let object = value.as_object().ok_or(DataError::InvalidItem)?;
    let profile = entity
        .access_profiles
        .get(profile_id)
        .ok_or(DataError::InvalidBinding)?;
    match operation {
        DataImportOperation::Create => {
            require_exact_keys(object, &["operation", "data"])?;
            if object.get("operation").and_then(Value::as_str) != Some("create") {
                return Err(DataError::InvalidItem);
            }
            let data = object
                .get("data")
                .and_then(Value::as_object)
                .ok_or(DataError::InvalidItem)?;
            validate_create_data(entity, profile_id, data)?;
        }
        DataImportOperation::Patch => {
            if object.contains_key("recordIdentifier") {
                return Err(DataError::RetiredRecordIdentifier);
            }
            require_exact_keys(object, &["operation", "recordId", "ifMatch", "patch"])?;
            if object.get("operation").and_then(Value::as_str) != Some("patch")
                || !object
                    .get("recordId")
                    .and_then(Value::as_str)
                    .is_some_and(valid_uuid)
                || !object
                    .get("ifMatch")
                    .and_then(Value::as_str)
                    .is_some_and(valid_strong_etag)
            {
                return Err(DataError::InvalidItem);
            }
            let patch = object
                .get("patch")
                .and_then(Value::as_array)
                .ok_or(DataError::InvalidItem)?;
            validate_patch(entity, profile, patch)?;
        }
    }
    Ok(value)
}

fn validate_create_data(
    entity: &CompiledEntity,
    profile_id: &str,
    data: &Map<String, Value>,
) -> Result<(), DataError> {
    let profile = &entity.access_profiles[profile_id];
    if entity
        .stored_fields
        .iter()
        .any(|field| field.required && !data.contains_key(&field.logical.api_name))
    {
        return Err(DataError::InvalidItem);
    }
    for (api_name, value) in data {
        let stored = stored_field_by_api_name(entity, api_name).ok_or(DataError::InvalidItem)?;
        let field = entity
            .fields
            .get(&stored.logical.id)
            .ok_or(DataError::InvalidItem)?;
        if !profile.writable_fields.contains(&stored.logical.id)
            || value.is_null() && field.required
            || !value.is_null() && !validate_field_value(FieldValue::Json(value), &field.field_type)
        {
            return Err(DataError::InvalidItem);
        }
    }
    Ok(())
}

fn validate_patch(
    entity: &CompiledEntity,
    profile: &crate::contract::AccessProfileSource,
    patch: &[Value],
) -> Result<(), DataError> {
    if patch.is_empty() || patch.len() > MAX_PATCH_OPERATIONS {
        return Err(DataError::InvalidItem);
    }
    let mut mutated = false;
    for operation in patch {
        let operation = operation.as_object().ok_or(DataError::InvalidItem)?;
        let name = operation
            .get("op")
            .and_then(Value::as_str)
            .ok_or(DataError::InvalidItem)?;
        let path = operation
            .get("path")
            .and_then(Value::as_str)
            .ok_or(DataError::InvalidItem)?;
        let api_name = patch_field(path)?;
        let stored = stored_field_by_api_name(entity, &api_name).ok_or(DataError::InvalidItem)?;
        let field_id = &stored.logical.id;
        let field = entity.fields.get(field_id).ok_or(DataError::InvalidItem)?;
        match name {
            "add" | "replace" => {
                require_exact_keys(operation, &["op", "path", "value"])?;
                let value = &operation["value"];
                if !profile.writable_fields.contains(field_id)
                    || value.is_null() && field.required
                    || !value.is_null()
                        && !validate_field_value(FieldValue::Json(value), &field.field_type)
                {
                    return Err(DataError::InvalidItem);
                }
                mutated = true;
            }
            "remove" => {
                require_exact_keys(operation, &["op", "path"])?;
                if field.required || !profile.writable_fields.contains(field_id) {
                    return Err(DataError::InvalidItem);
                }
                mutated = true;
            }
            "test" => {
                require_exact_keys(operation, &["op", "path", "value"])?;
                let value = &operation["value"];
                if !profile.readable_fields.contains(field_id)
                    || !value.is_null()
                        && !validate_field_value(FieldValue::Json(value), &field.field_type)
                {
                    return Err(DataError::InvalidItem);
                }
            }
            _ => return Err(DataError::InvalidItem),
        }
    }
    if !mutated {
        return Err(DataError::InvalidItem);
    }
    Ok(())
}

fn patch_field(path: &str) -> Result<String, DataError> {
    let encoded = path.strip_prefix("/data/").ok_or(DataError::InvalidItem)?;
    if encoded.is_empty() || encoded.contains('/') {
        return Err(DataError::InvalidItem);
    }
    let mut decoded = String::new();
    let mut chars = encoded.chars();
    while let Some(character) = chars.next() {
        if character != '~' {
            decoded.push(character);
            continue;
        }
        match chars.next() {
            Some('0') => decoded.push('~'),
            Some('1') => decoded.push('/'),
            _ => return Err(DataError::InvalidItem),
        }
    }
    if !valid_binding(&decoded) {
        return Err(DataError::InvalidItem);
    }
    Ok(decoded)
}

fn stored_field_by_api_name<'a>(
    entity: &'a CompiledEntity,
    api_name: &str,
) -> Option<&'a CompiledStoredField> {
    entity
        .stored_fields
        .iter()
        .find(|field| field.logical.api_name == api_name)
}

fn stored_field_by_id<'a>(
    entity: &'a CompiledEntity,
    field_id: &str,
) -> Option<&'a CompiledStoredField> {
    entity
        .stored_fields
        .iter()
        .find(|field| field.logical.id == field_id)
}

fn require_exact_keys(object: &Map<String, Value>, expected: &[&str]) -> Result<(), DataError> {
    if object.len() != expected.len() || expected.iter().any(|key| !object.contains_key(*key)) {
        return Err(DataError::InvalidItem);
    }
    Ok(())
}

fn plan_chunks(
    input: &[u8],
    parsed: &[(Value, usize)],
    maximum_items: u16,
    maximum_bytes: u32,
) -> Result<Vec<DataChunk>, DataError> {
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < parsed.len() {
        let maximum_end = parsed
            .len()
            .min(start.saturating_add(maximum_items as usize));
        let mut accepted = None;
        for end in start + 1..=maximum_end {
            let items = parsed[start..end]
                .iter()
                .map(|(item, _)| item.clone())
                .collect::<Vec<_>>();
            let body =
                canonicalize_json(&json!({"items": items})).map_err(|_| DataError::InvalidItem)?;
            if body.len() > maximum_bytes as usize {
                break;
            }
            accepted = Some((end, body));
        }
        let Some((end, body)) = accepted else {
            return Err(DataError::ItemTooLarge);
        };
        let next_byte_offset = parsed[end - 1].1;
        chunks.push(DataChunk {
            index: chunks.len() as u64,
            start_item: start as u64,
            end_item: end as u64,
            next_byte_offset: next_byte_offset as u64,
            digest: sha256_hex(&body),
            prefix_digest: sha256_hex(&input[..next_byte_offset]),
            canonical_body: body,
        });
        start = end;
    }
    Ok(chunks)
}

/// The chunk-planning algorithm a durable ingestion run must be announced
/// with. The run refuses any other algorithm so remaining source bytes are
/// never reinterpreted under a different chunking contract.
pub(crate) const RUN_CHUNK_ALGORITHM_VERSION: &str = CHUNK_ALGORITHM_VERSION;

/// The compiled bulk route one ingestion run drives: the `batch` route, or
/// the `import` route the ingestion-run surface alone serves. The compiler
/// refuses both on one entity, so at most one matches. resolve_import_binding
/// admits a client-side plan under the same lookup.
pub(crate) fn ingestion_route<'a>(
    registry: &'a CompiledRegistry,
    entity_id: &str,
    profile_id: &str,
) -> Option<&'a CompiledRoute> {
    registry.routes().routes.iter().find(|route| {
        route.entity_id == entity_id
            && matches!(route.operation, Operation::Batch | Operation::Import)
            && route.method == HttpMethod::Post
            && route.access_profiles.iter().any(|id| id == profile_id)
    })
}

/// Canonical batch body and digest for the items of one chunk. A durable run
/// binds and stores exactly these bytes, and a submission must announce the
/// digest this canonical body hashes to.
#[cfg(feature = "runtime")]
pub(crate) fn canonical_chunk_body(items: &[Value]) -> Result<(Vec<u8>, String), DataError> {
    let body = canonicalize_json(&json!({ "items": items })).map_err(|_| DataError::InvalidItem)?;
    let digest = sha256_hex(&body);
    Ok((body, digest))
}

/// The server-derived idempotency key for one ingestion-run chunk attempt.
/// Mirrors the client-side checkpoint derivation exactly, so a resubmitted
/// chunk replays the same attempt whether the client or the run API drove it.
pub(crate) fn ingestion_chunk_idempotency_key(
    import_id: &str,
    input_digest: &str,
    chunk_index: u64,
    chunk_digest: &str,
) -> Result<String, DataError> {
    let binding = canonicalize_json(&json!({
        "domain": IDEMPOTENCY_DOMAIN,
        "importId": import_id,
        "inputDigest": input_digest,
        "chunkIndex": chunk_index,
        "chunkDigest": chunk_digest,
    }))
    .map_err(|_| DataError::InvalidBinding)?;
    Ok(format!("breg-data-v1-{}", sha256_hex(&binding)))
}

/// Bounded integer members of the checkpoint documents.
mod members {
    use registry_platform_yaml::{BoundedU32, BoundedU64, Invalid};
    use serde::{Deserialize, Deserializer};

    const MAX_INPUT_BYTES: u64 = super::MAX_DATA_IMPORT_INPUT_BYTES as u64;
    const MAX_INPUT_ITEMS: u64 = super::MAX_INPUT_ITEMS as u64;
    const MAX_BATCH_ITEMS: u32 = crate::compiler::MAX_BATCH_ITEMS as u32;

    pub(super) fn input_bytes<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        BoundedU64::<0, MAX_INPUT_BYTES>::deserialize(deserializer).map(BoundedU64::get)
    }

    pub(super) fn input_items<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        BoundedU64::<0, MAX_INPUT_ITEMS>::deserialize(deserializer).map(BoundedU64::get)
    }

    pub(super) fn batch_items<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u16, D::Error> {
        let items = BoundedU32::<1, MAX_BATCH_ITEMS>::deserialize(deserializer)?;
        u16::try_from(items.get())
            .map_err(|_| Invalid::out_of_range(1, MAX_BATCH_ITEMS).into_error())
    }

    pub(super) fn batch_bytes<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
        BoundedU32::<1, { crate::compiler::MAX_BATCH_BYTES }>::deserialize(deserializer)
            .map(BoundedU32::get)
    }

    /// An export has no size bound of its own: it grows by one page per
    /// resumed run.
    pub(super) fn export_count<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<u64, D::Error> {
        BoundedU64::<0, { u64::MAX }>::deserialize(deserializer).map(BoundedU64::get)
    }
}

/// The checkpoint `bregctl data import` keeps beside its run. The shared
/// reader checks and removes the header before the members are decoded, so
/// the header members are written from the format and never read.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DataImportCheckpoint {
    #[serde(skip_deserializing, default = "import_checkpoint_api_version")]
    api_version: String,
    #[serde(skip_deserializing, default = "import_checkpoint_kind")]
    kind: String,
    package_revision: String,
    schema_fingerprint: String,
    entity_id: String,
    operation: DataImportOperation,
    profile_id: String,
    input_digest: String,
    #[serde(deserialize_with = "members::input_bytes")]
    input_length: u64,
    #[serde(deserialize_with = "members::input_items")]
    item_count: u64,
    chunk_algorithm_version: String,
    #[serde(deserialize_with = "members::batch_items")]
    maximum_items: u16,
    #[serde(deserialize_with = "members::batch_bytes")]
    maximum_bytes: u32,
    import_id: String,
    #[serde(deserialize_with = "members::input_items")]
    next_item_index: u64,
    #[serde(deserialize_with = "members::input_bytes")]
    next_byte_offset: u64,
    committed_prefix_digest: String,
    #[serde(deserialize_with = "members::input_items")]
    completed_chunk_count: u64,
    complete: bool,
}

impl fmt::Debug for DataImportCheckpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DataImportCheckpoint")
            .field("operation", &self.operation)
            .field("input_length", &self.input_length)
            .field("item_count", &self.item_count)
            .field("next_item_index", &self.next_item_index)
            .field("next_byte_offset", &self.next_byte_offset)
            .field("completed_chunk_count", &self.completed_chunk_count)
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl DataImportCheckpoint {
    pub fn start(
        plan: &DataImportPlan,
        package_revision: &str,
        schema_fingerprint: &str,
    ) -> Result<Self, DataError> {
        validate_checkpoint_binding(package_revision, schema_fingerprint)?;
        Ok(Self {
            api_version: IMPORT_CHECKPOINT_API_VERSION.to_owned(),
            kind: IMPORT_CHECKPOINT_KIND.to_owned(),
            package_revision: package_revision.to_owned(),
            schema_fingerprint: schema_fingerprint.to_owned(),
            entity_id: plan.entity_id.clone(),
            operation: plan.operation,
            profile_id: plan.profile_id.clone(),
            input_digest: plan.input_digest.clone(),
            input_length: plan.input_length,
            item_count: plan.item_count,
            chunk_algorithm_version: CHUNK_ALGORITHM_VERSION.to_owned(),
            maximum_items: plan.maximum_items,
            maximum_bytes: plan.maximum_bytes,
            import_id: Uuid::new_v4().to_string(),
            next_item_index: 0,
            next_byte_offset: 0,
            committed_prefix_digest: sha256_hex(&[]),
            completed_chunk_count: 0,
            complete: false,
        })
    }

    /// Starts a checkpoint for an import whose identity an earlier run
    /// recorded, so a rebuilt checkpoint keeps the import identity its chunk
    /// idempotency keys derive from.
    pub fn start_with_import_id(
        plan: &DataImportPlan,
        package_revision: &str,
        schema_fingerprint: &str,
        import_id: &str,
    ) -> Result<Self, DataError> {
        let mut checkpoint = Self::start(plan, package_revision, schema_fingerprint)?;
        import_id.clone_into(&mut checkpoint.import_id);
        checkpoint.validate_resume(plan, package_revision, schema_fingerprint, import_id)?;
        Ok(checkpoint)
    }

    /// Reads a checkpoint document through the shared reader, naming it
    /// `file` in diagnostics. No member is compared with an import here.
    pub fn read(file: &str, bytes: &[u8]) -> Result<Self, DataError> {
        Reader::new(file)
            .decode::<Self>(bytes, &Expect::one(&IMPORT_CHECKPOINT_FORMAT))
            .map(|decoded| decoded.value)
            .map_err(DataError::CheckpointDocument)
    }

    /// Restores a checkpoint only when its random import identity matches the
    /// identity retained by the executor for this import.
    pub fn from_json(
        file: &str,
        bytes: &[u8],
        plan: &DataImportPlan,
        package_revision: &str,
        schema_fingerprint: &str,
        expected_import_id: &str,
    ) -> Result<Self, DataError> {
        let checkpoint = Self::read(file, bytes)?;
        checkpoint.validate_resume(
            plan,
            package_revision,
            schema_fingerprint,
            expected_import_id,
        )?;
        Ok(checkpoint)
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, DataError> {
        canonicalize_json(&serde_json::to_value(self).map_err(|_| DataError::CheckpointMismatch)?)
            .map_err(|_| DataError::CheckpointMismatch)
    }

    /// Checks every import binding against the plan and executor-held import
    /// identity.
    pub fn validate_resume(
        &self,
        plan: &DataImportPlan,
        package_revision: &str,
        schema_fingerprint: &str,
        expected_import_id: &str,
    ) -> Result<(), DataError> {
        validate_checkpoint_binding(package_revision, schema_fingerprint)
            .map_err(|_| DataError::CheckpointMismatch)?;
        if self.package_revision != package_revision
            || self.schema_fingerprint != schema_fingerprint
            || self.entity_id != plan.entity_id
            || self.operation != plan.operation
            || self.profile_id != plan.profile_id
            || self.input_digest != plan.input_digest
            || self.input_length != plan.input_length
            || self.item_count != plan.item_count
            || self.chunk_algorithm_version != CHUNK_ALGORITHM_VERSION
            || self.maximum_items != plan.maximum_items
            || self.maximum_bytes != plan.maximum_bytes
            || !valid_import_uuid(&self.import_id)
            || self.import_id != expected_import_id
        {
            return Err(DataError::CheckpointMismatch);
        }
        let completed = usize::try_from(self.completed_chunk_count)
            .map_err(|_| DataError::CheckpointMismatch)?;
        if completed > plan.chunks.len() {
            return Err(DataError::CheckpointMismatch);
        }
        let (next_item_index, next_byte_offset, committed_prefix_digest) = if completed == 0 {
            (0, 0, sha256_hex(&[]))
        } else {
            let chunk = &plan.chunks[completed - 1];
            (
                chunk.end_item,
                chunk.next_byte_offset,
                chunk.prefix_digest.clone(),
            )
        };
        let complete = completed == plan.chunks.len();
        if self.next_item_index != next_item_index
            || self.next_byte_offset != next_byte_offset
            || self.committed_prefix_digest != committed_prefix_digest
            || self.complete != complete
        {
            return Err(DataError::CheckpointMismatch);
        }
        Ok(())
    }

    pub fn idempotency_key(
        &self,
        plan: &DataImportPlan,
        chunk_index: u64,
        package_revision: &str,
        schema_fingerprint: &str,
        expected_import_id: &str,
    ) -> Result<String, DataError> {
        self.validate_resume(
            plan,
            package_revision,
            schema_fingerprint,
            expected_import_id,
        )?;
        let chunk = plan
            .chunks
            .get(usize::try_from(chunk_index).map_err(|_| DataError::InvalidBinding)?)
            .ok_or(DataError::InvalidBinding)?;
        ingestion_chunk_idempotency_key(
            &self.import_id,
            &self.input_digest,
            chunk_index,
            &chunk.digest,
        )
    }

    pub fn commit_chunk(
        &mut self,
        plan: &DataImportPlan,
        package_revision: &str,
        schema_fingerprint: &str,
        chunk_index: u64,
        expected_import_id: &str,
    ) -> Result<(), DataError> {
        self.validate_resume(
            plan,
            package_revision,
            schema_fingerprint,
            expected_import_id,
        )?;
        if self.complete || chunk_index != self.completed_chunk_count {
            return Err(DataError::CheckpointMismatch);
        }
        let chunk = plan
            .chunks
            .get(usize::try_from(chunk_index).map_err(|_| DataError::CheckpointMismatch)?)
            .ok_or(DataError::CheckpointMismatch)?;
        self.next_item_index = chunk.end_item;
        self.next_byte_offset = chunk.next_byte_offset;
        self.committed_prefix_digest
            .clone_from(&chunk.prefix_digest);
        self.completed_chunk_count += 1;
        self.complete = self.completed_chunk_count == plan.chunks.len() as u64;
        Ok(())
    }

    pub fn next_item_index(&self) -> u64 {
        self.next_item_index
    }

    pub fn next_byte_offset(&self) -> u64 {
        self.next_byte_offset
    }

    pub fn completed_chunk_count(&self) -> u64 {
        self.completed_chunk_count
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn import_id(&self) -> &str {
        &self.import_id
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataImportProgress {
    chunk_index: u64,
    committed_items: u64,
    complete: bool,
}

impl DataImportProgress {
    pub fn chunk_index(&self) -> u64 {
        self.chunk_index
    }

    pub fn committed_items(&self) -> u64 {
        self.committed_items
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }
}

/// Execute exactly one bounded import chunk through the compiled HTTP batch
/// route. The dispatcher owns bearer admission and must send this request to
/// the ordinary authenticated Registry router.
pub async fn execute_import_chunk<Dispatch, DispatchFuture, DispatchError>(
    plan: &DataImportPlan,
    checkpoint: &mut DataImportCheckpoint,
    package_revision: &str,
    schema_fingerprint: &str,
    expected_import_id: &str,
    mut dispatch: Dispatch,
) -> Result<Option<DataImportProgress>, DataError>
where
    Dispatch: FnMut(DataHttpRequest) -> DispatchFuture,
    DispatchFuture: Future<Output = Result<DataHttpResponse, DispatchError>>,
{
    // An `import` grant has no raw batch route; its chunks commit only
    // through a durable ingestion run.
    if plan.through_import {
        return Err(DataError::InvalidBinding);
    }
    checkpoint.validate_resume(
        plan,
        package_revision,
        schema_fingerprint,
        expected_import_id,
    )?;
    if checkpoint.is_complete() {
        return Ok(None);
    }
    let chunk_index = checkpoint.completed_chunk_count();
    let chunk = plan
        .chunks
        .get(usize::try_from(chunk_index).map_err(|_| DataError::CheckpointMismatch)?)
        .ok_or(DataError::CheckpointMismatch)?;
    let idempotency_key = checkpoint.idempotency_key(
        plan,
        chunk_index,
        package_revision,
        schema_fingerprint,
        expected_import_id,
    )?;
    let request = DataHttpRequest {
        method: DataHttpMethod::Post,
        path_and_query: query_path(
            &plan.route_path,
            &[("accessProfile", plan.profile_id.as_str())],
        ),
        content_type: Some("application/json"),
        idempotency_key: Some(idempotency_key),
        body: chunk.canonical_body.clone(),
    };
    let response = dispatch(request)
        .await
        .map_err(|_| DataError::TransportUnavailable)?;
    validate_import_response(&response, plan, chunk)?;
    checkpoint.commit_chunk(
        plan,
        package_revision,
        schema_fingerprint,
        chunk_index,
        expected_import_id,
    )?;
    Ok(Some(DataImportProgress {
        chunk_index,
        committed_items: chunk.end_item - chunk.start_item,
        complete: checkpoint.is_complete(),
    }))
}

#[derive(Clone, Eq, PartialEq)]
pub struct DataExportPlan {
    registry_id: String,
    dataset_id: String,
    entity_id: String,
    profile_id: String,
    requested_fields: Vec<String>,
    route_path: String,
    maximum_page_size: u16,
    response_fields: BTreeMap<String, (FieldTypeSource, bool)>,
}

impl fmt::Debug for DataExportPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DataExportPlan")
            .field("field_count", &self.requested_fields.len())
            .finish_non_exhaustive()
    }
}

impl DataExportPlan {
    pub fn from_compiled<I, S>(
        registry: &CompiledRegistry,
        entity_id: &str,
        profile_id: &str,
        requested_fields: I,
    ) -> Result<Self, DataError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if !valid_binding(entity_id) || !valid_binding(profile_id) {
            return Err(DataError::InvalidBinding);
        }
        let entity = registry
            .entities()
            .get(entity_id)
            .ok_or(DataError::InvalidBinding)?;
        let profile = entity
            .access_profiles
            .get(profile_id)
            .ok_or(DataError::InvalidBinding)?;
        let fields = requested_fields
            .into_iter()
            .map(Into::into)
            .collect::<Vec<_>>();
        if fields.is_empty()
            || fields.iter().any(|field| !valid_binding(field))
            || fields.iter().collect::<BTreeSet<_>>().len() != fields.len()
        {
            return Err(DataError::InvalidBinding);
        }
        let requested_api_names = fields.iter().cloned().collect::<BTreeSet<_>>();
        let requested = requested_api_names
            .iter()
            .map(|api_name| {
                entity
                    .stored_fields
                    .iter()
                    .map(|field| &field.logical)
                    .chain(entity.derived_fields.values().map(|field| &field.logical))
                    .find(|field| field.api_name == *api_name)
                    .map(|field| field.id.clone())
                    .ok_or(DataError::InvalidBinding)
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        let expected_projection = profile.readable_fields.iter().cloned().collect::<Vec<_>>();
        let access_matches = registry.access().entries.iter().any(|entry| {
            entry.entity_id == entity_id
                && entry.operation == Operation::List
                && entry.profile_ids.contains(profile_id)
        });
        let route = registry.routes().routes.iter().find(|route| {
            route.entity_id == entity_id
                && route.operation == Operation::List
                && route.method == HttpMethod::Get
                && route.query_kind == Some(CompiledQueryKind::List)
                && route.access_profiles.iter().any(|id| id == profile_id)
        });
        let query = route.and_then(|route| {
            registry.queries().operations.iter().find(|query| {
                query.entity_id == entity_id
                    && query.profile_id == profile_id
                    && query.kind == CompiledQueryKind::List
                    && query.route_id == route.id
                    && query.projection_fields == expected_projection
                    && requested
                        .iter()
                        .all(|field| query.projection_fields.contains(field))
            })
        });
        if !profile.allow_data_export
            || !profile.operations.contains(&Operation::List)
            || profile.readable_fields.is_empty()
            || !requested.is_subset(&profile.readable_fields)
            || !access_matches
            || query.is_none()
        {
            return Err(DataError::InvalidBinding);
        }
        let response_fields = requested_api_names
            .iter()
            .map(|api_name| {
                if let Some(field) = stored_field_by_api_name(entity, api_name) {
                    return (
                        api_name.clone(),
                        (field.logical.field_type.clone(), field.required),
                    );
                }
                let field = entity
                    .derived_fields
                    .values()
                    .find(|field| field.logical.api_name == *api_name)
                    .expect("requested fields were resolved against compiled data fields");
                (api_name.clone(), (field.logical.field_type.clone(), false))
            })
            .collect();
        Ok(Self {
            registry_id: registry.registry_id().to_owned(),
            dataset_id: entity
                .primary_dataset
                .clone()
                .ok_or(DataError::InvalidBinding)?,
            entity_id: entity_id.to_owned(),
            profile_id: profile_id.to_owned(),
            requested_fields: requested_api_names.into_iter().collect(),
            route_path: route.expect("checked list route").path.clone(),
            maximum_page_size: query.expect("checked list query").max_page_size,
            response_fields,
        })
    }

    pub fn entity_id(&self) -> &str {
        &self.entity_id
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub fn requested_fields(&self) -> &[String] {
        &self.requested_fields
    }
}

/// Why a compiled registry cannot serve a complete status extract under the
/// named profile. Each refusal names the part of the profile or the binding
/// that is wrong and carries no record value.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum StatusExtractPlanError {
    #[error("the Record type is not declared in the package")]
    UnknownRecordType,
    #[error("the access profile does not grant the Record type")]
    UnknownProfile,
    #[error("the field {0} is named more than once")]
    DuplicateField(String),
    #[error("the access profile does not declare allowDataExport for the Record type")]
    ExportNotAllowed,
    #[error("the access profile does not grant the snapshot operation on the Record type")]
    SnapshotNotGranted,
    #[error("the access profile's snapshot read requires search filters, so it cannot read every record")]
    RequiredFilters,
    #[error("the access profile reads the Record type under row boundaries")]
    RowBoundaries,
    #[error("the access profile reads the Record type under membership boundaries")]
    MembershipBoundaries,
    #[error("the access profile reads the Record type under a consent requirement")]
    ConsentRequirement,
    #[error("the access profile reads the Record type acting for a party")]
    ActingFor,
    #[error("the access profile reads the Record type under a task grant")]
    TaskGrant,
    #[error("the disclosure condition {0} can withhold whole records from the access profile")]
    RecordDisclosureCondition(String),
    #[error("the disclosure condition {condition} can withhold the field {field} from the access profile")]
    FieldDisclosureCondition { condition: String, field: String },
    #[error("the field {field} is not a stored field of the Record type; its stored fields are {}", .valid.join(", "))]
    UnknownField { field: String, valid: Vec<String> },
    #[error("the access profile cannot read the field {0} in a snapshot")]
    FieldNotReadable(String),
    #[error("the field {0} is stored encrypted, and an extract never carries an encrypted field")]
    EncryptedField(String),
    #[error("the selector fields are not exactly one declared unique key of the Record type")]
    NotAUniqueKey,
    #[error("the selector field {0} is optional, and every field of an extract's key must be required, so no record is written without a key")]
    OptionalSelectorField(String),
}

/// The compiled facts one status reconciliation extract reads: the whole
/// Record type through its `:snapshot` route under one export-enabled access
/// profile that sees every current record, the selector fields that form one
/// declared unique key, and one status field.
///
/// The plan refuses any profile condition that would leave records or fields
/// out without saying so. A consumer of the extract reads a missing record as
/// a removed one, so an extract that is silently partial would be wrong rather
/// than short.
#[derive(Clone, Eq, PartialEq)]
pub struct StatusExtractPlan {
    entity_id: String,
    profile_id: String,
    record_route: String,
    maximum_page_size: u16,
    selectors: Vec<StatusExtractMember>,
    status: StatusExtractMember,
}

/// One field a status extract carries: its compiled field id, which names it
/// in the extract as a Record hook's projected values name it, and its Record
/// API name, which the snapshot answer uses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusExtractMember {
    field_id: String,
    api_field: String,
}

impl StatusExtractMember {
    pub fn field_id(&self) -> &str {
        &self.field_id
    }

    /// The name the snapshot answer carries the value under.
    pub fn api_field(&self) -> &str {
        &self.api_field
    }

    /// The name the extract writes the value under. This is the one place
    /// that choice is made.
    pub fn projection_name(&self) -> &str {
        &self.field_id
    }
}

impl fmt::Debug for StatusExtractPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StatusExtractPlan")
            .field("selector_count", &self.selectors.len())
            .finish_non_exhaustive()
    }
}

impl StatusExtractPlan {
    /// Check the binding against the compiled registry, reporting every
    /// refusal it finds rather than the first. `selectors` and `status` are
    /// compiled field ids.
    pub fn from_compiled(
        registry: &CompiledRegistry,
        entity_id: &str,
        profile_id: &str,
        selectors: Vec<String>,
        status: String,
    ) -> Result<Self, Vec<StatusExtractPlanError>> {
        let entity = registry
            .entities()
            .get(entity_id)
            .ok_or_else(|| vec![StatusExtractPlanError::UnknownRecordType])?;
        let profile = entity
            .access_profiles
            .get(profile_id)
            .ok_or_else(|| vec![StatusExtractPlanError::UnknownProfile])?;
        let mut errors = Vec::new();

        let members = selectors.iter().chain(std::iter::once(&status));
        let mut named = BTreeSet::new();
        for field_id in members.clone() {
            if !named.insert(field_id.as_str()) {
                errors.push(StatusExtractPlanError::DuplicateField(field_id.clone()));
            }
        }

        if !profile.allow_data_export {
            errors.push(StatusExtractPlanError::ExportNotAllowed);
        }
        let route = registry.routes().routes.iter().find(|route| {
            route.entity_id == entity_id
                && route.operation == Operation::Snapshot
                && route.method == HttpMethod::Get
                && route.query_kind == Some(CompiledQueryKind::Snapshot)
                && route.access_profiles.iter().any(|id| id == profile_id)
        });
        let query = route.and_then(|route| {
            registry.queries().operations.iter().find(|query| {
                query.entity_id == entity_id
                    && query.profile_id == profile_id
                    && query.kind == CompiledQueryKind::Snapshot
                    && query.route_id == route.id
            })
        });
        let access_matches = registry.access().entries.iter().any(|entry| {
            entry.entity_id == entity_id
                && entry.operation == Operation::Snapshot
                && entry.profile_ids.contains(profile_id)
        });
        let snapshot = match query {
            Some(query) if profile.operations.contains(&Operation::Snapshot) && access_matches => {
                Some(query)
            }
            _ => {
                errors.push(StatusExtractPlanError::SnapshotNotGranted);
                None
            }
        };
        if snapshot.is_some_and(|query| !query.required_filters.is_empty()) {
            errors.push(StatusExtractPlanError::RequiredFilters);
        }
        if !profile.row_boundaries.is_empty() {
            errors.push(StatusExtractPlanError::RowBoundaries);
        }
        if !profile.membership_boundaries.is_empty()
            || entity
                .membership_boundaries
                .get(profile_id)
                .is_some_and(|boundaries| !boundaries.is_empty())
        {
            errors.push(StatusExtractPlanError::MembershipBoundaries);
        }
        if !profile.require_consent.is_empty()
            || entity
                .consent_requirements
                .get(profile_id)
                .is_some_and(|requirements| !requirements.is_empty())
        {
            errors.push(StatusExtractPlanError::ConsentRequirement);
        }
        if profile.acting_for.is_some() {
            errors.push(StatusExtractPlanError::ActingFor);
        }
        if profile.task_grant.is_some() {
            errors.push(StatusExtractPlanError::TaskGrant);
        }

        // Field id to API name, for every named field the Record type stores.
        let mut api_fields = BTreeMap::new();
        for field_id in members {
            let Some(field) = entity
                .stored_fields
                .iter()
                .find(|field| field.logical.id == *field_id)
            else {
                errors.push(StatusExtractPlanError::UnknownField {
                    field: field_id.clone(),
                    valid: entity
                        .stored_fields
                        .iter()
                        .map(|field| field.logical.id.clone())
                        .collect(),
                });
                continue;
            };
            if field.logical.encryption.is_some() {
                errors.push(StatusExtractPlanError::EncryptedField(field_id.clone()));
            }
            if !field.required && selectors.contains(field_id) {
                errors.push(StatusExtractPlanError::OptionalSelectorField(
                    field_id.clone(),
                ));
            }
            if snapshot.is_some_and(|query| !query.projection_fields.contains(field_id)) {
                errors.push(StatusExtractPlanError::FieldNotReadable(field_id.clone()));
            }
            api_fields.insert(field_id.as_str(), field.logical.api_name.as_str());
        }

        for condition in &entity.disclosure_conditions {
            if condition.exempt_profiles.contains(profile_id) {
                continue;
            }
            match &condition.withhold {
                DisclosureWithhold::Record | DisclosureWithhold::History => errors.push(
                    StatusExtractPlanError::RecordDisclosureCondition(condition.id.clone()),
                ),
                DisclosureWithhold::Fields(withheld) => {
                    for field_id in api_fields.keys() {
                        if withheld.contains(*field_id) {
                            errors.push(StatusExtractPlanError::FieldDisclosureCondition {
                                condition: condition.id.clone(),
                                field: (*field_id).to_owned(),
                            });
                        }
                    }
                }
            }
        }

        let selector_ids = selectors
            .iter()
            .map(String::as_str)
            .filter(|field_id| api_fields.contains_key(field_id))
            .collect::<BTreeSet<_>>();
        if selector_ids.len() == selectors.len() && !is_unique_key(entity, &selector_ids) {
            errors.push(StatusExtractPlanError::NotAUniqueKey);
        }

        if !errors.is_empty() {
            return Err(errors);
        }
        let maximum_page_size = snapshot
            .expect("a plan without a snapshot query was refused above")
            .max_page_size;
        // The field ids borrow from `selectors` and `status`, which move into
        // the plan below.
        let api_fields = api_fields
            .into_iter()
            .map(|(field_id, api_field)| (field_id.to_owned(), api_field.to_owned()))
            .collect::<BTreeMap<_, _>>();
        let member = |field_id: String| StatusExtractMember {
            api_field: api_fields[&field_id].clone(),
            field_id,
        };
        Ok(Self {
            entity_id: entity_id.to_owned(),
            profile_id: profile_id.to_owned(),
            record_route: entity.route.clone(),
            maximum_page_size,
            selectors: selectors.into_iter().map(member).collect(),
            status: member(status),
        })
    }

    pub fn entity_id(&self) -> &str {
        &self.entity_id
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    /// The Record type's authored API route, which the `:snapshot` read
    /// extends.
    pub fn record_route(&self) -> &str {
        &self.record_route
    }

    /// The compiled snapshot page bound for this profile.
    pub fn maximum_page_size(&self) -> u16 {
        self.maximum_page_size
    }

    /// The selector fields, which together form one declared unique key.
    pub fn selectors(&self) -> &[StatusExtractMember] {
        &self.selectors
    }

    pub fn status(&self) -> &StatusExtractMember {
        &self.status
    }

    /// Every field the extract carries, selectors first.
    pub fn members(&self) -> impl Iterator<Item = &StatusExtractMember> {
        self.selectors.iter().chain(std::iter::once(&self.status))
    }

    /// The Record API names the snapshot read selects, selectors first.
    pub fn api_fields(&self) -> impl Iterator<Item = &str> {
        self.members().map(StatusExtractMember::api_field)
    }
}

/// Whether `field_ids` is exactly the field set of one declared unique
/// constraint that holds over every current record: unconditional, or
/// conditioned only on the record being active, which every record a snapshot
/// serves is.
fn is_unique_key(entity: &CompiledEntity, field_ids: &BTreeSet<&str>) -> bool {
    entity.constraints.values().any(|constraint| {
        matches!(
            constraint,
            ConstraintSource::Unique { fields, when, .. }
                if fields.len() == field_ids.len()
                    && fields.iter().all(|field| field_ids.contains(field.as_str()))
                    && when.as_ref().is_none_or(|predicates| {
                        predicates.as_slice() == [UniqueWhenPredicate::ActiveLifecycle {}]
                    })
        )
    })
}

/// The checkpoint `bregctl data export` keeps beside its output. The shared
/// reader checks and removes the header before the members are decoded, so
/// the header members are written from the format and never read.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DataExportCheckpoint {
    #[serde(skip_deserializing, default = "export_checkpoint_api_version")]
    api_version: String,
    #[serde(skip_deserializing, default = "export_checkpoint_kind")]
    kind: String,
    package_revision: String,
    schema_fingerprint: String,
    entity_id: String,
    operation: Operation,
    profile_id: String,
    requested_fields: Vec<String>,
    #[serde(deserialize_with = "members::export_count")]
    output_length: u64,
    output_prefix_digest: String,
    #[serde(deserialize_with = "members::export_count")]
    record_count: u64,
    #[serde(deserialize_with = "members::export_count")]
    completed_page_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
    complete: bool,
}

/// Incremental validation and digest state for one export output file.
///
/// A resumed operator run constructs this state by streaming the existing
/// JSONL once. Each subsequent page updates it without retaining or rescanning
/// the complete export in memory.
#[derive(Clone)]
pub struct DataExportOutputState {
    output_length: u64,
    record_count: u64,
    hasher: Sha256,
}

impl fmt::Debug for DataExportOutputState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DataExportOutputState")
            .field("output_length", &self.output_length)
            .field("record_count", &self.record_count)
            .finish_non_exhaustive()
    }
}

impl DataExportOutputState {
    pub fn empty() -> Self {
        Self {
            output_length: 0,
            record_count: 0,
            hasher: Sha256::new(),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DataError> {
        Self::from_reader(bytes)
    }

    pub fn from_reader(reader: impl Read) -> Result<Self, DataError> {
        let mut reader = BufReader::new(reader);
        let mut state = Self::empty();
        loop {
            let mut line = Vec::new();
            let read = (&mut reader)
                .take((MAX_DATA_HTTP_RESPONSE_BYTES as u64) + 2)
                .read_until(b'\n', &mut line)
                .map_err(|_| DataError::CheckpointMismatch)?;
            if read == 0 {
                break;
            }
            if line.len() > MAX_DATA_HTTP_RESPONSE_BYTES + 1
                || canonical_jsonl_record_count(&line)? != 1
            {
                return Err(DataError::CheckpointMismatch);
            }
            state = state.append_validated_page(&line, 1)?;
        }
        Ok(state)
    }

    fn append_page(&self, page: &[u8], added_record_count: u64) -> Result<Self, DataError> {
        if canonical_jsonl_record_count(page)? != added_record_count {
            return Err(DataError::CheckpointMismatch);
        }
        self.append_validated_page(page, added_record_count)
    }

    fn append_validated_page(
        &self,
        page: &[u8],
        added_record_count: u64,
    ) -> Result<Self, DataError> {
        let output_length = self
            .output_length
            .checked_add(u64::try_from(page.len()).map_err(|_| DataError::CheckpointMismatch)?)
            .ok_or(DataError::CheckpointMismatch)?;
        let record_count = self
            .record_count
            .checked_add(added_record_count)
            .ok_or(DataError::CheckpointMismatch)?;
        let mut hasher = self.hasher.clone();
        hasher.update(page);
        Ok(Self {
            output_length,
            record_count,
            hasher,
        })
    }

    fn digest(&self) -> String {
        hex_digest(self.hasher.clone().finalize())
    }
}

struct DataExportPage<'a> {
    prior_output: &'a DataExportOutputState,
    bytes: &'a [u8],
    added_record_count: u64,
    next_cursor: Option<String>,
}

#[derive(Clone, Eq, PartialEq)]
enum DataExportContinuation {
    Initial,
    Next(String),
    Complete,
}

/// Executor-held continuation state for an export.
///
/// A live run advances this only after validating an HTTP page. A later run
/// may restore it from a checkpoint after the complete output prefix has been
/// streamed and matched to that checkpoint. The Registry endpoint remains the
/// authority for accepting the server-issued cursor.
#[derive(Clone, Eq, PartialEq)]
pub struct DataExportResumeState {
    package_revision: String,
    schema_fingerprint: String,
    entity_id: String,
    profile_id: String,
    requested_fields: Vec<String>,
    output_length: u64,
    output_prefix_digest: String,
    record_count: u64,
    completed_page_count: u64,
    continuation: DataExportContinuation,
}

impl fmt::Debug for DataExportResumeState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DataExportResumeState")
            .field("output_length", &self.output_length)
            .field("record_count", &self.record_count)
            .field("completed_page_count", &self.completed_page_count)
            .field(
                "continuation",
                &match &self.continuation {
                    DataExportContinuation::Initial => "initial",
                    DataExportContinuation::Next(_) => "next",
                    DataExportContinuation::Complete => "complete",
                },
            )
            .finish_non_exhaustive()
    }
}

impl DataExportResumeState {
    fn initial(plan: &DataExportPlan, package_revision: &str, schema_fingerprint: &str) -> Self {
        Self {
            package_revision: package_revision.to_owned(),
            schema_fingerprint: schema_fingerprint.to_owned(),
            entity_id: plan.entity_id.clone(),
            profile_id: plan.profile_id.clone(),
            requested_fields: plan.requested_fields.clone(),
            output_length: 0,
            output_prefix_digest: sha256_hex(&[]),
            record_count: 0,
            completed_page_count: 0,
            continuation: DataExportContinuation::Initial,
        }
    }

    fn next(
        &self,
        output: &DataExportOutputState,
        completed_page_count: u64,
        next_cursor: Option<String>,
    ) -> Self {
        Self {
            package_revision: self.package_revision.clone(),
            schema_fingerprint: self.schema_fingerprint.clone(),
            entity_id: self.entity_id.clone(),
            profile_id: self.profile_id.clone(),
            requested_fields: self.requested_fields.clone(),
            output_length: output.output_length,
            output_prefix_digest: output.digest(),
            record_count: output.record_count,
            completed_page_count,
            continuation: match next_cursor {
                Some(cursor) => DataExportContinuation::Next(cursor),
                None => DataExportContinuation::Complete,
            },
        }
    }

    fn next_cursor(&self) -> Option<&str> {
        match &self.continuation {
            DataExportContinuation::Next(cursor) => Some(cursor),
            DataExportContinuation::Initial | DataExportContinuation::Complete => None,
        }
    }

    fn is_complete(&self) -> bool {
        self.continuation == DataExportContinuation::Complete
    }

    fn from_checkpoint(checkpoint: &DataExportCheckpoint) -> Self {
        Self {
            package_revision: checkpoint.package_revision.clone(),
            schema_fingerprint: checkpoint.schema_fingerprint.clone(),
            entity_id: checkpoint.entity_id.clone(),
            profile_id: checkpoint.profile_id.clone(),
            requested_fields: checkpoint.requested_fields.clone(),
            output_length: checkpoint.output_length,
            output_prefix_digest: checkpoint.output_prefix_digest.clone(),
            record_count: checkpoint.record_count,
            completed_page_count: checkpoint.completed_page_count,
            continuation: if checkpoint.complete {
                DataExportContinuation::Complete
            } else if let Some(cursor) = &checkpoint.next_cursor {
                DataExportContinuation::Next(cursor.clone())
            } else {
                DataExportContinuation::Initial
            },
        }
    }
}

impl fmt::Debug for DataExportCheckpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DataExportCheckpoint")
            .field("operation", &self.operation)
            .field("field_count", &self.requested_fields.len())
            .field("output_length", &self.output_length)
            .field("record_count", &self.record_count)
            .field("cursor_present", &self.next_cursor.is_some())
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl DataExportCheckpoint {
    pub fn start(
        plan: &DataExportPlan,
        package_revision: &str,
        schema_fingerprint: &str,
    ) -> Result<(Self, DataExportResumeState), DataError> {
        validate_checkpoint_binding(package_revision, schema_fingerprint)?;
        let checkpoint = Self {
            api_version: EXPORT_CHECKPOINT_API_VERSION.to_owned(),
            kind: EXPORT_CHECKPOINT_KIND.to_owned(),
            package_revision: package_revision.to_owned(),
            schema_fingerprint: schema_fingerprint.to_owned(),
            entity_id: plan.entity_id.clone(),
            operation: Operation::List,
            profile_id: plan.profile_id.clone(),
            requested_fields: plan.requested_fields.clone(),
            output_length: 0,
            output_prefix_digest: sha256_hex(&[]),
            record_count: 0,
            completed_page_count: 0,
            next_cursor: None,
            complete: false,
        };
        Ok((
            checkpoint,
            DataExportResumeState::initial(plan, package_revision, schema_fingerprint),
        ))
    }

    /// Reads a checkpoint document through the shared reader, naming it
    /// `file` in diagnostics. No member is compared with an export here.
    pub fn read(file: &str, bytes: &[u8]) -> Result<Self, DataError> {
        Reader::new(file)
            .decode::<Self>(bytes, &Expect::one(&EXPORT_CHECKPOINT_FORMAT))
            .map(|decoded| decoded.value)
            .map_err(DataError::CheckpointDocument)
    }

    /// Restores a checkpoint only when its complete state matches the opaque
    /// state produced by the executor after the last observed HTTP page.
    pub fn from_json(
        file: &str,
        bytes: &[u8],
        plan: &DataExportPlan,
        package_revision: &str,
        schema_fingerprint: &str,
        output_prefix: &[u8],
        resume_state: &DataExportResumeState,
    ) -> Result<Self, DataError> {
        let output = DataExportOutputState::from_bytes(output_prefix)?;
        let checkpoint = Self::read(file, bytes)?;
        checkpoint.validate_resume_state(
            plan,
            package_revision,
            schema_fingerprint,
            &output,
            resume_state,
        )?;
        Ok(checkpoint)
    }

    /// Restores a checkpoint `read` returned after streaming and validating
    /// the output file it describes.
    pub fn resume(
        self,
        plan: &DataExportPlan,
        package_revision: &str,
        schema_fingerprint: &str,
        output: &DataExportOutputState,
    ) -> Result<(Self, DataExportResumeState), DataError> {
        let resume_state = DataExportResumeState::from_checkpoint(&self);
        self.validate_resume_state(
            plan,
            package_revision,
            schema_fingerprint,
            output,
            &resume_state,
        )?;
        Ok((self, resume_state))
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, DataError> {
        canonicalize_json(&serde_json::to_value(self).map_err(|_| DataError::CheckpointMismatch)?)
            .map_err(|_| DataError::CheckpointMismatch)
    }

    /// Checks filesystem output structurally and binds cursor and terminal
    /// state to the last executor-observed HTTP response.
    pub fn validate_resume(
        &self,
        plan: &DataExportPlan,
        package_revision: &str,
        schema_fingerprint: &str,
        output_prefix: &[u8],
        resume_state: &DataExportResumeState,
    ) -> Result<(), DataError> {
        let output = DataExportOutputState::from_bytes(output_prefix)?;
        self.validate_resume_state(
            plan,
            package_revision,
            schema_fingerprint,
            &output,
            resume_state,
        )
    }

    fn validate_resume_state(
        &self,
        plan: &DataExportPlan,
        package_revision: &str,
        schema_fingerprint: &str,
        output: &DataExportOutputState,
        resume_state: &DataExportResumeState,
    ) -> Result<(), DataError> {
        validate_checkpoint_binding(package_revision, schema_fingerprint)
            .map_err(|_| DataError::CheckpointMismatch)?;
        let output_digest = output.digest();
        if self.package_revision != package_revision
            || self.schema_fingerprint != schema_fingerprint
            || self.entity_id != plan.entity_id
            || self.operation != Operation::List
            || self.profile_id != plan.profile_id
            || self.requested_fields != plan.requested_fields
            || self.output_length != output.output_length
            || self.output_prefix_digest != output_digest
            || self.record_count != output.record_count
            || self.completed_page_count != resume_state.completed_page_count
            || resume_state.package_revision != package_revision
            || resume_state.schema_fingerprint != schema_fingerprint
            || resume_state.entity_id != plan.entity_id
            || resume_state.profile_id != plan.profile_id
            || resume_state.requested_fields != plan.requested_fields
            || resume_state.output_length != output.output_length
            || resume_state.output_prefix_digest != output_digest
            || resume_state.record_count != output.record_count
            || self.next_cursor.as_deref() != resume_state.next_cursor()
            || self.complete != resume_state.is_complete()
            || matches!(&resume_state.continuation, DataExportContinuation::Initial)
                && (self.output_length != 0
                    || self.record_count != 0
                    || self.completed_page_count != 0
                    || self.next_cursor.is_some()
                    || self.complete)
            || !matches!(&resume_state.continuation, DataExportContinuation::Initial)
                && self.completed_page_count == 0
            || self.complete && self.next_cursor.is_some()
            || invalid_cursor(self.next_cursor.as_deref())
            || invalid_cursor(resume_state.next_cursor())
        {
            return Err(DataError::CheckpointMismatch);
        }
        Ok(())
    }

    /// Records a page only after the executor checked the HTTP response.
    fn record_page(
        &mut self,
        plan: &DataExportPlan,
        package_revision: &str,
        schema_fingerprint: &str,
        resume_state: &DataExportResumeState,
        page: DataExportPage<'_>,
    ) -> Result<(DataExportResumeState, DataExportOutputState), DataError> {
        self.validate_resume_state(
            plan,
            package_revision,
            schema_fingerprint,
            page.prior_output,
            resume_state,
        )?;
        if self.complete || invalid_cursor(page.next_cursor.as_deref()) {
            return Err(DataError::CheckpointMismatch);
        }
        let output = page
            .prior_output
            .append_page(page.bytes, page.added_record_count)?;
        self.output_length = output.output_length;
        self.output_prefix_digest = output.digest();
        self.record_count = output.record_count;
        self.completed_page_count = self
            .completed_page_count
            .checked_add(1)
            .ok_or(DataError::CheckpointMismatch)?;
        self.complete = page.next_cursor.is_none();
        self.next_cursor.clone_from(&page.next_cursor);
        Ok((
            resume_state.next(&output, self.completed_page_count, page.next_cursor),
            output,
        ))
    }

    pub fn output_length(&self) -> u64 {
        self.output_length
    }

    pub fn record_count(&self) -> u64 {
        self.record_count
    }

    pub fn completed_page_count(&self) -> u64 {
        self.completed_page_count
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }
}

pub struct DataExportProgress {
    page_bytes: Vec<u8>,
    output_state: DataExportOutputState,
    resume_state: DataExportResumeState,
    added_record_count: u64,
    complete: bool,
}

impl fmt::Debug for DataExportProgress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DataExportProgress")
            .field("page_length", &self.page_bytes.len())
            .field("output_length", &self.output_state.output_length)
            .field("cursor_present", &self.resume_state.next_cursor().is_some())
            .field("added_record_count", &self.added_record_count)
            .field("complete", &self.complete)
            .finish()
    }
}

impl DataExportProgress {
    pub fn page_bytes(&self) -> &[u8] {
        &self.page_bytes
    }

    pub fn trusted_next_cursor(&self) -> Option<&str> {
        self.resume_state.next_cursor()
    }

    pub fn resume_state(&self) -> &DataExportResumeState {
        &self.resume_state
    }

    pub fn added_record_count(&self) -> u64 {
        self.added_record_count
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn into_parts(self) -> (Vec<u8>, DataExportOutputState, DataExportResumeState) {
        (self.page_bytes, self.output_state, self.resume_state)
    }
}

/// Execute exactly one bounded export page through the compiled HTTP list
/// route. The returned bytes contain only the newly observed page so callers
/// can append them without rebuilding the complete export.
pub async fn execute_export_page<Dispatch, DispatchFuture, DispatchError>(
    plan: &DataExportPlan,
    checkpoint: &mut DataExportCheckpoint,
    package_revision: &str,
    schema_fingerprint: &str,
    prior_output: &DataExportOutputState,
    resume_state: &DataExportResumeState,
    dispatch: Dispatch,
) -> Result<Option<DataExportProgress>, DataError>
where
    Dispatch: FnMut(DataHttpRequest) -> DispatchFuture,
    DispatchFuture: Future<Output = Result<DataHttpResponse, DispatchError>>,
{
    execute_export_page_with_dispatch_error(
        plan,
        checkpoint,
        package_revision,
        schema_fingerprint,
        prior_output,
        resume_state,
        dispatch,
    )
    .await
    .map_err(|error| match error {
        ExportPageError::Data(error) => error,
        ExportPageError::Dispatch(_) => DataError::TransportUnavailable,
    })
}

/// The failure of exporting a page, preserving the caller's transport error.
#[derive(Debug)]
pub enum ExportPageError<E> {
    Data(DataError),
    Dispatch(E),
}

impl<E> From<DataError> for ExportPageError<E> {
    fn from(error: DataError) -> Self {
        Self::Data(error)
    }
}

/// Export a page and return dispatch failures without discarding their kind.
pub async fn execute_export_page_with_dispatch_error<Dispatch, DispatchFuture, DispatchError>(
    plan: &DataExportPlan,
    checkpoint: &mut DataExportCheckpoint,
    package_revision: &str,
    schema_fingerprint: &str,
    prior_output: &DataExportOutputState,
    resume_state: &DataExportResumeState,
    mut dispatch: Dispatch,
) -> Result<Option<DataExportProgress>, ExportPageError<DispatchError>>
where
    Dispatch: FnMut(DataHttpRequest) -> DispatchFuture,
    DispatchFuture: Future<Output = Result<DataHttpResponse, DispatchError>>,
{
    checkpoint.validate_resume_state(
        plan,
        package_revision,
        schema_fingerprint,
        prior_output,
        resume_state,
    )?;
    if checkpoint.is_complete() {
        return Err(DataError::CheckpointMismatch.into());
    }
    let fields = plan.requested_fields.join(",");
    let page_size = plan.maximum_page_size.to_string();
    let path_and_query = if let Some(cursor) = resume_state.next_cursor() {
        query_path(
            &plan.route_path,
            &[
                ("accessProfile", plan.profile_id.as_str()),
                ("cursor", cursor),
            ],
        )
    } else {
        query_path(
            &plan.route_path,
            &[
                ("accessProfile", plan.profile_id.as_str()),
                ("$select", fields.as_str()),
                ("limit", page_size.as_str()),
            ],
        )
    };
    let response = dispatch(DataHttpRequest {
        method: DataHttpMethod::Get,
        path_and_query,
        content_type: None,
        idempotency_key: None,
        body: Vec::new(),
    })
    .await
    .map_err(ExportPageError::Dispatch)?;
    let (records, next_cursor) = validate_export_response(&response, plan)?;
    if resume_state
        .next_cursor()
        .is_some_and(|prior| next_cursor.as_deref() == Some(prior))
    {
        return Err(DataError::InvalidResponse.into());
    }
    let mut page_bytes = Vec::with_capacity(response.body.len());
    for record in &records {
        page_bytes
            .extend_from_slice(&canonicalize_json(record).map_err(|_| DataError::InvalidResponse)?);
        page_bytes.push(b'\n');
    }
    // A resume trusts that one page never appends more than this, so refuse a
    // page that would leave an uncommitted tail longer than the resume looks
    // for rather than publish a checkpoint no resume could recover from.
    if page_bytes.len() > MAX_DATA_EXPORT_PAGE_BYTES {
        return Err(DataError::InvalidResponse.into());
    }
    let added_record_count =
        u64::try_from(records.len()).map_err(|_| DataError::InvalidResponse)?;
    let (resume_state, output_state) = checkpoint.record_page(
        plan,
        package_revision,
        schema_fingerprint,
        resume_state,
        DataExportPage {
            prior_output,
            bytes: &page_bytes,
            added_record_count,
            next_cursor,
        },
    )?;
    Ok(Some(DataExportProgress {
        page_bytes,
        output_state,
        resume_state,
        added_record_count,
        complete: checkpoint.is_complete(),
    }))
}

fn validate_import_response(
    response: &DataHttpResponse,
    plan: &DataImportPlan,
    chunk: &DataChunk,
) -> Result<(), DataError> {
    require_success_json(response)?;
    let value = parse_canonical_response(&response.body)?;
    let object = value.as_object().ok_or(DataError::InvalidResponse)?;
    require_exact_keys(object, &["results", "snapshot"]).map_err(|_| DataError::InvalidResponse)?;
    crate::history_reference::SnapshotReference::parse(
        object["snapshot"]
            .as_str()
            .ok_or(DataError::InvalidResponse)?,
    )
    .map_err(|_| DataError::InvalidResponse)?;
    let results = crate::batch_result::results(&value).ok_or(DataError::InvalidResponse)?;
    let submitted = parse_json_strict(&chunk.canonical_body)
        .map_err(|_| DataError::InvalidResponse)?["items"]
        .as_array()
        .ok_or(DataError::InvalidResponse)?
        .clone();
    if results.len() != submitted.len() || results.len() > usize::from(plan.maximum_items) {
        return Err(DataError::InvalidResponse);
    }
    for (result, submitted) in results.iter().zip(&submitted) {
        let item = result.as_object().ok_or(DataError::InvalidResponse)?;
        require_exact_keys(item, &["operation", "record", "etag"])
            .map_err(|_| DataError::InvalidResponse)?;
        let expected_operation = submitted["operation"]
            .as_str()
            .ok_or(DataError::InvalidResponse)?;
        crate::batch_result::position(result).ok_or(DataError::InvalidResponse)?;
        let record = &item["record"];
        if item["operation"].as_str() != Some(expected_operation)
            || !item["etag"].as_str().is_some_and(valid_strong_etag)
            || (expected_operation == "patch"
                && record["recordId"].as_str() != submitted["recordId"].as_str())
        {
            return Err(DataError::InvalidResponse);
        }
        let data = record["domainData"]
            .as_object()
            .ok_or(DataError::InvalidResponse)?;
        if !valid_response_data(data, &plan.response_fields) {
            return Err(DataError::InvalidResponse);
        }
    }
    Ok(())
}

fn validate_export_response(
    response: &DataHttpResponse,
    plan: &DataExportPlan,
) -> Result<(Vec<Value>, Option<String>), DataError> {
    require_success_json(response)?;
    let value = parse_canonical_response(&response.body)?;
    let object = value.as_object().ok_or(DataError::InvalidResponse)?;
    if !(object.len() == 3 || object.len() == 4)
        || !object.contains_key("items")
        || !object.contains_key("pageInfo")
        || !object.contains_key("meta")
        || (object.len() == 4 && !object.contains_key("count"))
    {
        return Err(DataError::InvalidResponse);
    }
    let meta = object["meta"]
        .as_object()
        .ok_or(DataError::InvalidResponse)?;
    require_exact_keys(meta, &["registryId", "datasetId", "recordTypeId"])
        .map_err(|_| DataError::InvalidResponse)?;
    if meta["registryId"].as_str() != Some(plan.registry_id.as_str())
        || meta["datasetId"].as_str() != Some(plan.dataset_id.as_str())
        || meta["recordTypeId"].as_str() != Some(plan.entity_id.as_str())
    {
        return Err(DataError::InvalidResponse);
    }
    let items = object["items"]
        .as_array()
        .ok_or(DataError::InvalidResponse)?;
    if items.len() > usize::from(plan.maximum_page_size) {
        return Err(DataError::InvalidResponse);
    }
    if object.get("count").is_some_and(|count| {
        count
            .as_u64()
            .is_none_or(|count| count < items.len() as u64)
    }) {
        return Err(DataError::InvalidResponse);
    }
    let page_info = object["pageInfo"]
        .as_object()
        .ok_or(DataError::InvalidResponse)?;
    require_exact_keys(page_info, &["nextCursor"]).map_err(|_| DataError::InvalidResponse)?;
    let next_cursor = match &page_info["nextCursor"] {
        Value::Null => None,
        Value::String(value) if !invalid_cursor(Some(value)) => Some(value.clone()),
        _ => return Err(DataError::InvalidResponse),
    };
    if items.is_empty() && next_cursor.is_some() {
        return Err(DataError::InvalidResponse);
    }
    let mut records = Vec::with_capacity(items.len());
    for item in items {
        let item = item.as_object().ok_or(DataError::InvalidResponse)?;
        require_exact_keys(item, &["recordId", "revisionId", "domainData"])
            .map_err(|_| DataError::InvalidResponse)?;
        let record_identifier = item["recordId"]
            .as_str()
            .filter(|value| valid_uuid(value))
            .ok_or(DataError::InvalidResponse)?;
        let revision_identifier = item["revisionId"]
            .as_str()
            .ok_or(DataError::InvalidResponse)?;
        if !valid_revision_identifier(revision_identifier) {
            return Err(DataError::InvalidResponse);
        }
        let data = item["domainData"]
            .as_object()
            .ok_or(DataError::InvalidResponse)?;
        if !valid_response_data(data, &plan.response_fields) {
            return Err(DataError::InvalidResponse);
        }
        records.push(json!({
            "recordId": record_identifier,
            "revisionId": revision_identifier,
            "domainData": data,
        }));
    }
    Ok((records, next_cursor))
}

fn valid_response_data(
    data: &Map<String, Value>,
    fields: &BTreeMap<String, (FieldTypeSource, bool)>,
) -> bool {
    data.len() == fields.len()
        && fields.iter().all(|(field_id, (field_type, required))| {
            data.get(field_id).is_some_and(|value| {
                if value.is_null() {
                    !required
                } else {
                    validate_field_value(FieldValue::Json(value), field_type)
                }
            })
        })
}

fn require_success_json(response: &DataHttpResponse) -> Result<(), DataError> {
    if response.status != 200 {
        return Err(DataError::OperationRefused);
    }
    if response.content_type.as_deref() != Some("application/json") {
        return Err(DataError::InvalidResponse);
    }
    Ok(())
}

fn parse_canonical_response(bytes: &[u8]) -> Result<Value, DataError> {
    let value = parse_json_strict(bytes).map_err(|_| DataError::InvalidResponse)?;
    if canonicalize_json(&value).map_err(|_| DataError::InvalidResponse)? != bytes {
        return Err(DataError::InvalidResponse);
    }
    Ok(value)
}

fn query_path(path: &str, parameters: &[(&str, &str)]) -> String {
    let mut result = String::with_capacity(path.len() + 64);
    result.push_str(path);
    for (index, (name, value)) in parameters.iter().enumerate() {
        result.push(if index == 0 { '?' } else { '&' });
        result.push_str(name);
        result.push('=');
        percent_encode_query_value(value, &mut result);
    }
    result
}

fn percent_encode_query_value(value: &str, output: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            output.push(char::from(byte));
        } else {
            output.push('%');
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
}

fn validate_checkpoint_binding(
    package_revision: &str,
    schema_fingerprint: &str,
) -> Result<(), DataError> {
    if !valid_binding(package_revision) || !valid_binding(schema_fingerprint) {
        return Err(DataError::InvalidBinding);
    }
    Ok(())
}

fn invalid_cursor(cursor: Option<&str>) -> bool {
    cursor.is_some_and(|cursor| {
        cursor.is_empty() || cursor.len() > MAX_CURSOR_BYTES || cursor.chars().any(char::is_control)
    })
}

fn canonical_jsonl_record_count(bytes: &[u8]) -> Result<u64, DataError> {
    if bytes.is_empty() {
        return Ok(0);
    }
    if !bytes.ends_with(b"\n") {
        return Err(DataError::CheckpointMismatch);
    }
    let mut record_count = 0u64;
    for line in bytes[..bytes.len() - 1].split(|byte| *byte == b'\n') {
        if line.is_empty() || line.ends_with(b"\r") {
            return Err(DataError::CheckpointMismatch);
        }
        let record = parse_json_strict(line).map_err(|_| DataError::CheckpointMismatch)?;
        let object = record.as_object().ok_or(DataError::CheckpointMismatch)?;
        if canonicalize_json(&record).map_err(|_| DataError::CheckpointMismatch)? != line {
            return Err(DataError::CheckpointMismatch);
        }
        require_exact_keys(object, &["recordId", "revisionId", "domainData"])
            .map_err(|_| DataError::ExportRowFormatMismatch)?;
        record_count = record_count
            .checked_add(1)
            .ok_or(DataError::CheckpointMismatch)?;
    }
    Ok(record_count)
}

fn valid_binding(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_BINDING_BYTES && !value.chars().any(char::is_control)
}

fn import_checkpoint_api_version() -> String {
    IMPORT_CHECKPOINT_API_VERSION.to_owned()
}

fn import_checkpoint_kind() -> String {
    IMPORT_CHECKPOINT_KIND.to_owned()
}

fn export_checkpoint_api_version() -> String {
    EXPORT_CHECKPOINT_API_VERSION.to_owned()
}

fn export_checkpoint_kind() -> String {
    EXPORT_CHECKPOINT_KIND.to_owned()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_digest(Sha256::digest(bytes))
}

fn hex_digest(digest: impl IntoIterator<Item = u8>) -> String {
    let mut encoded = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    encoded
}

#[cfg(test)]
mod import_response_tests {
    use super::*;

    #[test]
    fn import_validates_nested_patch_results_in_request_order() {
        let first = "123e4567-e89b-42d3-a456-426614174001";
        let second = "123e4567-e89b-42d3-a456-426614174002";
        let chunk = DataChunk {
            index: 0,
            start_item: 0,
            end_item: 2,
            next_byte_offset: 0,
            canonical_body: canonicalize_json(&json!({"items": [
                {"operation": "patch", "recordId": first, "ifMatch": "\"breg-first\"", "patch": [{"op": "replace", "path": "/label", "value": "first"}]},
                {"operation": "patch", "recordId": second, "ifMatch": "\"breg-second\"", "patch": [{"op": "replace", "path": "/label", "value": "second"}]}
            ]})).unwrap(),
            digest: String::new(),
            prefix_digest: String::new(),
        };
        let plan = DataImportPlan {
            entity_id: "widget".to_owned(),
            operation: DataImportOperation::Patch,
            profile_id: "editor".to_owned(),
            input_digest: String::new(),
            input_length: 0,
            item_count: 2,
            maximum_items: 2,
            maximum_bytes: 4096,
            chunks: Vec::new(),
            route_path: String::new(),
            through_import: false,
            response_fields: BTreeMap::new(),
        };
        let mut batch = json!({
            "results": [
                {"operation": "patch", "etag": "\"breg-one\"", "record": {
                    "recordId": first, "revisionId": "9007199254740993", "domainData": {}
                }},
                {"operation": "patch", "etag": "\"breg-two\"", "record": {
                    "recordId": second, "revisionId": "2", "domainData": {}
                }}
            ],
            "snapshot": "breg1_00000000-0000-4000-8000-000000000001"
        });
        let validate = |batch: &Value| {
            let response = DataHttpResponse {
                status: 200,
                content_type: Some("application/json".to_owned()),
                body: canonicalize_json(batch).unwrap(),
            };
            validate_import_response(&response, &plan, &chunk)
        };

        assert_eq!(validate(&batch), Ok(()));
        batch["results"].as_array_mut().unwrap().swap(0, 1);
        assert_eq!(validate(&batch), Err(DataError::InvalidResponse));
        batch["results"].as_array_mut().unwrap().swap(0, 1);
        batch["results"][0]["record"]["revisionId"] = json!(2);
        assert_eq!(validate(&batch), Err(DataError::InvalidResponse));
    }
}
